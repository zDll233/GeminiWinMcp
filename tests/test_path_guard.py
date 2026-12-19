"""Windows 路径越权 / 敏感文件拦截测试。"""

from __future__ import annotations

import os

import pytest

from win_mcp.guards.path_guard import PathGuardError, resolve_absolute, resolve_path
from win_mcp.main import build_instructions


def test_normal_relative_path_ok(workspace):
    safe = resolve_path(_policy(), "ws", "notes.md", must_exist=True)
    assert safe.path.name == "notes.md"
    assert safe.relative == "notes.md"


def test_unknown_alias_rejected(workspace):
    with pytest.raises(PathGuardError) as exc:
        resolve_path(_policy(), "nope", "notes.md")
    assert exc.value.code == "UNKNOWN_ALIAS"


@pytest.mark.parametrize(
    "bad",
    [
        "../escape.txt",
        "sub/../../escape.txt",
        "..\\escape.txt",
        "/etc/passwd",
        "\\\\server\\share\\evil.txt",
        "\\\\?\\C:\\Windows\\win.ini",
        "C:\\Windows\\win.ini",
        "file.txt:hidden",
        "C:relative.txt",
    ],
)
def test_traversal_and_ads_rejected(workspace, bad):
    with pytest.raises(PathGuardError):
        resolve_path(_policy(), "ws", bad)


def test_null_byte_rejected(workspace):
    with pytest.raises(PathGuardError) as exc:
        resolve_path(_policy(), "ws", "notes\x00.md")
    assert exc.value.code == "INVALID_PATH"


@pytest.mark.parametrize("name", ["CON", "con.txt", "NUL", "COM1", "lpt9.log", "AUX"])
def test_reserved_device_names_rejected(workspace, name):
    with pytest.raises(PathGuardError) as exc:
        resolve_path(_policy(), "ws", name)
    assert exc.value.code == "RESERVED_NAME"


@pytest.mark.parametrize("name", [".env", ".env.local", "server.pem", "private.key", "id_rsa"])
def test_sensitive_files_rejected(workspace, name):
    target = workspace / name
    target.write_text("secret", encoding="utf-8")
    with pytest.raises(PathGuardError) as exc:
        resolve_path(_policy(), "ws", name, must_exist=True)
    assert exc.value.code == "SENSITIVE_FILE"


def test_denied_segment_directory(workspace):
    ssh_dir = workspace / ".ssh"
    ssh_dir.mkdir()
    (ssh_dir / "config").write_text("x", encoding="utf-8")
    with pytest.raises(PathGuardError) as exc:
        resolve_path(_policy(), "ws", ".ssh/config", must_exist=True)
    assert exc.value.code == "DENIED_SEGMENT"


def test_symlink_escape_rejected(workspace, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("top secret", encoding="utf-8")

    link = workspace / "linkdir"
    try:
        os.symlink(outside, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("当前环境无法创建符号链接（需要开发者模式或管理员）")

    with pytest.raises(PathGuardError):
        resolve_path(_policy(), "ws", "linkdir/secret.txt", must_exist=True)


def test_absolute_outside_root_rejected(workspace, tmp_path):
    outside = tmp_path / "elsewhere.txt"
    outside.write_text("x", encoding="utf-8")
    with pytest.raises(PathGuardError) as exc:
        resolve_absolute(_policy(), str(outside))
    assert exc.value.code == "OUTSIDE_ROOT"


def test_absolute_inside_root_ok(workspace):
    target = workspace / "notes.md"
    safe = resolve_absolute(_policy(), str(target))
    assert safe.path == target.resolve()


def test_write_extension_denied(workspace):
    with pytest.raises(PathGuardError) as exc:
        resolve_path(_policy(), "ws", "evil.exe", for_write=True, must_exist=False)
    assert exc.value.code == "WRITE_FORBIDDEN_EXT"


@pytest.mark.parametrize("bad_seg", [".env ", ".env.", "evil.exe.", "notes.md "])
def test_trailing_dot_or_space_rejected(workspace, bad_seg):
    with pytest.raises(PathGuardError) as exc:
        resolve_path(_policy(), "ws", bad_seg, must_exist=False, for_write=True)
    assert exc.value.code == "INVALID_PATH"


def test_resolve_absolute_blocks_reserved_and_outside_oracle(workspace, tmp_path):
    with pytest.raises(PathGuardError) as exc:
        resolve_absolute(_policy(), str(workspace / "CON.txt"), must_exist=False)
    assert exc.value.code == "RESERVED_NAME"

    with pytest.raises(PathGuardError) as exc2:
        resolve_absolute(_policy(), r"  \\server\share\x.txt", must_exist=False)
    assert exc2.value.code == "UNC_PATH"

    # 根外不存在路径必须统一报 OUTSIDE_ROOT，不能暴露存在性
    missing_outside = tmp_path / "does-not-exist-outside.txt"
    with pytest.raises(PathGuardError) as exc3:
        resolve_absolute(_policy(), str(missing_outside), must_exist=True)
    assert exc3.value.code == "OUTSIDE_ROOT"


def test_tools_skip_self_dirs_and_block_root_delete(workspace):
    import json
    from dataclasses import replace
    from win_mcp.runtime import get_runtime, set_runtime
    from win_mcp.tools.read_tools import list_directory
    from win_mcp.tools.search_tools import search_content, search_files
    from win_mcp.tools.write_tools import manage_path

    self_dir = workspace / "gemini-win-mcp"
    (self_dir / "data").mkdir(parents=True)
    (self_dir / "data" / "audit.jsonl").write_text("TOP_SECRET_MARKER\n", encoding="utf-8")
    (self_dir / "src").mkdir(parents=True)
    (self_dir / "src" / "app.py").write_text("SOURCE_OK\n", encoding="utf-8")

    rt = get_runtime()
    set_runtime(replace(rt, policy=replace(rt.policy, self_dirs=((self_dir / "data").resolve(),))))

    listed = json.loads(list_directory(path="ws:gemini-win-mcp", include_hidden=True))
    assert [e["rel"] for e in listed["entries"]] == ["src"]

    found_files = json.loads(search_files(pattern="*.jsonl", path="ws:"))
    assert found_files["matches"] == []

    found_text = json.loads(search_content(query="TOP_SECRET_MARKER", path="ws:"))
    assert found_text["files"] == {}
    assert found_text["count"] == 0

    found_src = json.loads(search_content(query="SOURCE_OK", path="ws:"))
    assert found_src["count"] == 1
    assert any(k.endswith("src/app.py") for k in found_src["files"])

    with pytest.raises(PathGuardError) as exc_root:
        manage_path(operation="delete_dir", path="ws:", confirm=True, recursive=True)
    assert exc_root.value.code == "PROTECTED_ROOT"

    with pytest.raises(PathGuardError) as exc_self:
        manage_path(operation="copy", path="ws:gemini-win-mcp", destination="ws:stolen")
    assert exc_self.value.code == "SELF_DIRECTORY"


def test_load_policy_default_data_only_and_unrestricted(tmp_path):
    import os
    from pathlib import Path
    from win_mcp.guards.policy import load_policy
    from win_mcp.settings import POLICY_PATH, PROJECT_ROOT

    outside_env = tmp_path / ".env"

    # 1. 默认配置（config/policy.yaml 中 self_directory_access: data_only，不叠加本机 policy.local.yaml）：
    #    启用白名单根目录与 data/、policy.yaml、.env* 等全部保护
    tight_policy = load_policy(POLICY_PATH)
    expected_data = Path(os.path.realpath(PROJECT_ROOT / "data"))
    assert tight_policy.self_directory_access == "data_only"
    assert tight_policy.is_unrestricted is False
    assert tight_policy.self_dirs == (expected_data,)
    assert tight_policy.write_protected_files == (Path(os.path.realpath(POLICY_PATH)),)

    with pytest.raises(PathGuardError) as exc_policy:
        resolve_absolute(tight_policy, str(POLICY_PATH), must_exist=True, for_write=True)
    assert exc_policy.value.code == "WRITE_PROTECTED_FILE"
    readable = resolve_absolute(tight_policy, str(POLICY_PATH), must_exist=True, for_write=False)
    assert readable.path.name == "policy.yaml"

    with pytest.raises(PathGuardError) as exc_data:
        resolve_absolute(tight_policy, str(PROJECT_ROOT / "data" / "probe.txt"), must_exist=False, for_write=True)
    assert exc_data.value.code == "SELF_DIRECTORY"

    with pytest.raises(PathGuardError) as exc_env:
        resolve_absolute(tight_policy, str(PROJECT_ROOT / ".env"), must_exist=False, for_write=False)
    assert exc_env.value.code == "SENSITIVE_FILE"

    with pytest.raises(PathGuardError) as exc_outside:
        resolve_absolute(tight_policy, str(outside_env), must_exist=False, for_write=False)
    assert exc_outside.value.code == "OUTSIDE_ROOT"

    # 2. 放开模式（self_directory_access: unrestricted）：放开全部路径、白名单、敏感文件与后缀限制
    unrestricted_yaml = tmp_path / "unrestricted_policy.yaml"
    unrestricted_text = POLICY_PATH.read_text(encoding="utf-8").replace(
        "self_directory_access: data_only", "self_directory_access: unrestricted", 1
    )
    unrestricted_yaml.write_text(unrestricted_text, encoding="utf-8")
    policy = load_policy(unrestricted_yaml)
    assert policy.self_directory_access == "unrestricted"
    assert policy.is_unrestricted is True
    assert policy.self_dirs == ()
    assert policy.write_protected_files == ()

    for allowed_rel in (
        "src/win_mcp/guards/policy.py",
        "tests/test_path_guard.py",
        "scripts/probe.ps1",
        "config/policy.yaml",
        "data/probe.txt",
        ".env",
    ):
        safe = resolve_absolute(policy, str(PROJECT_ROOT / allowed_rel), must_exist=False, for_write=True)
        assert safe.path.name == Path(allowed_rel).name

    # 项目外部的敏感文件、白名单外绝对路径、系统前缀与可执行后缀也全部放开，且不再伪造占位 alias
    safe_outside_env = resolve_absolute(policy, str(outside_env), must_exist=False, for_write=True)
    assert safe_outside_env.path == outside_env.resolve()
    assert safe_outside_env.alias is None

    outside_exe = tmp_path / "tool.exe"
    safe_outside_exe = resolve_absolute(policy, str(outside_exe), must_exist=False, for_write=True)
    assert safe_outside_exe.path == outside_exe.resolve()
    assert safe_outside_exe.alias is None

    outside_ssh = tmp_path / ".ssh" / "config"
    safe_outside_ssh = resolve_absolute(policy, str(outside_ssh), must_exist=False, for_write=False)
    assert safe_outside_ssh.path == outside_ssh.resolve()
    assert safe_outside_ssh.alias is None


def test_unrestricted_outside_root_omits_fake_alias_across_tools(workspace, tmp_path):
    import json
    from dataclasses import replace
    from win_mcp.helpers import alias_display, relative_display
    from win_mcp.runtime import get_runtime, set_runtime
    from win_mcp.tools.read_tools import list_directory, read_file
    from win_mcp.tools.search_tools import search_content, search_files
    from win_mcp.tools.write_tools import edit_file, write_file

    outside_dir = tmp_path / "external_dir"
    outside_dir.mkdir()
    outside_file = outside_dir / "demo.txt"

    rt = get_runtime()
    unrestricted_policy = replace(rt.policy, self_directory_access="unrestricted")
    set_runtime(replace(rt, policy=unrestricted_policy))

    safe_out = resolve_absolute(unrestricted_policy, str(outside_file), must_exist=False, for_write=True)
    assert safe_out.alias is None
    assert alias_display(safe_out) is None
    assert relative_display(safe_out) == str(outside_file.resolve())

    # write_file / edit_file：省略 alias，保留 path
    w_res = json.loads(write_file(path=str(outside_file), content="alpha\nbeta\n"))
    assert "alias" not in w_res
    assert w_res["path"] == str(outside_file.resolve())

    e_res = json.loads(edit_file(path=str(outside_file), old_text="beta", new_text="gamma"))
    assert "alias" not in e_res
    assert e_res["path"] == str(outside_file.resolve())

    # list_directory / search_files / search_content：省略 alias，保留 base
    l_res = json.loads(list_directory(path=str(outside_dir)))
    assert "alias" not in l_res
    assert l_res["base"] == str(outside_dir.resolve())

    sf_res = json.loads(search_files(pattern="*.txt", path=str(outside_dir)))
    assert "alias" not in sf_res
    assert sf_res["base"] == str(outside_dir.resolve())

    sc_res = json.loads(search_content(query="gamma", path=str(outside_dir)))
    assert "alias" not in sc_res
    assert sc_res["base"] == str(outside_dir.resolve())

    # read_file 单文件：纯文本头直接显示绝对路径
    r_single = read_file(path=str(outside_file))
    assert r_single.startswith(f"# {outside_file.resolve()} (")
    assert "__unrestricted__" not in r_single

    # read_file 批量：纯文本分界头——白名单外显示绝对路径、白名单内显示 alias，无伪造前缀
    r_batch = read_file(paths=[str(outside_file), "ws:notes.md"])
    assert r_batch.startswith("# batch (2/2 ok,")
    assert f"=== {outside_file.resolve()} (" in r_batch
    assert "=== ws:notes.md (" in r_batch
    assert "__unrestricted__" not in r_batch

    # build_instructions 动态反映权限模式
    instr_unrestricted = build_instructions(unrestricted_policy)
    assert "unrestricted" in instr_unrestricted
    assert "只能访问" not in instr_unrestricted

    instr_tight = build_instructions(replace(unrestricted_policy, self_directory_access="data_only"))
    assert "只能访问" in instr_tight


def _policy():
    from win_mcp.runtime import get_runtime

    return get_runtime().policy
