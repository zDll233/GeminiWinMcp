"""只读工具单元测试：动态工作区提示、稀疏输出、纯文本分页/切片/大纲、相对路径列表、分组搜索、git 加固。"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import replace

import pytest

from win_mcp.guards.path_guard import PathGuardError
from win_mcp.main import build_instructions
from win_mcp.runtime import ToolError, get_runtime, set_runtime
from win_mcp.tools.git_tools import git_inspect
from win_mcp.tools.read_tools import (
    get_workspace_info,
    list_directory,
    read_file,
)
from win_mcp.tools.search_tools import search_content, search_files


def _load(text: str) -> dict:
    return json.loads(text)


# --------------------------------------------------------------- get_workspace_info
def test_get_workspace_info_dynamic_path_conventions(workspace):
    out = _load(get_workspace_info(include_audit_tail=False))
    conv = out["path_conventions"]
    assert "C:\\Users\\demo" not in conv["absolute"]
    assert os.path.realpath(workspace) in conv["absolute"]
    assert conv["aliased"].startswith("示例：ws:")
    assert ":10-50" in conv["line_slice"]
    assert "structured" not in conv


# --------------------------------------------------------------- read_file 纯文本 & 编码 & 分页
def test_read_file_plaintext_auto_encoding_and_line_numbers(workspace):
    utf8_file = workspace / "utf8.txt"
    utf8_file.write_text("第一行\n第二行\n", encoding="utf-8")
    out_utf8 = read_file(path="ws:utf8.txt", line_numbers=True)
    header, body = out_utf8.split("\n", 1)
    assert header == "# ws:utf8.txt (L1-3/3)"
    assert body == "1 | 第一行\n2 | 第二行\n3 | "

    bom_file = workspace / "bom.txt"
    bom_file.write_bytes("BOM标题\n正文\n".encode("utf-8-sig"))
    out_bom = read_file(path="ws:bom.txt")
    bom_header, bom_body = out_bom.split("\n", 1)
    assert "utf-8-sig" in bom_header
    assert bom_body.startswith("BOM标题")

    gb_file = workspace / "gb.txt"
    gb_file.write_bytes("中文GB18030内容\n第二行\n".encode("gb18030"))
    out_gb = read_file(path="ws:gb.txt")
    gb_header, gb_body = out_gb.split("\n", 1)
    assert "gb18030" in gb_header
    assert "中文GB18030内容" in gb_body

    with pytest.raises(ToolError) as exc:
        read_file(path="ws:gb.txt", encoding="utf-8")
    assert exc.value.code == "DECODE_ERROR"


def test_read_file_char_truncation_next_start_line_no_skip(workspace):
    target = workspace / "paged.txt"
    lines = [f"row-{i:02d}-abcdefghij" for i in range(1, 21)]
    target.write_text("\n".join(lines), encoding="utf-8")

    reassembled: list[str] = []
    start = 1
    pages = 0
    while True:
        pages += 1
        text = read_file(path=str(target), start_line=start, max_chars=45)
        header, body = text.split("\n", 1)
        assert header.startswith("# ws:paged.txt (L")
        chunk_lines = body.split("\n")
        reassembled.extend(chunk_lines)
        m = re.search(r"has_more next=(\d+)", header)
        if not m:
            break
        start = int(m.group(1))

    assert pages > 2
    assert reassembled == lines


def test_read_file_large_streaming_pagination_and_binary_guard(workspace):
    rt = get_runtime()
    set_runtime(replace(rt, policy=replace(rt.policy, limits=replace(rt.policy.limits, max_read_bytes=512))))

    big_text = workspace / "big.log"
    rows = [f"line-{i:03d}-padding-0123456789" for i in range(1, 61)]
    big_text.write_text("\n".join(rows) + "\n", encoding="utf-8")

    p1 = read_file(path="ws:big.log", start_line=1, max_lines=20)
    h1, b1 = p1.split("\n", 1)
    assert h1 == "# ws:big.log (L1-20+, streamed, has_more next=21)"
    assert b1.splitlines()[0] == rows[0]

    p2 = read_file(path="ws:big.log", start_line=55, max_lines=20)
    h2, b2 = p2.split("\n", 1)
    assert "L55-60/60" in h2
    assert "streamed" in h2
    assert "has_more" not in h2
    assert b2.splitlines()[-1] == rows[-1]

    big_bin = workspace / "big.bin"
    big_bin.write_bytes(b"\x00\x01\x02\x03" * 256)
    with pytest.raises(ToolError) as exc_bin:
        read_file(path="ws:big.bin")
    assert exc_bin.value.code == "BINARY_FILE"


def test_read_file_line_slicing_and_ads_security(workspace):
    target = workspace / "sub" / "sliced.py"
    target.write_text("\n".join(f"line_{i}" for i in range(1, 11)), encoding="utf-8")

    # 1) 别名路径 + :start-end（覆盖外层 start_line / max_lines）
    out1 = read_file(path="ws:sub/sliced.py:3-5", start_line=1, max_lines=100)
    h1, b1 = out1.split("\n", 1)
    assert h1 == "# ws:sub/sliced.py (L3-5/10, has_more next=6)"
    assert b1 == "line_3\nline_4\nline_5"

    # 2) Windows 绝对路径 + :start（从第 8 行起）
    out2 = read_file(path=f"{target}:8", max_lines=2)
    h2, b2 = out2.split("\n", 1)
    assert h2 == "# ws:sub/sliced.py (L8-9/10, has_more next=10)"
    assert b2 == "line_8\nline_9"

    # 3) 批量模式每项独立切片（零转义纯文本输出）
    batch = read_file(paths=["ws:sub/sliced.py:2-3", f"{target}:9-10"])
    assert batch.startswith("# batch (2/2 ok,")
    assert "=== ws:sub/sliced.py (L2-3/10, has_more next=4) ===\nline_2\nline_3" in batch
    assert "=== ws:sub/sliced.py (L9-10/10) ===\nline_9\nline_10" in batch

    # 4) 非法切片范围
    for bad_slice in ("ws:sub/sliced.py:0-2", "ws:sub/sliced.py:5-2"):
        with pytest.raises(ToolError) as exc_rng:
            read_file(path=bad_slice)
        assert exc_rng.value.code == "INVALID_RANGE"

    # 5) ADS / 敏感文件 / 穿越绝不因切片解析绕过 path_guard
    for ads in ("ws:notes.md:hidden", "ws:notes.md:hidden:1-2", "ws::10", f"{target}:stream:1-2"):
        with pytest.raises(PathGuardError) as exc_ads:
            read_file(path=ads)
        assert exc_ads.value.code == "DRIVE_OR_ADS"

    (workspace / ".env").write_text("SECRET=1\n", encoding="utf-8")
    with pytest.raises(PathGuardError) as exc_env:
        read_file(path="ws:.env:1-1")
    assert exc_env.value.code == "SENSITIVE_FILE"

    with pytest.raises(PathGuardError) as exc_trav:
        read_file(path="ws:../escape.txt:1-2")
    assert exc_trav.value.code == "PATH_TRAVERSAL"


def test_read_file_outline_python_and_other_languages(workspace):
    py_file = workspace / "mod.py"
    py_file.write_text(
        "class Worker(Base):\n"
        "    def run(self, x: int) -> str:\n"
        "        return str(x)\n"
        "\n"
        "    async def stop(self) -> None:\n"
        "        pass\n"
        "\n"
        "def helper(a, b=1):\n"
        "    return a + b\n",
        encoding="utf-8",
    )
    py_out = read_file(path="ws:mod.py", outline=True)
    h_py, b_py = py_out.split("\n", 1)
    assert h_py == "# ws:mod.py (outline, 10 lines)"
    assert "L1-6: class Worker(Base)" in b_py
    assert "  L2-3: def run(self, x: int) -> str" in b_py
    assert "  L5-6: async def stop(self) -> None" in b_py
    assert "L8-9: def helper(a, b=1)" in b_py
    assert "return str(x)" not in b_py

    # 语法错误时降级到通用正则大纲
    bad_py = workspace / "broken.py"
    bad_py.write_text("def broken_fn(:\n    pass\n", encoding="utf-8")
    bad_out = read_file(path="ws:broken.py", outline=True)
    assert "L1: def broken_fn(" in bad_out

    # Markdown 大纲忽略代码块内注释
    md_file = workspace / "doc.md"
    md_file.write_text("# Title\n```python\n# not a heading\n```\n## Section\n", encoding="utf-8")
    md_out = read_file(path="ws:doc.md", outline=True)
    assert "L1: # Title" in md_out
    assert "L5: ## Section" in md_out
    assert "not a heading" not in md_out

    # TS / CS / PS1 轻量正则提取
    ts_file = workspace / "comp.ts"
    ts_file.write_text(
        "export interface Config {\n  id: string;\n}\nexport async function init(c: Config) {\n  if (c) {}\n}\n",
        encoding="utf-8",
    )
    ts_out = read_file(path="ws:comp.ts", outline=True)
    assert "L1: export interface Config" in ts_out
    assert "L4: export async function init(c: Config)" in ts_out
    assert "if (c)" not in ts_out

    ps_file = workspace / "run.ps1"
    ps_file.write_text("function Invoke-Task {\n  Write-Output 1\n}\n", encoding="utf-8")
    ps_out = read_file(path="ws:run.ps1", outline=True)
    assert "L1: function Invoke-Task" in ps_out

    # Rust 专用大纲提取（含 pub(crate)、async fn、impl<T>、macro_rules!，忽略注释）
    rs_file = workspace / "engine.rs"
    rs_file.write_text(
        "// pub fn ignored_comment() {}\n"
        "/* pub struct IgnoredBlock {} */\n"
        "pub struct Engine<T> {\n"
        "    val: T,\n"
        "}\n"
        "impl<T> Engine<T> {\n"
        "    pub(crate) async fn tick(&mut self) -> bool {\n"
        "        true\n"
        "    }\n"
        "}\n"
        "macro_rules! register_slot {\n"
        "    () => {};\n"
        "}\n",
        encoding="utf-8",
    )
    rs_out = read_file(path="ws:engine.rs", outline=True)
    assert "L3: pub struct Engine<T>" in rs_out
    assert "L6: impl<T> Engine<T>" in rs_out
    assert "  L7: pub(crate) async fn tick(&mut self) -> bool" in rs_out
    assert "L11: macro_rules! register_slot" in rs_out
    assert "ignored_comment" not in rs_out
    assert "IgnoredBlock" not in rs_out

    # max_chars 截断
    trunc_out = read_file(path="ws:mod.py", outline=True, max_chars=30)
    assert "truncated" in trunc_out.split("\n", 1)[0]


def test_read_file_batch_paths_fair_budget_plaintext_and_error_isolation(workspace):
    (workspace / "big.txt").write_text("\n".join(f"BIG-LINE-{i:02d}" for i in range(1, 21)), encoding="utf-8")
    (workspace / "small.txt").write_text("SMALL-OK", encoding="utf-8")
    (workspace / ".env").write_text("SECRET=1", encoding="utf-8")

    out = read_file(
        paths=["ws:big.txt", "ws:missing.txt", "ws:.env", "ws:small.txt"],
        max_chars=65,
    )
    assert out.startswith("# batch (2/4 ok,")
    assert "2 failed" in out.splitlines()[0]
    assert "=== ws:big.txt (L1-" in out
    assert "BIG-LINE-01" in out
    assert "=== ws:missing.txt [ERROR NOT_FOUND] ===" in out
    assert "=== ws:.env [ERROR SENSITIVE_FILE] ===" in out
    # 公平水池：尽管大文件排在前面，小文件依然完整拿到 100% 内容而不被饿死
    assert "=== ws:small.txt (L1-1/1) ===\nSMALL-OK" in out
    m = re.search(r"(\d+)/65 chars", out.splitlines()[0])
    assert m is not None and int(m.group(1)) <= 65


def test_list_directory_batch_paths_and_deep_config_limit(workspace):
    deep = workspace / "a" / "b" / "c" / "d" / "e" / "f"
    deep.mkdir(parents=True)
    (deep / "leaf.txt").write_text("ok", encoding="utf-8")

    # max_depth > 4（默认上限 8）不再被 Pydantic 写死拦截
    out_deep = _load(list_directory(path="ws:a", max_depth=6))
    assert out_deep["max_depth"] == 6
    assert any(e["rel"] == "b/c/d/e/f/leaf.txt" for e in out_deep["entries"])

    # 批量 paths + 错误隔离
    batch = _load(list_directory(paths=["ws:sub", "ws:no_such_dir", "ws:a"], max_depth=1))
    assert batch["ok"] is True
    assert batch["mode"] == "batch"
    assert batch["succeeded"] == 2
    assert batch["failed"] == 1
    assert batch["directories"][0]["ok"] is True
    assert batch["directories"][1]["ok"] is False
    assert batch["directories"][1]["error_code"] == "NOT_FOUND"
    assert batch["directories"][2]["ok"] is True


@pytest.mark.parametrize("use_rg", [True, False])
def test_search_content_batch_queries_and_exclude_globs(workspace, monkeypatch, use_rg):
    if not use_rg:
        monkeypatch.setattr(shutil, "which", lambda _name: None)
    elif shutil.which("rg") is None:
        pytest.skip("rg.exe not installed")

    heavy = workspace / "heavy_assets"
    heavy.mkdir()
    (heavy / "noise.txt").write_text("ALPHA_SYM\nBETA_SYM\n", encoding="utf-8")
    (workspace / "sub" / "code.py").write_text("ALPHA_SYM = 1\nBETA_SYM = 2\n", encoding="utf-8")

    out = _load(
        search_content(
            path="ws:",
            queries=["ALPHA_SYM", "BETA_SYM"],
            exclude_globs=["heavy_assets/**"],
        )
    )
    assert out["ok"] is True
    assert out["mode"] == "batch"
    assert out["count"] == 2
    assert out["results"][0]["query"] == "ALPHA_SYM"
    assert out["results"][0]["files"] == {"sub/code.py": ["1: ALPHA_SYM = 1"]}
    assert out["results"][1]["query"] == "BETA_SYM"
    assert out["results"][1]["files"] == {"sub/code.py": ["2: BETA_SYM = 2"]}

    # search_files 同样支持 exclude_globs
    sf = _load(search_files(path="ws:", pattern="*.txt", exclude_globs=["heavy_assets/**"]))
    assert not any("heavy_assets" in m["rel"] for m in sf["matches"])


# --------------------------------------------------------------- list_directory
def test_list_directory_rel_sparse_and_metadata_toggle(workspace):
    deep = workspace / "d1" / "d2" / "d3"
    deep.mkdir(parents=True)
    (workspace / "d1" / "f1.txt").write_text("1", encoding="utf-8")
    (workspace / "d1" / "d2" / "f2.txt").write_text("22", encoding="utf-8")
    (deep / "f3.txt").write_text("333", encoding="utf-8")

    # 默认精简模式：无 size_bytes / modified_at / 重复绝对路径，无噪声 False/None 字段
    out_d1 = _load(list_directory(path="ws:d1", max_depth=1))
    assert out_d1["base"] == str((workspace / "d1").resolve())
    assert "recursive" not in out_d1
    assert "truncated" not in out_d1
    assert "pattern" not in out_d1
    assert "skipped_sensitive" not in out_d1
    assert out_d1["max_depth"] == 1
    assert {e["rel"] for e in out_d1["entries"]} == {"d2", "f1.txt"}
    for e in out_d1["entries"]:
        assert "path" not in e
        assert "size_bytes" not in e
        assert "modified_at" not in e

    # include_metadata=True 且 max_depth=2：文件有 size_bytes 与 modified_at，目录不返回 size_bytes: 0
    out_d2 = _load(list_directory(path="ws:d1", max_depth=2, include_metadata=True))
    rels_d2 = {e["rel"]: e for e in out_d2["entries"]}
    assert {"d2", "f1.txt", "d2/d3", "d2/f2.txt"} <= set(rels_d2)
    assert "d2/d3/f3.txt" not in rels_d2
    assert "size_bytes" not in rels_d2["d2"]
    assert "modified_at" in rels_d2["d2"]
    assert rels_d2["f1.txt"]["size_bytes"] == 1
    assert rels_d2["d2/f2.txt"]["size_bytes"] == 2


# --------------------------------------------------------------- search_files & search_content
@pytest.mark.parametrize("use_rg", [True, False])
def test_search_files_global_mtime_sort_and_metadata_toggle(workspace, monkeypatch, use_rg):
    if not use_rg:
        monkeypatch.setattr(shutil, "which", lambda _name: None)
    elif shutil.which("rg") is None:
        pytest.skip("rg.exe not installed")

    (workspace / "secret.key").write_text("PRIVATE", encoding="utf-8")
    (workspace / ".env").write_text("TOKEN=1", encoding="utf-8")

    for idx, name in enumerate(["z_old.txt", "a_mid.txt", "m_newer.txt", "b_newest.txt"]):
        fp = workspace / name
        fp.write_text(name, encoding="utf-8")
        ts = 1_700_000_000 + idx * 100
        os.utime(fp, (ts, ts))

    out = _load(search_files(path="ws:", pattern="*.txt", max_results=2))
    assert out["ok"] is True
    assert out["alias"] == "ws:"
    assert out["engine"] == ("rg" if use_rg else "python")
    assert [m["rel"] for m in out["matches"]] == ["b_newest.txt", "m_newer.txt"]
    assert all("path" not in m and "size_bytes" not in m for m in out["matches"])
    assert out["truncated"] is True

    out_meta = _load(search_files(path="ws:", pattern="*.txt", max_results=1, include_metadata=True))
    assert "size_bytes" in out_meta["matches"][0]
    assert "modified_at" in out_meta["matches"][0]

    out_key = _load(search_files(path="ws:", pattern="*.key"))
    assert out_key["matches"] == []
    assert out_key["count"] == 0


@pytest.mark.parametrize("use_rg", [True, False])
def test_search_content_grouped_files_only_and_context(workspace, monkeypatch, use_rg):
    if not use_rg:
        monkeypatch.setattr(shutil, "which", lambda _name: None)
    elif shutil.which("rg") is None:
        pytest.skip("rg.exe not installed")

    target = workspace / "sub" / "ctx.py"
    target.write_text("line1\nline2\nNEEDLE_TOKEN\nline4\nline5\nNEEDLE_TOKEN\n", encoding="utf-8")
    (workspace / "secret.key").write_text("NEEDLE_TOKEN\n", encoding="utf-8")

    # 1) 默认 context_lines=0，按文件分组
    out_default = _load(search_content(path="ws:", query="NEEDLE_TOKEN"))
    assert out_default["ok"] is True
    assert out_default["alias"] == "ws:"
    assert out_default["engine"] == ("rg" if use_rg else "python")
    assert "context_lines" not in out_default
    assert out_default["count"] == 2
    assert out_default["files"] == {"sub/ctx.py": ["3: NEEDLE_TOKEN", "6: NEEDLE_TOKEN"]}

    # 2) files_only=True 仅返回相对路径列表（且屏蔽敏感文件）
    out_files = _load(search_content(path="ws:", query="NEEDLE_TOKEN", files_only=True))
    assert out_files["alias"] == "ws:"
    assert out_files["files_only"] is True
    assert out_files["files"] == ["sub/ctx.py"]
    assert out_files["count"] == 1

    # 3) context_lines=1 按文件分组保留精简上下文
    out_ctx = _load(search_content(path="ws:", query="NEEDLE_TOKEN", context_lines=1))
    assert out_ctx["context_lines"] == 1
    hits = out_ctx["files"]["sub/ctx.py"]
    assert "2- line2" in hits
    assert "3: NEEDLE_TOKEN" in hits
    assert "4- line4" in hits
    assert "6: NEEDLE_TOKEN" in hits


def test_search_content_python_include_glob_pushed_to_walk(workspace, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _name: None)

    for i in range(15):
        (workspace / f"noise_{i:02d}.txt").write_text("TARGET_HERE\n", encoding="utf-8")
    (workspace / "z_target.py").write_text("TARGET_HERE\n", encoding="utf-8")

    out = _load(
        search_content(
            path="ws:",
            query="TARGET_HERE",
            include_glob="*.py",
            max_files=3,
        )
    )
    assert out["ok"] is True
    assert out["engine"] == "python"
    assert out["count"] == 1
    assert out["files"] == {"z_target.py": ["1: TARGET_HERE"]}


# --------------------------------------------------------------- git_inspect
def test_git_inspect_param_guards_and_overview(workspace):
    repo = workspace / "repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    readme = repo / "README.md"
    readme.write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "init"],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    readme.write_text("v1\nv2\n", encoding="utf-8")

    # 1) ref 参数注入拦截
    for bad_ref in ("--output=evil", "-n1", "HEAD main", "HEAD\n--stat"):
        with pytest.raises(ToolError) as exc_ref:
            git_inspect(action="log", path=str(repo), ref=bad_ref)
        assert exc_ref.value.code == "INVALID_REF"

    # 2) 敏感 / 越权 file_path 拦截
    for bad_file in (".env", ".ssh/id_rsa", "../outside.txt", "secret.key"):
        with pytest.raises(PathGuardError):
            git_inspect(action="diff", path=str(repo), file_path=bad_file)

    # 3) overview 单次聚合返回（稀疏且保留 exit_code=0，支持 include_diff）
    ov = _load(git_inspect(action="overview", path=str(repo), include_diff=True))
    assert ov["ok"] is True
    assert ov["action"] == "overview"
    assert ov["status"]["exit_code"] == 0
    assert "stderr" not in ov["status"]
    assert "README.md" in ov["status"]["stdout"]
    assert ov["log"]["exit_code"] == 0
    assert "init" in ov["log"]["stdout"]
    assert ov["diff_stat"]["exit_code"] == 0
    assert "README.md" in ov["diff_stat"]["stdout"]
    assert ov["diff"]["exit_code"] == 0
    assert "+v2" in ov["diff"]["stdout"]


def test_unrestricted_outside_root_omits_fake_alias_and_updates_instructions(workspace, tmp_path):
    from dataclasses import replace

    from win_mcp.runtime import get_runtime, set_runtime
    from win_mcp.tools.read_tools import get_workspace_info
    from win_mcp.tools.write_tools import edit_file, write_file

    rt = get_runtime()
    unrestricted_policy = replace(rt.policy, self_directory_access="unrestricted")
    set_runtime(replace(rt, policy=unrestricted_policy))

    outside_dir = tmp_path / "external_dir"
    outside_dir.mkdir()
    outside_file = outside_dir / "note.txt"

    # write_file / edit_file：白名单外省略 alias，保留 path
    w_out = _load(write_file(path=str(outside_file), content="hello\nworld\n", overwrite=True))
    assert w_out["ok"] is True
    assert "alias" not in w_out
    assert w_out["path"] == str(outside_file.resolve())

    e_out = _load(edit_file(path=str(outside_file), old_text="world", new_text="mcp"))
    assert e_out["ok"] is True
    assert "alias" not in e_out
    assert e_out["path"] == str(outside_file.resolve())

    # list_directory / search_files / search_content：白名单外省略 alias，保留 base
    ls_out = _load(list_directory(path=str(outside_dir)))
    assert ls_out["ok"] is True
    assert "alias" not in ls_out
    assert ls_out["base"] == str(outside_dir.resolve())

    sf_out = _load(search_files(pattern="*.txt", path=str(outside_dir)))
    assert sf_out["ok"] is True
    assert "alias" not in sf_out
    assert sf_out["base"] == str(outside_dir.resolve())

    sc_out = _load(search_content(query="mcp", path=str(outside_dir)))
    assert sc_out["ok"] is True
    assert "alias" not in sc_out
    assert sc_out["base"] == str(outside_dir.resolve())

    # read_file 单文件纯文本头直接显示绝对路径；批量模式白名单外保留 path、白名单内保留 alias
    single_txt = read_file(path=str(outside_file))
    assert single_txt.startswith(f"# {outside_file.resolve()} (L1-3/3)\n")
    assert "__unrestricted__" not in single_txt

    batch_out = read_file(paths=[str(outside_file), "ws:notes.md"])
    assert batch_out.startswith("# batch (2/2 ok,")
    assert f"=== {outside_file.resolve()} (L1-3/3) ===" in batch_out
    assert "=== ws:notes.md (L1-3/3) ===" in batch_out
    assert "__unrestricted__" not in batch_out

    # get_workspace_info 与 build_instructions 动态反映 unrestricted 模式
    info = _load(get_workspace_info(include_audit_tail=False))
    assert "任意盘符绝对路径" in info["path_conventions"]["absolute"]
    inst_unrestricted = build_instructions(unrestricted_policy)
    assert "unrestricted" in inst_unrestricted
    assert "只能访问用户在 config/policy.yaml 中显式配置的白名单根目录" not in inst_unrestricted
    inst_tight = build_instructions(replace(unrestricted_policy, self_directory_access="data_only"))
    assert "只能访问用户在 config/policy.yaml 中显式配置的白名单根目录" in inst_tight

