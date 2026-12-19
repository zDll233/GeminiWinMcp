"""策略分层（policy.yaml + policy.local.yaml）、路径解析与 TUI 策略摘要合并测试。"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from win_mcp.guards import policy as policy_mod
from win_mcp.guards.path_guard import PathGuardError, resolve_absolute
from win_mcp.guards.policy import load_policy
from win_mcp.ops.inspect_tui import _read_policy_summary
from win_mcp.settings import POLICY_LOCAL_PATH, PROJECT_ROOT


def _write_base_policy(path: Path, *, access: str = "data_only", root_path: str = "..") -> None:
    path.write_text(
        f"""
self_directory_access: {access}
workspace_roots:
  - alias: base_ws
    path: '{root_path}'
deny_absolute_prefixes:
  - 'C:\\Windows'
deny_segments:
  - '.ssh'
deny_globs:
  - '.env'
write_deny_extensions:
  - '.exe'
limits:
  max_read_bytes: 100000
  max_read_chars: 12000
  max_command_timeout_seconds: 300
rate_limits:
  read_per_minute: 120
  write_per_minute: 60
  exec_per_minute: 30
dangerous_command_patterns: []
""".strip()
        + "\n",
        encoding="utf-8",
    )


def test_local_policy_overrides_roots_access_and_shallow_merges_dicts(tmp_path: Path):
    base_file = tmp_path / "policy.yaml"
    local_file = tmp_path / "policy.local.yaml"
    local_root = tmp_path / "machine_ws"
    local_root.mkdir()

    _write_base_policy(base_file, access="unrestricted")
    local_file.write_text(
        f"""
self_directory_access: data_only
workspace_roots:
  - alias: machine
    path: '{local_root}'
limits:
  max_read_chars: 64000
rate_limits:
  exec_per_minute: 90
""".strip()
        + "\n",
        encoding="utf-8",
    )

    pol = load_policy(base_file, local_path=local_file)

    assert pol.self_directory_access == "data_only"
    assert pol.is_unrestricted is False
    assert [(r.alias, r.path) for r in pol.roots] == [("machine", local_root)]

    # limits / rate_limits 仅覆写指定键，其余键保留基础策略值
    assert pol.limits.max_read_chars == 64000
    assert pol.limits.max_read_bytes == 100000
    assert pol.limits.max_command_timeout_seconds == 300
    assert pol.rate_limits.exec_per_minute == 90
    assert pol.rate_limits.read_per_minute == 120
    assert pol.rate_limits.write_per_minute == 60


def test_workspace_roots_relative_path_resolved_against_project_root(tmp_path: Path):
    base_file = tmp_path / "policy.yaml"
    base_file.write_text(
        """
self_directory_access: data_only
workspace_roots:
  - alias: parent
    path: '..'
  - alias: src_dir
    path: 'src'
""".strip()
        + "\n",
        encoding="utf-8",
    )

    pol = load_policy(base_file)
    assert pol.root("parent") is not None
    assert pol.root("parent").path == (PROJECT_ROOT / "..").resolve()
    assert pol.root("src_dir") is not None
    assert pol.root("src_dir").path == (PROJECT_ROOT / "src").resolve()


def test_deny_absolute_prefixes_expands_env_vars_and_blocks(tmp_path: Path, monkeypatch):
    denied_dir = tmp_path / "custom_denied"
    denied_dir.mkdir()
    monkeypatch.setenv("WIN_MCP_TEST_DENY_ROOT", str(denied_dir))

    base_file = tmp_path / "policy.yaml"
    base_file.write_text(
        f"""
self_directory_access: data_only
workspace_roots:
  - alias: ws
    path: '{tmp_path}'
deny_absolute_prefixes:
  - '%USERPROFILE%\\AppData'
  - '%WIN_MCP_TEST_DENY_ROOT%\\sub'
""".strip()
        + "\n",
        encoding="utf-8",
    )

    pol = load_policy(base_file)
    expected_appdata = str(Path(os.path.expandvars(r"%USERPROFILE%\AppData")).expanduser())
    expected_custom = str((denied_dir / "sub").expanduser())

    assert expected_appdata in pol.deny_absolute_prefixes
    assert expected_custom in pol.deny_absolute_prefixes

    target = denied_dir / "sub" / "secret.txt"
    with pytest.raises(PathGuardError) as exc:
        resolve_absolute(pol, str(target), must_exist=False, for_write=False)
    assert exc.value.code == "DENIED_PREFIX"


def test_explicit_load_policy_path_isolated_from_repo_local_policy(tmp_path: Path):
    """显式传入 path 且未传 local_path 时，不得读取仓库的 config/policy.local.yaml。"""
    custom_root = tmp_path / "isolated_root"
    custom_root.mkdir()
    custom_file = tmp_path / "custom_policy.yaml"
    _write_base_policy(custom_file, access="data_only", root_path=str(custom_root))

    pol = load_policy(custom_file)
    assert [(r.alias, r.path) for r in pol.roots] == [("base_ws", custom_root)]
    assert pol.write_protected_files == (Path(os.path.realpath(custom_file)),)
    assert Path(os.path.realpath(POLICY_LOCAL_PATH)) not in pol.write_protected_files


def test_data_only_write_protects_local_policy_even_when_missing(tmp_path: Path, monkeypatch):
    # 1. 显式传入不存在的 local_path
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    base_file = cfg_dir / "policy.yaml"
    missing_local = cfg_dir / "policy.local.yaml"
    _write_base_policy(base_file, access="data_only", root_path=str(tmp_path))

    pol = load_policy(base_file, local_path=missing_local)
    assert Path(os.path.realpath(base_file)) in pol.write_protected_files
    assert Path(os.path.realpath(missing_local)) in pol.write_protected_files

    with pytest.raises(PathGuardError) as exc:
        resolve_absolute(pol, str(missing_local), must_exist=False, for_write=True)
    assert exc.value.code == "WRITE_PROTECTED_FILE"

    # 2. 默认 load_policy() 路径（未传参）在 data_only 下同样保护未创建的 POLICY_LOCAL_PATH
    monkeypatch.setattr(policy_mod, "POLICY_PATH", base_file)
    monkeypatch.setattr(policy_mod, "POLICY_LOCAL_PATH", missing_local)
    default_pol = load_policy()
    assert Path(os.path.realpath(base_file)) in default_pol.write_protected_files
    assert Path(os.path.realpath(missing_local)) in default_pol.write_protected_files

    with pytest.raises(PathGuardError) as exc_default:
        resolve_absolute(default_pol, str(missing_local), must_exist=False, for_write=True)
    assert exc_default.value.code == "WRITE_PROTECTED_FILE"


def test_inspect_tui_read_policy_summary_merges_local_policy(tmp_path: Path):
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    (cfg_dir / "policy.yaml").write_text(
        """
self_directory_access: unrestricted
workspace_roots:
  - alias: dev
    path: '..'
rate_limits:
  read_per_minute: 120
  write_per_minute: 60
  exec_per_minute: 30
""".strip()
        + "\n",
        encoding="utf-8",
    )
    (cfg_dir / "policy.local.yaml").write_text(
        """
self_directory_access: data_only
workspace_roots:
  - alias: work
    path: 'D:\\work'
rate_limits:
  exec_per_minute: 45
""".strip()
        + "\n",
        encoding="utf-8",
    )

    summary = _read_policy_summary(tmp_path)
    assert summary["access_mode"] == "data_only"
    assert summary["roots"] == [("work", r"D:\work")]
    assert summary["rate_limits"] == {
        "read_per_minute": 120,
        "write_per_minute": 60,
        "exec_per_minute": 45,
    }


def test_runtime_policy_hot_reload_and_invalid_yaml_fallback(tmp_path: Path):
    import time

    from win_mcp.guards.rate_limit import RateLimiter
    from win_mcp.runtime import Runtime
    from win_mcp.settings import load_settings

    base_file = tmp_path / "policy.yaml"
    local_file = tmp_path / "policy.local.yaml"
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    _write_base_policy(base_file, access="data_only", root_path=str(ws_dir))

    initial = load_policy(base_file, local_path=local_file)
    rt = Runtime(
        settings=load_settings(),
        policy=initial,
        limiter=RateLimiter(initial.rate_limits),
        policy_source=(base_file, local_file),
    )
    assert rt.policy.limits.max_read_chars == 12000
    assert rt.reload_policy_if_changed() is False

    # 新增 policy.local.yaml 后触发热加载
    time.sleep(0.02)
    local_file.write_text(
        "limits:\n  max_read_chars: 90000\nrate_limits:\n  read_per_minute: 500\n",
        encoding="utf-8",
    )
    assert rt.reload_policy_if_changed() is True
    assert rt.policy.limits.max_read_chars == 90000
    assert rt.policy.rate_limits.read_per_minute == 500
    assert rt.reload_policy_if_changed() is False

    # 写坏 policy.local.yaml 时回退保留旧策略，不崩溃
    time.sleep(0.02)
    local_file.write_text("workspace_roots: [invalid\n", encoding="utf-8")
    assert rt.reload_policy_if_changed() is False
    assert rt.policy.limits.max_read_chars == 90000
