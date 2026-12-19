"""热重载配置与 uvicorn.run 启动参数测试。"""

from __future__ import annotations

from pathlib import Path

import pytest
import uvicorn

import win_mcp.main as main_mod
from win_mcp.settings import DATA_DIR, PROJECT_ROOT, load_settings


def test_load_settings_reload_default_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MCP_RELOAD", raising=False)
    settings = load_settings()
    assert settings.reload is False


@pytest.mark.parametrize("raw", ["false", "0", "False", "no", "off"])
def test_load_settings_reload_false(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv("MCP_RELOAD", raw)
    settings = load_settings()
    assert settings.reload is False


@pytest.mark.parametrize("raw", ["true", "1", "TRUE", "yes", "on"])
def test_load_settings_reload_true(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv("MCP_RELOAD", raw)
    settings = load_settings()
    assert settings.reload is True


def test_main_uvicorn_run_with_reload_enabled(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("MCP_RELOAD", "true")

    captured_run: dict[str, object] = {}
    captured_audit: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def _fake_uvicorn_run(*args: object, **kwargs: object) -> None:
        captured_run["args"] = args
        captured_run["kwargs"] = kwargs

    def _fake_write_audit(*args: object, **kwargs: object) -> None:
        captured_audit.append((args, kwargs))

    monkeypatch.setattr(uvicorn, "run", _fake_uvicorn_run)
    monkeypatch.setattr(main_mod.audit, "write_audit", _fake_write_audit)

    main_mod.main()

    assert captured_run["args"] == ("win_mcp.main:app",)
    kwargs = captured_run["kwargs"]
    assert isinstance(kwargs, dict)
    assert kwargs["reload"] is True
    assert kwargs["reload_dirs"] == [str(PROJECT_ROOT / "src"), str(PROJECT_ROOT / "config")]
    assert kwargs["reload_includes"] == ["*.py", "*.yaml"]
    assert kwargs["reload_delay"] == 1.0
    assert kwargs["timeout_keep_alive"] == 120
    assert kwargs["timeout_graceful_shutdown"] == 10

    # 确保绝不监听项目根目录或 data/ 目录
    watched_paths = [Path(p).resolve() for p in kwargs["reload_dirs"]]
    assert PROJECT_ROOT.resolve() not in watched_paths
    assert DATA_DIR.resolve() not in watched_paths
    for p in watched_paths:
        assert not str(DATA_DIR.resolve()).startswith(str(p))

    assert len(captured_audit) == 1
    audit_args, audit_kwargs = captured_audit[0]
    assert audit_args[0] == "server_start"
    assert audit_kwargs["extra"]["reload"] is True

    out = capsys.readouterr().out
    assert "热重载" in out and "开启" in out


def test_main_uvicorn_run_with_reload_disabled(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("MCP_RELOAD", raising=False)

    captured_run: dict[str, object] = {}
    captured_audit: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def _fake_uvicorn_run(*args: object, **kwargs: object) -> None:
        captured_run["args"] = args
        captured_run["kwargs"] = kwargs

    def _fake_write_audit(*args: object, **kwargs: object) -> None:
        captured_audit.append((args, kwargs))

    monkeypatch.setattr(uvicorn, "run", _fake_uvicorn_run)
    monkeypatch.setattr(main_mod.audit, "write_audit", _fake_write_audit)

    main_mod.main()

    assert captured_run["args"] == (main_mod.app,)
    kwargs = captured_run["kwargs"]
    assert isinstance(kwargs, dict)
    assert kwargs["timeout_keep_alive"] == 120
    assert kwargs["timeout_graceful_shutdown"] == 10
    assert "reload" not in kwargs
    assert "reload_dirs" not in kwargs
    assert "reload_includes" not in kwargs
    assert "reload_delay" not in kwargs

    assert len(captured_audit) == 1
    audit_args, audit_kwargs = captured_audit[0]
    assert audit_args[0] == "server_start"
    assert audit_kwargs["extra"]["reload"] is False
    assert audit_kwargs["extra"]["timeout_keep_alive"] == 120
    assert audit_kwargs["extra"]["sse_ping_seconds"] == 8.0

    out = capsys.readouterr().out
    assert "热重载" in out and "关闭" in out


def test_keep_alive_and_sse_ping_settings_and_app_wiring(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sse_starlette.sse import EventSourceResponse
    from win_mcp.settings import SettingsError

    orig_ping = EventSourceResponse.DEFAULT_PING_INTERVAL
    try:
        monkeypatch.setenv("MCP_TIMEOUT_KEEP_ALIVE", "180")
        monkeypatch.setenv("MCP_SSE_PING_SECONDS", "6.5")
        s = load_settings()
        assert s.timeout_keep_alive == 180
        assert s.sse_ping_seconds == 6.5

        main_mod.AppBuilder(s)
        assert EventSourceResponse.DEFAULT_PING_INTERVAL == 6.5

        # 0 表示沿用 sse-starlette 当前默认值，不覆盖为 0
        monkeypatch.setenv("MCP_SSE_PING_SECONDS", "0")
        s_zero = load_settings()
        assert s_zero.sse_ping_seconds == 0.0
        EventSourceResponse.DEFAULT_PING_INTERVAL = 15
        main_mod.AppBuilder(s_zero)
        assert EventSourceResponse.DEFAULT_PING_INTERVAL == 15

        # 过小值受下限保护；负数 SSE 心跳应报错
        monkeypatch.setenv("MCP_TIMEOUT_KEEP_ALIVE", "1")
        assert load_settings().timeout_keep_alive == 5

        monkeypatch.setenv("MCP_SSE_PING_SECONDS", "-1")
        with pytest.raises(SettingsError):
            load_settings()
    finally:
        EventSourceResponse.DEFAULT_PING_INTERVAL = orig_ping
