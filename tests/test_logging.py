"""日志系统单元测试：毫秒时间戳、按日安全落盘、脱敏、Uvicorn 透传、断连与 lifespan 观测。"""

from __future__ import annotations

import asyncio
import logging
import os
import pickle
import re
from datetime import date
from pathlib import Path

import pytest
import uvicorn
from starlette.testclient import TestClient

import win_mcp.main as main_mod
from win_mcp.ops import logging_setup
from win_mcp.server.middleware import BodySizeLimitMiddleware, RequestContextMiddleware
from win_mcp.settings import load_settings

_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\b")


@pytest.fixture()
def restore_logging(monkeypatch: pytest.MonkeyPatch):
    """保存并恢复全局 logging 状态，避免 dictConfig 与宿主颜色环境变量影响测试。"""
    monkeypatch.delenv("WIN_MCP_FORCE_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    root = logging.getLogger()
    orig_root_handlers = list(root.handlers)
    orig_root_level = root.level
    tracked_names = (
        "uvicorn",
        "uvicorn.error",
        "uvicorn.access",
        "win_mcp",
        "fastmcp",
        "mcp",
        "httpx",
        "httpcore",
        "watchfiles",
    )
    orig_states = {
        name: (
            list(logging.getLogger(name).handlers),
            logging.getLogger(name).level,
            logging.getLogger(name).propagate,
        )
        for name in tracked_names
    }
    try:
        yield
    finally:
        # 关闭测试期间新建的 SafeDailyFileHandler 句柄，释放 Windows 文件锁
        for h in list(root.handlers):
            if h not in orig_root_handlers:
                root.removeHandler(h)
                h.close()
        root.handlers = orig_root_handlers
        root.setLevel(orig_root_level)
        for name, (handlers, level, propagate) in orig_states.items():
            lg = logging.getLogger(name)
            for h in list(lg.handlers):
                if h not in handlers:
                    lg.removeHandler(h)
                    h.close()
            lg.handlers = handlers
            lg.setLevel(level)
            lg.propagate = propagate


def test_format_timestamp_has_milliseconds_without_tz_clutter() -> None:
    ts = logging_setup.format_timestamp()
    assert _TS_RE.fullmatch(ts), f"时间戳格式不符合预期: {ts}"


def test_redact_log_text_masks_secrets_without_breaking_error_codes() -> None:
    raw = (
        'GET /auth/callback?code=secret_code_123&state=st_abc&ok=1 '
        'Authorization="Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig" '
        'ghp_1234567890abcdef1234567890 sk-abcdefghijklmnop1234 '
        'error_code=NOT_FOUND status_code=401 client_secret=topsecret'
    )
    cleaned = logging_setup.redact_log_text(raw)
    assert "secret_code_123" not in cleaned
    assert "st_abc" not in cleaned
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned
    assert "ghp_1234567890" not in cleaned
    assert "sk-abcdefghijklmnop" not in cleaned
    assert "topsecret" not in cleaned
    assert "code=***" in cleaned
    assert "state=***" in cleaned
    assert "ok=1" in cleaned
    assert "Bearer ***" in cleaned
    assert "error_code=NOT_FOUND" in cleaned
    assert "status_code=401" in cleaned


def test_formatters_strip_ansi_in_file_mode_and_redact_access_query() -> None:
    default_fmt = logging_setup.UvicornDefaultFormatter(
        fmt=logging_setup.DEFAULT_LOG_FORMAT, use_colors=False
    )
    rec = logging.LogRecord(
        name="win_mcp.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="\x1b[32mhello\x1b[0m Bearer supersecrettoken1234",
        args=(),
        exc_info=None,
    )
    out = default_fmt.format(rec)
    assert _TS_RE.match(out)
    assert " | INFO | pid=" in out
    assert " | INFO  |" not in out
    assert "INFO:" not in out
    assert "\x1b" not in out
    assert "supersecrettoken1234" not in out
    assert "Bearer ***" in out

    access_fmt = logging_setup.UvicornAccessFormatter(
        fmt=logging_setup.ACCESS_LOG_FORMAT, use_colors=False
    )
    access_rec = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='%s - "%s %s HTTP/%s" %d',
        args=("127.0.0.1:54321", "GET", "/auth/callback?code=mysecret&state=xyz", "1.1", 302),
        exc_info=None,
    )
    access_out = access_fmt.format(access_rec)
    assert _TS_RE.match(access_out)
    assert " | INFO | pid=" in access_out
    assert " | INFO  |" not in access_out
    assert "\x1b" not in access_out
    assert "mysecret" not in access_out
    assert "xyz" not in access_out
    assert "/auth/callback?code=***&state=***" in access_out
    assert "302 Found" in access_out


def test_console_formatter_is_compact_aligned_without_pid_and_colorizes_http() -> None:
    console_fmt = logging_setup.UvicornDefaultFormatter(
        fmt=logging_setup.CONSOLE_LOG_FORMAT, use_colors=True, compact_time=True
    )
    rec = logging.LogRecord(
        name="win_mcp.http",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="POST /mcp/v1 -> 200 (8.2ms, 3.0KB) client=192.178.10.36 req=req_03185b9d33",
        args=(),
        exc_info=None,
    )
    colored_out = console_fmt.format(rec)
    assert "\x1b[" in colored_out

    plain_fmt = logging_setup.UvicornDefaultFormatter(
        fmt=logging_setup.CONSOLE_LOG_FORMAT, use_colors=False, compact_time=True
    )
    plain_out = plain_fmt.format(rec)
    assert re.match(r"^\d{2}:\d{2}:\d{2}\.\d{3} INFO http\s+POST /mcp/v1 -> 200", plain_out)
    assert "pid=" not in plain_out
    assert "INFO  " not in plain_out
    assert "2026-" not in plain_out


def test_console_suppresses_stateless_session_noise_and_duplicate_access_but_keeps_in_file(
    tmp_path: Path,
    restore_logging: None,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("WIN_MCP_FORCE_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    logging_setup.configure_logging(
        log_dir=tmp_path,
        log_level="info",
        file_log_level="debug",
        retention_days=7,
        install_hooks=False,
    )

    logging.getLogger("mcp.server.streamable_http").info("Terminating session: None")
    logging.getLogger("mcp.server.streamable_http_manager").info(
        "StreamableHTTP session manager started"
    )
    logging.getLogger("uvicorn.error").info("Waiting for application startup.")
    logging.getLogger("uvicorn.error").info("Application startup complete.")
    logging.getLogger("uvicorn.access").info(
        '%s - "%s %s HTTP/%s" %d',
        "127.0.0.1:50000",
        "POST",
        "/mcp/v1",
        "1.1",
        200,
    )
    logging.getLogger("win_mcp.http").info(
        "POST /mcp/v1 -> 200 (5.1ms, 1.2KB) client=127.0.0.1 req=req_abc1234567"
    )

    captured = capsys.readouterr()
    assert "Terminating session: None" not in captured.err
    assert "StreamableHTTP session manager started" not in captured.err
    assert "Waiting for application startup." not in captured.err
    assert "Application startup complete." not in captured.err
    assert 'POST /mcp/v1 HTTP/1.1" 200' not in captured.out
    assert "POST /mcp/v1 -> 200" in captured.err

    content = logging_setup.current_log_path(tmp_path / "server").read_text(encoding="utf-8")
    assert "Terminating session: None" in content
    assert "StreamableHTTP session manager started" in content
    assert "Waiting for application startup." in content
    assert "Application startup complete." in content
    assert "/mcp/v1 HTTP/1.1" in content
    assert "POST /mcp/v1 -> 200" in content
    assert logging_setup.shorten_logger_name("mcp.server.streamable_http_manager") == "mcp.mgr"
    assert len(logging_setup.shorten_logger_name("very_long_third_party_module_name")) <= 9


def test_safe_daily_file_handler_rollover_cleanup_and_selective_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fsync_calls: list[int] = []
    monkeypatch.setattr(os, "fsync", lambda fd: fsync_calls.append(fd))

    # 预置旧文件与非按日文件
    server_dir = tmp_path / "server"
    server_dir.mkdir(parents=True, exist_ok=True)
    old_expired = server_dir / "server-2026-11-01.log"
    old_keep = server_dir / "server-2026-12-06.log"
    crash_file = tmp_path / "crash.log"
    for p in (old_expired, old_keep, crash_file):
        p.write_text("existing\n", encoding="utf-8")

    day_state = {"today": date(2026, 12, 8)}
    handler = logging_setup.SafeDailyFileHandler(
        log_dir=server_dir,
        prefix="server",
        retention_days=3,
    )
    handler.setFormatter(
        logging_setup.UvicornDefaultFormatter(
            fmt=logging_setup.DEFAULT_LOG_FORMAT, use_colors=False
        )
    )
    monkeypatch.setattr(handler, "_today", lambda: day_state["today"])

    try:
        info_rec = logging.LogRecord("win_mcp.t", logging.INFO, __file__, 1, "day1 info", (), None)
        handler.emit(info_rec)
        assert len(fsync_calls) == 0

        err_rec = logging.LogRecord("win_mcp.t", logging.ERROR, __file__, 2, "day1 err", (), None)
        handler.emit(err_rec)
        assert len(fsync_calls) == 1

        # 过期清理应删掉 11-01，保留 12-06 与 crash.log
        assert not old_expired.exists()
        assert old_keep.exists()
        assert crash_file.exists()

        day1_file = server_dir / "server-2026-12-08.log"
        assert day1_file.exists()
        lines1 = day1_file.read_text(encoding="utf-8").splitlines()
        assert len(lines1) == 2
        assert all(_TS_RE.match(line) for line in lines1)

        # 跨天：直接切换新文件名，不重命名旧文件，且顺便清理掉此时过期的 12-06
        day_state["today"] = date(2026, 12, 9)
        day2_rec = logging.LogRecord("win_mcp.t", logging.INFO, __file__, 3, "day2 info", (), None)
        handler.emit(day2_rec)

        day2_file = server_dir / "server-2026-12-09.log"
        assert day1_file.exists()
        assert day2_file.exists()
        assert not old_keep.exists()
        assert crash_file.exists()
        assert "day2 info" in day2_file.read_text(encoding="utf-8")
    finally:
        handler.close()


def test_safe_daily_file_handler_rolls_by_size_without_rename_and_caps_max_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server_dir = tmp_path / "server"
    server_dir.mkdir(parents=True, exist_ok=True)
    fixed_day = date(2026, 12, 8)
    handler = logging_setup.SafeDailyFileHandler(
        log_dir=server_dir,
        prefix="server",
        retention_days=14,
        max_bytes=220,
        max_files=3,
    )
    handler.setFormatter(
        logging_setup.UvicornDefaultFormatter(
            fmt=logging_setup.DEFAULT_LOG_FORMAT, use_colors=False
        )
    )
    monkeypatch.setattr(handler, "_today", lambda: fixed_day)

    # 断言绝不会触发 os.rename / os.replace（避免 Windows 多进程热重载锁冲突）
    monkeypatch.setattr(os, "rename", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("no rename")))
    monkeypatch.setattr(os, "replace", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("no replace")))

    try:
        for i in range(12):
            rec = logging.LogRecord(
                "win_mcp.size",
                logging.DEBUG,
                __file__,
                i,
                f"seq={i:02d} " + ("x" * 70),
                (),
                None,
            )
            handler.emit(rec)
    finally:
        handler.close()

    files = sorted(p.name for p in server_dir.glob("server-2026-12-08*.log"))
    # 最多保留 max_files=3 个分片，最旧分片已被淘汰
    assert len(files) == 3
    assert "server-2026-12-08.log" not in files
    # 每个分片都不超过 220 字节上限
    for name in files:
        assert (server_dir / name).stat().st_size <= 220
    # 最新写入的 seq=11 落在最后一个分片里
    assert "seq=11" in (server_dir / files[-1]).read_text(encoding="utf-8")


def test_dual_level_routing_console_info_file_debug_and_suppresses_noisy_third_party(
    tmp_path: Path, restore_logging: None, capsys: pytest.CaptureFixture[str]
) -> None:
    logging_setup.configure_logging(
        log_dir=tmp_path,
        log_level="info",
        file_log_level="debug",
        retention_days=7,
        install_hooks=False,
    )

    logging.getLogger("win_mcp.http").debug("debug-only-in-file")
    logging.getLogger("win_mcp.http").info("info-in-both")
    logging.getLogger("fastmcp.server").debug("fastmcp-debug-in-file")
    logging.getLogger("mcp.server.streamable_http").debug("mcp-debug-in-file")
    # 高频底层库 DEBUG/INFO 必须被压制，避免把日志文件刷爆
    logging.getLogger("httpcore.connection").debug("httpcore-noise")
    logging.getLogger("httpx").info("httpx-noise")
    logging.getLogger("watchfiles.main").info("watchfiles-noise")

    captured = capsys.readouterr()
    assert "info-in-both" in captured.err
    assert "debug-only-in-file" not in captured.err
    assert "fastmcp-debug-in-file" not in captured.err
    assert "mcp-debug-in-file" not in captured.err

    content = logging_setup.current_log_path(tmp_path / "server").read_text(encoding="utf-8")
    assert "info-in-both" in content
    assert "debug-only-in-file" in content
    assert "fastmcp-debug-in-file" in content
    assert "mcp-debug-in-file" in content
    assert "httpcore-noise" not in content
    assert "httpx-noise" not in content
    assert "watchfiles-noise" not in content


def test_trim_crash_log_if_needed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(logging_setup, "CRASH_LOG_MAX_BYTES", 500)
    monkeypatch.setattr(logging_setup, "CRASH_LOG_TRIM_BYTES", 150)
    crash_file = tmp_path / "crash.log"
    lines = [f"line-{i:03d} " + ("a" * 30) for i in range(30)]
    crash_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert crash_file.stat().st_size > 500

    logging_setup._trim_crash_log_if_needed(crash_file)
    trimmed = crash_file.read_text(encoding="utf-8")
    assert trimmed.startswith("[crash.log trimmed on startup]\n")
    assert "line-029" in trimmed
    assert "line-000" not in trimmed
    assert crash_file.stat().st_size < 300


def test_build_uvicorn_log_config_is_pickleable_and_persists_all_loggers(
    tmp_path: Path, restore_logging: None
) -> None:
    cfg = logging_setup.build_uvicorn_log_config(log_dir=tmp_path, log_level="info", retention_days=7)
    # Windows 热重载 spawn 子进程要求 log_config 可 pickle
    restored = pickle.loads(pickle.dumps(cfg))
    assert restored == cfg

    logging_setup.configure_logging(
        log_dir=tmp_path, log_level="info", retention_days=7, install_hooks=False
    )

    # 模拟 FastMCP 重新挂回独立 handler，再验证收编
    fm_logger = logging.getLogger("fastmcp")
    fm_logger.propagate = False
    fm_logger.addHandler(logging.NullHandler())
    logging_setup.reconcile_fastmcp_logger("info")
    assert fm_logger.propagate is True
    assert fm_logger.handlers == []

    logging.getLogger("win_mcp.auth").warning("auth test msg")
    logging.getLogger("fastmcp.server").info("fastmcp test msg")
    logging.getLogger("mcp.server.streamable_http").info("mcp sdk test msg")
    logging.getLogger("uvicorn.access").info(
        '%s - "%s %s HTTP/%s" %d',
        "127.0.0.1:50000",
        "POST",
        "/mcp/v1?token=leakme",
        "1.1",
        200,
    )

    log_file = logging_setup.current_log_path(tmp_path / "server")
    assert log_file.exists()
    content = log_file.read_text(encoding="utf-8")
    lines = [line for line in content.splitlines() if line.strip()]
    assert all(_TS_RE.match(line) for line in lines)

    # 每条消息只出现一次（无重复传播）
    assert content.count("auth test msg") == 1
    assert content.count("fastmcp test msg") == 1
    assert content.count("mcp sdk test msg") == 1
    assert "leakme" not in content
    assert "/mcp/v1?token=***" in content


def test_settings_loads_log_dir_and_retention(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("MCP_LOG_DIR", str(tmp_path / "custom_logs"))
    monkeypatch.setenv("MCP_LOG_RETENTION_DAYS", "30")
    monkeypatch.setenv("MCP_FILE_LOG_LEVEL", "debug")
    monkeypatch.setenv("MCP_LOG_MAX_MB", "25")
    monkeypatch.setenv("MCP_LOG_MAX_FILES", "8")
    s = load_settings()
    assert s.log_dir == tmp_path / "custom_logs"
    assert s.log_retention_days == 30
    assert s.log_level == "info"
    assert s.file_log_level == "debug"
    assert s.log_max_bytes == 25 * 1024 * 1024
    assert s.log_max_files == 8

    monkeypatch.setenv("MCP_LOG_RETENTION_DAYS", "0")
    monkeypatch.setenv("MCP_LOG_MAX_MB", "0")
    monkeypatch.setenv("MCP_LOG_MAX_FILES", "0")
    s2 = load_settings()
    assert s2.log_retention_days == 1
    assert s2.log_max_bytes == 1024 * 1024
    assert s2.log_max_files == 1


def test_main_passes_log_config_to_uvicorn(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("MCP_LOG_DIR", str(tmp_path))
    monkeypatch.setenv("MCP_LOG_RETENTION_DAYS", "10")
    monkeypatch.setenv("MCP_LOG_MAX_MB", "12")
    monkeypatch.setenv("MCP_LOG_MAX_FILES", "6")
    monkeypatch.delenv("MCP_RELOAD", raising=False)
    monkeypatch.delenv("MCP_LOG_LEVEL", raising=False)
    monkeypatch.delenv("MCP_FILE_LOG_LEVEL", raising=False)

    captured: dict[str, object] = {}
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: captured.update({"args": a, "kwargs": kw}))
    monkeypatch.setattr(main_mod.audit, "write_audit", lambda *a, **kw: None)

    main_mod.main()

    kwargs = captured["kwargs"]
    assert isinstance(kwargs, dict)
    # 终端 info + 文件 debug 时，uvicorn.run 的 logger 有效级别必须为 debug，避免被 uvicorn 覆盖回 info
    assert kwargs["log_level"] == "debug"
    assert "log_config" in kwargs
    log_cfg = kwargs["log_config"]
    assert isinstance(log_cfg, dict)
    assert log_cfg["handlers"]["console_default"]["level"] == "INFO"
    assert log_cfg["handlers"]["file_default"]["level"] == "DEBUG"
    assert log_cfg["handlers"]["file_default"]["log_dir"] == str(tmp_path / "server")
    assert log_cfg["handlers"]["file_default"]["retention_days"] == 10
    assert log_cfg["handlers"]["file_default"]["max_bytes"] == 12 * 1024 * 1024
    assert log_cfg["handlers"]["file_default"]["max_files"] == 6
    assert pickle.dumps(log_cfg)

    out = capsys.readouterr().out
    assert "终端=info / 文件=debug" in out
    assert "日志文件" in out
    assert str(tmp_path / "server") in out


def test_request_context_middleware_logs_disconnect_and_status(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="win_mcp.http")

    async def _cancel_mid_response(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"part1", "more_body": True})
        raise asyncio.CancelledError()

    mw_cancel = RequestContextMiddleware(_cancel_mid_response)
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/mcp/v1",
        "raw_path": b"/mcp/v1",
        "query_string": b"",
        "headers": [
            (b"x-forwarded-for", b"203.0.113.10"),
            (b"mcp-session-id", b"sess_1234567890abcdef"),
        ],
        "client": ("127.0.0.1", 55555),
    }

    async def _noop_receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _noop_send(message):
        return None

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(mw_cancel(scope, _noop_receive, _noop_send))

    assert any(
        r.levelno == logging.WARNING
        and "HTTP DISCONNECTED (mid-response, cancelled)" in r.getMessage()
        and "203.0.113.10" in r.getMessage()
        and "sess_1234567..." in r.getMessage()
        for r in caplog.records
    )

    # http.disconnect 中断场景
    caplog.clear()

    async def _disconnect_mid_stream(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"chunk", "more_body": True})
        await receive()  # 收到 http.disconnect 后提前返回，未发 more_body=False

    mw_disc = RequestContextMiddleware(_disconnect_mid_stream)

    async def _disc_receive():
        return {"type": "http.disconnect"}

    asyncio.run(mw_disc(scope, _disc_receive, _noop_send))
    assert any(
        r.levelno == logging.WARNING
        and "HTTP DISCONNECTED (mid-response, http.disconnect)" in r.getMessage()
        for r in caplog.records
    )


def test_body_size_limit_stream_overflow_logs_and_audits(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="win_mcp.http")
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        "win_mcp.server.middleware.audit.write_audit",
        lambda event, **kw: audit_calls.append({"event": event, **kw}),
    )

    async def _read_all(scope, receive, send):
        while True:
            msg = await receive()
            if not msg.get("more_body", False):
                break

    mw = BodySizeLimitMiddleware(_read_all, max_body_bytes=10)
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/mcp/v1",
        "headers": [],
    }
    sent: list[dict[str, object]] = []
    chunks = [
        {"type": "http.request", "body": b"123456", "more_body": True},
        {"type": "http.request", "body": b"789012", "more_body": False},
    ]

    async def _recv():
        return chunks.pop(0)

    async def _send(msg):
        sent.append(msg)

    asyncio.run(mw(scope, _recv, _send))
    assert any(m.get("status") == 413 for m in sent)
    assert any("HTTP 413" in r.getMessage() for r in caplog.records)
    assert len(audit_calls) == 1
    assert audit_calls[0]["error_code"] == "413"


def test_app_lifespan_logs_startup_and_shutdown(
    workspace, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="win_mcp.main")
    app = main_mod.create_app()
    with TestClient(app) as client:
        resp = client.get("/healthz")
        assert resp.status_code == 200

    messages = [r.getMessage() for r in caplog.records]
    assert any("ASGI lifespan startup" in m for m in messages)
    assert any("ASGI lifespan shutdown" in m and "uptime_s=" in m for m in messages)


def test_request_context_middleware_logs_stage_timing_and_slow_warning(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import win_mcp.server.middleware as mw_mod

    caplog.set_level(logging.DEBUG, logger="win_mcp.http")

    async def _echo_app(scope, receive, send):
        msg = await receive()
        assert msg["type"] == "http.request"
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok", "more_body": False})

    mw = RequestContextMiddleware(_echo_app)
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/mcp/v1",
        "raw_path": b"/mcp/v1",
        "query_string": b"",
        "headers": [],
        "client": ("127.0.0.1", 55555),
    }

    async def _recv():
        return {"type": "http.request", "body": b'{"jsonrpc":"2.0"}', "more_body": False}

    async def _send(_msg):
        return None

    asyncio.run(mw(scope, _recv, _send))
    debug_msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.DEBUG]
    assert any(
        "HTTP TIMING:" in m
        and "first_body_ms=" in m
        and "body_done_ms=" in m
        and "resp_start_ms=" in m
        and "first_chunk_ms=" in m
        and "body_bytes=17(1chunks)" in m
        for m in debug_msgs
    )

    # 模拟超过慢请求阈值，验证升级为 WARNING
    caplog.clear()
    monkeypatch.setattr(mw_mod, "SLOW_REQUEST_WARN_MS", 0.0)
    asyncio.run(mw(scope, _recv, _send))
    warn_msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("SLOW HTTP TIMING:" in m and "phase=normal" in m for m in warn_msgs)


def test_classify_timing_phase_distinguishes_inbound_stall_auth_and_handler(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import win_mcp.server.middleware as mw_mod

    # 1) 纯函数单测：覆盖首块卡顿、多块传输卡顿、前置鉴权阻塞、业务 handler 慢、正常请求
    t0 = 1000.0
    # 单 chunk 首块等待 16.8s，服务端 5ms -> inbound_body_stall
    assert (
        mw_mod._classify_timing_phase(t0, t0 + 0.004, t0 + 16.862, t0 + 16.862, 16871.0)
        == "inbound_body_stall"
    )
    # 首块很快，续块等 27.6s，服务端 3ms -> inbound_body_stall
    assert (
        mw_mod._classify_timing_phase(t0, t0 + 0.004, t0 + 0.005, t0 + 27.693, 27696.0)
        == "inbound_body_stall"
    )
    # 进入 receive() 前就花了 6s（鉴权阻塞），读体 2ms，服务端 5ms -> auth_or_headers
    assert (
        mw_mod._classify_timing_phase(t0, t0 + 6.0, t0 + 6.002, t0 + 6.002, 6007.0)
        == "auth_or_headers"
    )
    # 收完 body 只花 4ms，服务端长命令执行 25s -> handler
    assert (
        mw_mod._classify_timing_phase(t0, t0 + 0.004, t0 + 0.004, t0 + 0.004, 25004.0)
        == "handler"
    )
    # 全部很快 -> normal
    assert (
        mw_mod._classify_timing_phase(t0, t0 + 0.003, t0 + 0.004, t0 + 0.004, 12.0)
        == "normal"
    )
    # 未收完 body 即断连：等待 receive 超阈值 -> inbound_body_stall
    assert mw_mod._classify_timing_phase(t0, t0 + 0.003, None, None, 4000.0) == "inbound_body_stall"
    # 未进入 receive 前鉴权阶段已超时断连 -> auth_or_headers
    assert mw_mod._classify_timing_phase(t0, t0 + 4.5, None, None, 4510.0) == "auth_or_headers"

    # 2) 中间件集成验证：即使总耗时未超 SLOW_REQUEST_WARN_MS，入站读体卡顿仍升级 WARNING
    monkeypatch.setattr(mw_mod, "SLOW_REQUEST_WARN_MS", 15000.0)
    monkeypatch.setattr(mw_mod, "INBOUND_BODY_STALL_WARN_MS", 50.0)
    caplog.set_level(logging.WARNING, logger="win_mcp.http")

    async def _fast_app(scope, receive, send):
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok", "more_body": False})

    async def _stalled_recv():
        await asyncio.sleep(0.08)
        return {"type": "http.request", "body": b'{"jsonrpc":"2.0"}', "more_body": False}

    async def _noop_send(_msg):
        return None

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/mcp/v1",
        "raw_path": b"/mcp/v1",
        "query_string": b"",
        "headers": [],
        "client": ("127.0.0.1", 55555),
    }
    asyncio.run(RequestContextMiddleware(_fast_app)(scope, _stalled_recv, _noop_send))
    warn_msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("SLOW HTTP TIMING:" in m and "phase=inbound_body_stall" in m for m in warn_msgs)

    # 3) 中间件集成验证：前置鉴权阻塞（receive() 前卡顿）触发 SLOW 且标注 phase=auth_or_headers
    caplog.clear()
    monkeypatch.setattr(mw_mod, "SLOW_REQUEST_WARN_MS", 50.0)

    async def _slow_auth_app(scope, receive, send):
        await asyncio.sleep(0.08)
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok", "more_body": False})

    async def _fast_recv():
        return {"type": "http.request", "body": b'{"jsonrpc":"2.0"}', "more_body": False}

    asyncio.run(RequestContextMiddleware(_slow_auth_app)(scope, _fast_recv, _noop_send))
    warn_msgs_auth = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("SLOW HTTP TIMING:" in m and "phase=auth_or_headers" in m for m in warn_msgs_auth)


def test_request_context_middleware_handles_client_disconnect_without_500(
    caplog: pytest.LogCaptureFixture,
) -> None:
    from starlette.requests import ClientDisconnect

    caplog.set_level(logging.WARNING, logger="win_mcp.http")

    async def _raise_disconnect(scope, receive, send):
        await receive()
        raise ClientDisconnect()

    mw = RequestContextMiddleware(_raise_disconnect)
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/mcp/v1",
        "raw_path": b"/mcp/v1",
        "query_string": b"",
        "headers": [],
        "client": ("127.0.0.1", 55555),
    }

    async def _disc_recv():
        return {"type": "http.disconnect"}

    async def _noop_send(_msg):
        return None

    # 不应向上抛出异常，也不应输出 ERROR
    asyncio.run(mw(scope, _disc_recv, _noop_send))
    assert not any(r.levelno >= logging.ERROR for r in caplog.records)
    assert any(
        r.levelno == logging.WARNING
        and "HTTP DISCONNECTED (mid-request, client_disconnect)" in r.getMessage()
        for r in caplog.records
    )

    # 若内层 SDK 捕获 ClientDisconnect 并返回 500，外层也降级为 WARNING 而非 ERROR
    caplog.clear()

    async def _sdk_caught_disconnect(scope, receive, send):
        await receive()
        await send({"type": "http.response.start", "status": 500, "headers": []})
        await send({"type": "http.response.body", "body": b"err", "more_body": False})

    mw2 = RequestContextMiddleware(_sdk_caught_disconnect)
    asyncio.run(mw2(scope, _disc_recv, _noop_send))
    assert not any(r.levelno >= logging.ERROR for r in caplog.records)
    assert any(
        r.levelno == logging.WARNING
        and "HTTP DISCONNECTED (mid-request, client_disconnect)" in r.getMessage()
        for r in caplog.records
    )

def test_cleanup_all_log_files_and_default_server_dir(
    tmp_path: Path,
    restore_logging: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(logging_setup, "LOG_DIR", tmp_path)
    handler = logging_setup.SafeDailyFileHandler(prefix="server")
    try:
        assert handler.log_dir == tmp_path / "server"
    finally:
        handler.close()

    server_dir = tmp_path / "server"
    tray_dir = tmp_path / "tray"
    audit_dir = tmp_path.parent / "audit_custom"
    tasks_dir = tmp_path.parent / "tasks_clean"
    for d in (server_dir, tray_dir, audit_dir, tasks_dir):
        d.mkdir(parents=True, exist_ok=True)

    today_str = date.today().strftime("%Y-%m-%d")
    # 故意放置同日基础文件与 .001/.002 分片，验证不会因字典序 ('0' < 'l') 误杀新分片
    (tray_dir / f"tray-{today_str}.log").write_text("base\n", encoding="utf-8")
    (tray_dir / f"tray-{today_str}.001.log").write_text("p1\n", encoding="utf-8")
    (tray_dir / f"tray-{today_str}.002.log").write_text("p2\n", encoding="utf-8")

    (audit_dir / "audit.jsonl").write_text('{"active":true}\n', encoding="utf-8")
    for idx in range(1, 6):
        (server_dir / f"server-{today_str}.{idx:03d}.log").write_text("srv\n", encoding="utf-8")
        (audit_dir / f"audit-20261210-00000{idx}.jsonl").write_text("au\n", encoding="utf-8")
        (tasks_dir / f"task_old_{idx}.log").write_text("tk\n", encoding="utf-8")

    logging_setup.cleanup_all_log_files(
        tmp_path,
        retention_days=14,
        max_files=2,
        audit_dir=audit_dir,
        task_dir=tasks_dir,
        keep_finished_tasks=2,
    )
    assert len(list(server_dir.glob("server-*.log"))) == 2
    remaining_tray = sorted(p.name for p in tray_dir.glob("tray-*.log"))
    assert remaining_tray == [f"tray-{today_str}.001.log", f"tray-{today_str}.002.log"]
    assert (audit_dir / "audit.jsonl").exists()
    assert len(list(audit_dir.glob("audit-*.jsonl"))) == 1
    assert len(list(tasks_dir.glob("*.log"))) == 2


def test_safe_daily_file_handler_concurrent_emit_and_rollover(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading

    server_dir = tmp_path / "server"
    server_dir.mkdir(parents=True, exist_ok=True)
    fixed_day = date(2026, 12, 10)
    handler = logging_setup.SafeDailyFileHandler(
        log_dir=server_dir,
        prefix="server",
        retention_days=14,
        max_bytes=200,
        max_files=5,
    )
    handler.setFormatter(
        logging_setup.UvicornDefaultFormatter(
            fmt=logging_setup.DEFAULT_LOG_FORMAT, use_colors=False
        )
    )
    monkeypatch.setattr(handler, "_today", lambda: fixed_day)

    errors: list[BaseException] = []
    monkeypatch.setattr(handler, "handleError", lambda _rec: errors.append(RuntimeError("emit error")))

    def _worker(tid: int) -> None:
        for i in range(25):
            rec = logging.LogRecord(
                "win_mcp.concurrent",
                logging.INFO,
                __file__,
                i,
                f"t={tid} i={i:02d} " + ("m" * 40),
                (),
                None,
            )
            handler.emit(rec)

    threads = [threading.Thread(target=_worker, args=(t,)) for t in range(4)]
    try:
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)
    finally:
        handler.close()

    assert not errors
    files = list(server_dir.glob("server-2026-12-10*.log"))
    assert 1 <= len(files) <= 5


def test_startup_cleanup_consolidated_in_lifespan_not_in_main(
    tmp_path: Path,
    workspace,
    restore_logging: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_LOG_DIR", str(tmp_path))
    monkeypatch.setenv("MCP_RELOAD", "true")
    monkeypatch.setattr(main_mod, "_is_test_env", lambda: False)

    events: list[str] = []
    monkeypatch.setattr(
        main_mod,
        "cleanup_all_log_files",
        lambda *a, **kw: events.append("cleanup") or {},
    )
    monkeypatch.setattr(
        main_mod,
        "install_process_hooks",
        lambda *a, **kw: events.append("hooks"),
    )
    monkeypatch.setattr(
        main_mod,
        "configure_logging",
        lambda *a, install_hooks=True, **kw: events.append(f"configure(hooks={install_hooks})") or {},
    )
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: None)
    monkeypatch.setattr(main_mod.audit, "write_audit", lambda *a, **kw: None)

    # 1) main() 在 reload 模式下不触发清理、不装进程钩子
    main_mod.main()
    assert events == ["configure(hooks=False)"]

    # 2) ASGI lifespan 启动时先清理再装钩子
    events.clear()
    monkeypatch.setattr(main_mod, "has_file_logging_configured", lambda: True)
    test_app = main_mod.create_app()
    with TestClient(test_app) as client:
        assert client.get("/healthz").status_code == 200
    assert events == ["cleanup", "hooks"]


def test_request_context_middleware_logs_jsonrpc_method_and_id(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger="win_mcp.http")

    received_payloads: list[bytes] = []

    async def _echo_app(scope, receive, send):
        buf = bytearray()
        while True:
            msg = await receive()
            if msg["type"] == "http.request":
                buf.extend(msg.get("body", b""))
                if not msg.get("more_body", False):
                    break
            elif msg["type"] == "http.disconnect":
                break
        received_payloads.append(bytes(buf))
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok", "more_body": False})

    mw = RequestContextMiddleware(_echo_app)

    def _run_post(chunks: list[bytes], content_type: bytes = b"application/json") -> None:
        scope = {
            "type": "http",
            "method": "POST",
            "path": "/mcp/v1",
            "raw_path": b"/mcp/v1",
            "query_string": b"",
            "headers": [(b"content-type", content_type)],
            "client": ("108.177.68.100", 54321),
        }
        queue = [
            {"type": "http.request", "body": c, "more_body": idx < len(chunks) - 1}
            for idx, c in enumerate(chunks)
        ]

        async def _recv():
            return queue.pop(0)

        async def _send(_msg):
            return None

        asyncio.run(mw(scope, _recv, _send))

    # 1) initialize + string id
    _run_post([b'{"jsonrpc":"2.0","id":"e961c29f-0","method":"initialize","params":{}}'])
    info_msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    debug_msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.DEBUG]
    assert any("rpc=initialize id=e961c29f-0" in m for m in info_msgs)
    assert any("HTTP TIMING:" in m and "rpc=initialize id=e961c29f-0" in m for m in debug_msgs)

    # 2) notifications/initialized（无 id）
    caplog.clear()
    _run_post([b'{"jsonrpc":"2.0","method":"notifications/initialized"}'])
    info_msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    assert any("rpc=notifications/initialized client=" in m and " id=" not in m for m in info_msgs)

    # 3) tools/call 附带工具名 + 数字 id
    caplog.clear()
    _run_post(
        [
            b'{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"dev:a.py"}}}'
        ]
    )
    info_msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    assert any("rpc=tools/call:read_file id=42" in m for m in info_msgs)

    # 4) 超大请求体（> 64KB，分多块且 method/id 位于尾部），正则兜底提取且完整透传下游
    caplog.clear()
    received_payloads.clear()
    big_content = b"x" * (70 * 1024)
    part1 = b'{"jsonrpc":"2.0","params":{"name":"write_file","arguments":{"content":"' + big_content[:40000]
    part2 = big_content[40000:] + b'"}},"method":"tools/call","id":"big-99"}'
    _run_post([part1, part2])
    assert received_payloads == [part1 + part2]
    info_msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    assert any("rpc=tools/call:write_file id=big-99" in m for m in info_msgs)

    # 5) 非 JSON 请求体不附加 rpc=/id=
    caplog.clear()
    _run_post([b"grant_type=authorization_code"], content_type=b"application/x-www-form-urlencoded")
    info_msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    assert info_msgs and all("rpc=" not in m and "id=" not in m for m in info_msgs)

    # 6) 控制台格式化器对含 rpc= 与 id= 的 HTTP 摘要行正常着色且纯文本不丢失
    console_fmt = logging_setup.UvicornDefaultFormatter(
        fmt=logging_setup.CONSOLE_LOG_FORMAT, use_colors=True, compact_time=True
    )
    rec = logging.LogRecord(
        name="win_mcp.http",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="POST /mcp/v1 -> 200 (12.0ms, 11.9KB) rpc=tools/list id=a72954e2-5 client=66.249.83.70 req=req_b1dd5539ee",
        args=(),
        exc_info=None,
    )
    colored = console_fmt.format(rec)
    assert "\x1b[36m rpc=tools/list\x1b[0m" in colored
    assert "\x1b[90m id=a72954e2-5\x1b[0m" in colored

