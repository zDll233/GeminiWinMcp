from __future__ import annotations

import socket
import time

import pytest

from win_mcp.ops.logging_setup import build_uvicorn_log_config
from win_mcp.ops.tray import (
    LogHub,
    ServerProcessManager,
    _build_tray_icon_class,
    _enable_dpi_awareness,
    _wait_for_port_release,
    compose_tray_icon,
)


def test_build_uvicorn_log_config_force_color(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WIN_MCP_FORCE_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    cfg_default = build_uvicorn_log_config()
    assert cfg_default["formatters"]["default"]["use_colors"] is None
    assert cfg_default["formatters"]["access"]["use_colors"] is None

    monkeypatch.setenv("WIN_MCP_FORCE_COLOR", "1")
    cfg_forced = build_uvicorn_log_config()
    assert cfg_forced["formatters"]["default"]["use_colors"] is True
    assert cfg_forced["formatters"]["access"]["use_colors"] is True


def test_log_hub_replay_live_and_auth() -> None:
    hub = LogHub(max_lines=3)
    port = hub.start()
    try:
        # 超过环形缓冲上限，仅保留最近 3 行
        hub.publish(b"line-0\n")
        hub.publish(b"line-1\n")
        hub.publish(b"line-2\n")
        hub.publish(b"line-3\n")
        assert hub.snapshot() == [b"line-1\n", b"line-2\n", b"line-3\n"]

        # 错误 token 应被直接断开
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as bad_sock:
            bad_sock.settimeout(2.0)
            bad_sock.sendall(b"wrong-token\n")
            assert bad_sock.recv(1024) == b""

        # 正确 token：先收到历史回放，再收到实时推送
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as ok_sock:
            ok_sock.settimeout(2.0)
            ok_sock.sendall(f"{hub.token}\n".encode("utf-8"))

            received = b""
            deadline = time.monotonic() + 2.0
            while b"line-3\n" not in received and time.monotonic() < deadline:
                received += ok_sock.recv(4096)
            assert b"line-0\n" not in received
            assert b"line-1\nline-2\nline-3\n" in received

            hub.publish(b"\x1b[32mlive-line\x1b[0m\n")
            live = b""
            deadline = time.monotonic() + 2.0
            while b"live-line" not in live and time.monotonic() < deadline:
                live += ok_sock.recv(4096)
            assert b"\x1b[32mlive-line\x1b[0m\n" in live
    finally:
        hub.close()


def test_compose_tray_icon_renders_all_states() -> None:
    pytest.importorskip("PIL")
    for status in ("running", "starting", "stopped", "crashed"):
        img = compose_tray_icon(status)
        assert img.size == (64, 64)
        assert img.mode == "RGBA"


def test_enable_dpi_awareness_and_icon_subclass() -> None:
    mode = _enable_dpi_awareness()
    assert mode in {"per-monitor-v2", "per-monitor-v1", "system", "unchanged", "non-win32"}

    pystray = pytest.importorskip("pystray")
    icon_cls = _build_tray_icon_class()
    assert issubclass(icon_cls, pystray.Icon)


def test_wait_for_port_release_and_manager_port_guard() -> None:
    import threading

    # 1. 空闲端口立即放行
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    free_port = int(probe.getsockname()[1])
    probe.close()
    assert _wait_for_port_release("127.0.0.1", free_port, timeout_seconds=0.3, poll_interval=0.02) is True

    # 2. 端口短时占用后在窗口内释放 -> 等待后放行
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    busy_port = int(srv.getsockname()[1])

    def _close_later() -> None:
        time.sleep(0.12)
        srv.close()

    t = threading.Thread(target=_close_later, daemon=True)
    t.start()
    assert _wait_for_port_release("127.0.0.1", busy_port, timeout_seconds=1.5, poll_interval=0.03) is True
    t.join(timeout=1.0)

    # 3. 持续占用超过超时 -> ServerProcessManager.start() 拒绝拉起并置为 crashed
    stuck = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    stuck.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    stuck.bind(("127.0.0.1", 0))
    stuck.listen(1)
    stuck_port = int(stuck.getsockname()[1])
    hub = LogHub(max_lines=10)
    try:
        mgr = ServerProcessManager(
            hub,
            bind_host="127.0.0.1",
            bind_port=stuck_port,
            port_wait_timeout=0.15,
        )
        assert mgr.start() is False
        assert mgr.state == "crashed"
        assert mgr.last_exit_code == -1
    finally:
        stuck.close()
        hub.close()

def test_tray_log_rotates_by_size_and_redacts_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from win_mcp.ops import tray as tray_mod

    monkeypatch.setattr(tray_mod, "_TRAY_FILE_HANDLER", None)
    monkeypatch.setattr(tray_mod, "TRAY_LOG_MAX_BYTES", 300)

    for i in range(15):
        tray_mod._write_tray_log(
            f"entry-{i:02d} Bearer secret_token_value_123456 " + ("z" * 40),
            log_dir=tmp_path,
        )

    files = sorted((tmp_path / "tray").glob("tray-*.log"))
    assert len(files) >= 2
    combined = "".join(f.read_text(encoding="utf-8") for f in files)
    assert "entry-14" in combined
    assert "secret_token_value_123456" not in combined
    assert "Bearer ***" in combined


def test_tray_main_only_cleans_tray_logs_and_respects_mutex(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from datetime import date
    from win_mcp.ops import tray as tray_mod

    monkeypatch.setattr(tray_mod, "LOG_DIR", tmp_path)
    monkeypatch.setattr(tray_mod, "_TRAY_FILE_HANDLER", None)
    monkeypatch.setattr(tray_mod, "_enable_dpi_awareness", lambda: "unchanged")
    monkeypatch.setattr(tray_mod, "TRAY_LOG_MAX_FILES", 2)

    today_str = date.today().strftime("%Y-%m-%d")
    server_dir = tmp_path / "server"
    tray_dir = tmp_path / "tray"
    server_dir.mkdir(parents=True, exist_ok=True)
    tray_dir.mkdir(parents=True, exist_ok=True)

    for idx in range(1, 8):
        (server_dir / f"server-{today_str}.{idx:03d}.log").write_text("srv\n", encoding="utf-8")
    for idx in range(1, 5):
        (tray_dir / f"tray-{today_str}.{idx:03d}.log").write_text("tr\n", encoding="utf-8")

    # 1) 互斥锁获取失败（重复启动）：silent 不唤醒窗口；非 silent 唤醒统一控制台，且均不动日志
    cleanup_calls: list[str] = []
    wakeup_calls: list[Path] = []
    orig_cleanup = tray_mod.cleanup_old_logs
    monkeypatch.setattr(
        tray_mod,
        "cleanup_old_logs",
        lambda *a, **kw: (cleanup_calls.append("called"), orig_cleanup(*a, **kw))[1],
    )
    monkeypatch.setattr(
        tray_mod,
        "open_inspect_terminal",
        lambda root=None, **kw: wakeup_calls.append(root),
    )
    monkeypatch.setattr(tray_mod, "_acquire_single_instance_mutex", lambda: None)
    assert tray_mod.main(["--silent"]) == 0
    assert wakeup_calls == []
    assert tray_mod.main([]) == 0
    assert len(wakeup_calls) == 1
    assert cleanup_calls == []
    assert len(list(server_dir.glob("server-*.log"))) == 7

    # 2) 互斥锁获取成功时仅清理 tray 日志，不越权删 server 日志；非 silent 时传 open_tui_on_start=True
    monkeypatch.setattr(tray_mod, "_acquire_single_instance_mutex", lambda: object())
    monkeypatch.setattr(tray_mod, "_release_mutex", lambda _h: None)

    init_flags: list[bool] = []

    class _DummyTrayApp:
        def __init__(self, _root: Path, *, open_tui_on_start: bool = False) -> None:
            init_flags.append(open_tui_on_start)

        def run(self) -> None:
            return None

    monkeypatch.setattr(tray_mod, "TrayApp", _DummyTrayApp)
    assert tray_mod.main([]) == 0
    assert init_flags == [True]
    assert tray_mod.main(["--silent"]) == 0
    assert init_flags == [True, False]
    assert len(cleanup_calls) == 2
    assert len(list(server_dir.glob("server-*.log"))) == 7
    assert len(list(tray_dir.glob("tray-*.log"))) == 2

def test_admin_detection_in_tooltip_and_menu(monkeypatch: pytest.MonkeyPatch) -> None:
    from win_mcp.ops import tray as tray_mod

    app = tray_mod.TrayApp()
    monkeypatch.setattr(app._server, "_state", "running")
    monkeypatch.setattr(app, "_bind_host", "127.0.0.1")
    monkeypatch.setattr(app, "_bind_port", 54319)

    monkeypatch.setattr(tray_mod, "is_running_as_admin", lambda: True)
    assert app._tooltip_text() == "gemini-win-mcp [管理员] 127.0.0.1:54319"
    assert app._status_label() == "[管理员] 127.0.0.1:54319"

    monkeypatch.setattr(tray_mod, "is_running_as_admin", lambda: False)
    assert app._tooltip_text() == "gemini-win-mcp 127.0.0.1:54319"
    assert app._status_label() == "127.0.0.1:54319"

    monkeypatch.setattr(app._server, "_state", "stopped")
    monkeypatch.setattr(tray_mod, "is_running_as_admin", lambda: True)
    assert app._tooltip_text() == "gemini-win-mcp [管理员] 已停止"
    assert app._status_label() == "[管理员] 已停止"


def test_stop_terminates_first_and_kills_on_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    from win_mcp.ops import tray as tray_mod
    import subprocess

    terminated_pids: list[int] = []
    killed_pids: list[int] = []

    class _GracefulProc:
        def __init__(self, pid: int = 4242) -> None:
            self.pid = pid
            self._alive = True

        def poll(self):
            return None if self._alive else 0

        def terminate(self):
            terminated_pids.append(self.pid)
            self._alive = False

        def wait(self, timeout=None):
            self._alive = False
            return 0

    class _StuckProc:
        def __init__(self, pid: int = 5150) -> None:
            self.pid = pid
            self._alive = True

        def poll(self):
            return None if self._alive else 0

        def terminate(self):
            terminated_pids.append(self.pid)

        def wait(self, timeout=None):
            if self._alive:
                raise subprocess.TimeoutExpired(cmd="run.py", timeout=timeout or 1.0)
            return 0

    hub = tray_mod.LogHub(max_lines=10)
    try:
        mgr = tray_mod.ServerProcessManager(hub, bind_host="127.0.0.1", bind_port=54319)
        monkeypatch.setattr(mgr, "_kill_tree", lambda pid: killed_pids.append(pid) or True)

        mgr._proc = _GracefulProc(9876)
        mgr._state = "running"
        mgr.stop(timeout=0.5)
        assert terminated_pids == [9876]
        assert killed_pids == []
        assert mgr.state == "stopped"

        stuck = _StuckProc(5150)
        mgr._proc = stuck
        mgr._stopping = False
        mgr._state = "running"

        def _kill_side_effect(pid: int) -> bool:
            killed_pids.append(pid)
            stuck._alive = False
            return True

        monkeypatch.setattr(mgr, "_kill_tree", _kill_side_effect)
        mgr.stop(timeout=0.05)
        assert killed_pids == [5150]
        assert mgr.state == "stopped"
    finally:
        hub.close()


def test_open_live_log_terminal_focuses_existing_window_instead_of_spawning_new(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from win_mcp.ops import tray as tray_mod
    import shutil
    import subprocess

    spawned_calls: list[list[str]] = []
    focus_calls: list[str] = []
    written_pids: list[int | None] = []
    activated_hwnds: list[int] = []

    class _ViewerProc:
        def __init__(self, args: list[str]) -> None:
            self.args = args
            self.pid = 8899
            self._exited = False

        def poll(self):
            return 0 if self._exited else None

    def _fake_popen(args, **kwargs):
        spawned_calls.append(list(args))
        return _ViewerProc(args)

    monkeypatch.setattr(tray_mod, "_LOG_VIEWER_PROC", None)
    monkeypatch.setattr(tray_mod, "_read_running_viewer_pid", lambda root: None)
    monkeypatch.setattr(tray_mod, "_write_running_viewer_pid", lambda root, pid: written_pids.append(pid))
    monkeypatch.setattr(tray_mod, "_focus_existing_log_window", lambda title: focus_calls.append(title) or False)
    monkeypatch.setattr(shutil, "which", lambda name: r"C:\Windows\System32\wt.exe" if name == "wt.exe" else None)
    monkeypatch.setattr(subprocess, "Popen", _fake_popen)

    hub = tray_mod.LogHub(max_lines=10)
    hub._port = 54319
    hub._token = "tok-test"
    try:
        # 1. wt.exe 模式首次启动：带 --suppressApplicationTitle、--pid-file 与 --hub-file，且不记录短命 wt.exe PID
        tray_mod.open_live_log_terminal(hub, tmp_path)
        assert len(spawned_calls) == 1
        assert "--suppressApplicationTitle" in spawned_calls[0]
        assert "--pid-file" in spawned_calls[0]
        assert "--hub-file" in spawned_calls[0]
        assert tray_mod._LOG_VIEWER_PROC is None
        assert written_pids == []

        # 2. 再次点击且已有 WT 页签可唤醒：直接切页签，不再重复开新页签
        monkeypatch.setattr(tray_mod, "_focus_existing_log_window", lambda title: focus_calls.append(title) or True)
        tray_mod.open_live_log_terminal(hub, tmp_path)
        assert len(spawned_calls) == 1
        assert len(focus_calls) >= 2

        # 3. 即使窗口尚未渲染出来，但 log_viewer.py 的 PID 存活：也不重复拉起
        monkeypatch.setattr(tray_mod, "_focus_existing_log_window", lambda title: focus_calls.append(title) or False)
        monkeypatch.setattr(tray_mod, "_read_running_viewer_pid", lambda root: 45678)
        tray_mod.open_live_log_terminal(hub, tmp_path)
        assert len(spawned_calls) == 1

        # 4. 非 wt.exe 回退模式：记录真实子进程句柄与 PID
        monkeypatch.setattr(tray_mod, "_read_running_viewer_pid", lambda root: None)
        monkeypatch.setattr(shutil, "which", lambda name: None)
        tray_mod.open_live_log_terminal(hub, tmp_path)
        assert len(spawned_calls) == 2
        assert tray_mod._LOG_VIEWER_PROC is not None
        assert written_pids == [8899]

        # 5. _focus_existing_log_window 优先走 Windows Terminal UIA 切页签，未命中时回退顶层窗口标题
        monkeypatch.undo()
        wt_tab_calls: list[str] = []
        monkeypatch.setattr(tray_mod, "_focus_windows_terminal_tab", lambda title: wt_tab_calls.append(title) or True)
        monkeypatch.setattr(tray_mod, "_find_matching_top_level_hwnds", lambda title: [999])
        monkeypatch.setattr(tray_mod, "_activate_hwnd", lambda hwnd: activated_hwnds.append(hwnd))
        assert tray_mod._focus_existing_log_window("gemini-win-mcp · 实时日志") is True
        assert wt_tab_calls == ["gemini-win-mcp · 实时日志"]
        assert activated_hwnds == []

        monkeypatch.setattr(tray_mod, "_focus_windows_terminal_tab", lambda title: False)
        monkeypatch.setattr(tray_mod, "_find_matching_top_level_hwnds", lambda title: [111, 222])
        assert tray_mod._focus_existing_log_window("gemini-win-mcp · 实时日志") is True
        assert set(activated_hwnds) == {111, 222}
    finally:
        monkeypatch.setattr(tray_mod, "_LOG_VIEWER_PROC", None)


def test_log_viewer_pid_file_write_and_cleanup(tmp_path: Path) -> None:
    import os
    from win_mcp.ops import log_viewer

    pid_file = tmp_path / "tray" / ".live_log_viewer.pid"
    log_viewer._write_pid_file(str(pid_file))
    assert pid_file.read_text(encoding="utf-8").strip() == str(os.getpid())

    # 若被其他进程 PID 覆盖，退出清理不会误删
    pid_file.write_text("999999", encoding="utf-8")
    log_viewer._cleanup_pid_file(str(pid_file))
    assert pid_file.is_file()

    # 仅在仍为自身 PID 时清理
    log_viewer._write_pid_file(str(pid_file))
    log_viewer._cleanup_pid_file(str(pid_file))
    assert not pid_file.exists()


def test_log_hub_info_file_write_and_owned_cleanup(tmp_path: Path) -> None:
    import json
    import os
    from win_mcp.ops import tray as tray_mod

    hub = tray_mod.LogHub(max_lines=10)
    hub._port = 55123
    hub._token = "tok-abc"
    hub_file = tray_mod._write_log_hub_info(tmp_path, hub)
    data = json.loads(hub_file.read_text(encoding="utf-8"))
    assert data == {"host": "127.0.0.1", "port": 55123, "token": "tok-abc", "pid": os.getpid()}

    # 若已被新托盘 PID 覆盖，旧托盘退出清理不会误删
    hub_file.write_text(json.dumps({**data, "pid": 999999}), encoding="utf-8")
    tray_mod._cleanup_log_hub_info(tmp_path)
    assert hub_file.is_file()

    # 仅当仍属于当前进程 PID 时清理
    tray_mod._write_log_hub_info(tmp_path, hub)
    tray_mod._cleanup_log_hub_info(tmp_path)
    assert not hub_file.exists()


def test_log_viewer_auto_reconnects_after_tray_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading
    from win_mcp.ops import log_viewer, tray as tray_mod

    hub1 = tray_mod.LogHub(max_lines=20)
    hub2 = tray_mod.LogHub(max_lines=20)
    hub1.start()
    hub_file = tray_mod._write_log_hub_info(tmp_path, hub1)

    chunks: list[bytes] = []
    chunks_lock = threading.Lock()
    stop_viewer = threading.Event()
    real_sleep = time.sleep

    def _capture_stdout(data: bytes) -> None:
        with chunks_lock:
            chunks.append(data)

    def _interruptible_sleep(sec: float) -> None:
        if stop_viewer.is_set():
            raise KeyboardInterrupt
        real_sleep(sec)

    monkeypatch.setattr(log_viewer, "_write_stdout", _capture_stdout)
    monkeypatch.setattr(log_viewer, "_set_console_title", lambda *a, **kw: None)
    monkeypatch.setattr(log_viewer, "_enable_windows_ansi", lambda *a, **kw: None)
    monkeypatch.setattr(log_viewer.time, "sleep", _interruptible_sleep)

    def _joined() -> bytes:
        with chunks_lock:
            return b"".join(chunks)

    def _wait_until(predicate, timeout: float = 4.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            real_sleep(0.02)
        return False

    result_box: list[int] = []
    t = threading.Thread(
        target=lambda: result_box.append(
            log_viewer.stream_logs(
                "127.0.0.1",
                hub1.port,
                hub1.token,
                hub_file=str(hub_file),
                reconnect_interval=0.05,
            )
        ),
        daemon=True,
    )
    t.start()
    try:
        hub1.publish(b"from-hub-1\n")
        assert _wait_until(lambda: b"from-hub-1\n" in _joined())

        # 模拟旧托盘退出并清理旧 hub 文件
        hub1.close()
        tray_mod._cleanup_log_hub_info(tmp_path)
        assert _wait_until(lambda: "自动重连".encode("utf-8") in _joined())

        # 模拟新托盘启动（新端口 + 新 token）并发布日志
        hub2.start()
        tray_mod._write_log_hub_info(tmp_path, hub2)
        hub2.publish(b"from-hub-2\n")
        assert _wait_until(
            lambda: "已重新连接到托盘日志流".encode("utf-8") in _joined()
            and b"from-hub-2\n" in _joined()
        )
    finally:
        stop_viewer.set()
        hub1.close()
        hub2.close()
        t.join(timeout=3.0)
        assert not t.is_alive()
        assert result_box == [0]


def test_log_viewer_uses_short_recv_timeout_and_survives_idle_timeouts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from win_mcp.ops import log_viewer

    timeouts_seen: list[float | None] = []
    written: list[bytes] = []

    class _FakeSocket:
        def __init__(self) -> None:
            self.calls = 0

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def sendall(self, data: bytes) -> None:
            assert data == b"tok\n"

        def settimeout(self, value: float | None) -> None:
            timeouts_seen.append(value)

        def recv(self, size: int) -> bytes:
            self.calls += 1
            if self.calls == 1:
                raise TimeoutError("idle poll")
            if self.calls == 2:
                return b"hello-log\n"
            raise KeyboardInterrupt

    monkeypatch.setattr(log_viewer.socket, "create_connection", lambda addr, timeout=None: _FakeSocket())
    monkeypatch.setattr(log_viewer, "_write_stdout", lambda data: written.append(data))
    monkeypatch.setattr(log_viewer, "_set_console_title", lambda *a, **kw: None)
    monkeypatch.setattr(log_viewer, "_enable_windows_ansi", lambda *a, **kw: None)

    rc = log_viewer.stream_logs("127.0.0.1", 12345, "tok", recv_timeout=0.15)
    assert rc == 0
    assert timeouts_seen == [0.15]
    assert b"hello-log\n" in b"".join(written)


def test_tray_menu_includes_inspect_entry_below_live_log(tmp_path: Path) -> None:
    pytest.importorskip("pystray")
    from win_mcp.ops import tray as tray_mod

    app = tray_mod.TrayApp(project_root=tmp_path)
    menu = app._build_menu()
    items = [item for item in menu.items if item.text != "- - - -"]
    labels = [item.text if isinstance(item.text, str) else "<dynamic>" for item in items]
    assert "打开控制台" in labels
    assert "打开日志目录" in labels
    assert "轻量实时日志" not in labels
    assert not any("后台任务" in lbl for lbl in labels)
    assert labels.index("打开日志目录") == labels.index("打开控制台") + 1
    console_item = next(item for item in items if item.text == "打开控制台")
    assert console_item.default is True


def test_open_inspect_terminal_launches_wt_and_focuses_existing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import shutil
    import subprocess
    from win_mcp.ops import tray as tray_mod

    spawned_calls: list[list[str]] = []
    focus_calls: list[str] = []
    written_pids: list[int | None] = []

    class _InspectProc:
        def __init__(self, args: list[str]) -> None:
            self.args = args
            self.pid = 7766

        def poll(self):
            return None

    def _fake_popen(args, **kwargs):
        spawned_calls.append(list(args))
        return _InspectProc(args)

    monkeypatch.setattr(tray_mod, "_INSPECT_VIEWER_PROC", None)
    monkeypatch.setattr(tray_mod, "_read_running_inspect_pid", lambda root: None)
    monkeypatch.setattr(tray_mod, "_write_running_inspect_pid", lambda root, pid: written_pids.append(pid))
    monkeypatch.setattr(tray_mod, "_focus_existing_log_window", lambda title: focus_calls.append(title) or False)
    monkeypatch.setattr(shutil, "which", lambda name: r"C:\Windows\System32\wt.exe" if name == "wt.exe" else None)
    monkeypatch.setattr(subprocess, "Popen", _fake_popen)

    try:
        # 1. wt.exe 模式首次拉起 inspect_cli.py
        tray_mod.open_inspect_terminal(tmp_path)
        assert len(spawned_calls) == 1
        cmd = spawned_calls[0]
        assert tray_mod._INSPECT_VIEWER_TITLE in cmd
        assert "--suppressApplicationTitle" in cmd
        assert "--pid-file" in cmd
        assert "--hub-file" in cmd
        assert any(part.endswith("inspect_cli.py") for part in cmd)
        assert tray_mod._INSPECT_VIEWER_PROC is None

        # 2. 再次点击且窗口可唤醒：不再重复打开新标签页
        monkeypatch.setattr(tray_mod, "_focus_existing_log_window", lambda title: focus_calls.append(title) or True)
        tray_mod.open_inspect_terminal(tmp_path)
        assert len(spawned_calls) == 1
        assert tray_mod._INSPECT_VIEWER_TITLE in focus_calls

        # 3. 持久化 PID 存活时不重复拉起
        monkeypatch.setattr(tray_mod, "_focus_existing_log_window", lambda title: focus_calls.append(title) or False)
        monkeypatch.setattr(tray_mod, "_read_running_inspect_pid", lambda root: 33445)
        tray_mod.open_inspect_terminal(tmp_path)
        assert len(spawned_calls) == 1

        # 4. 非 wt.exe 回退模式
        monkeypatch.setattr(tray_mod, "_read_running_inspect_pid", lambda root: None)
        monkeypatch.setattr(shutil, "which", lambda name: None)
        tray_mod.open_inspect_terminal(tmp_path)
        assert len(spawned_calls) == 2
        assert tray_mod._INSPECT_VIEWER_PROC is not None
        assert written_pids == [7766]
    finally:
        monkeypatch.setattr(tray_mod, "_INSPECT_VIEWER_PROC", None)


def test_tray_dynamic_running_tasks_submenu_and_kill_action(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import json
    from win_mcp.ops import tasks as tasks_mod
    from win_mcp.ops import tray as tray_mod

    pytest.importorskip("pystray")
    app = tray_mod.TrayApp(project_root=tmp_path)

    # 1) 无运行中任务时显示 后台任务 (0) 且子菜单展示占位提示
    assert app._running_tasks_menu_label() == "后台任务 (0)"
    empty_sub = app._build_running_tasks_submenu()
    assert empty_sub[0].text == "暂无运行中任务"
    assert empty_sub[0].enabled is False

    # 2) 写入 1 个运行中任务 + 1 个已结束任务快照，应仅统计运行中任务
    task_dir = tmp_path / "data" / "tasks"
    task_dir.mkdir(parents=True, exist_ok=True)
    state_file = task_dir / "state.json"
    state_file.write_text(
        json.dumps(
            {
                "version": 1,
                "updated_at": "2026-12-11T00:00:00Z",
                "tasks": [
                    {
                        "task_id": "task_run_1",
                        "command": "python -m http.server 8000",
                        "cwd": str(tmp_path),
                        "pid": 55112,
                        "started_at": time.time() - 3,
                        "started_at_iso": "2026-12-11T00:00:00Z",
                        "ended_at": None,
                        "status": "running",
                        "exit_code": None,
                        "killed_tree": False,
                        "log_path": str(task_dir / "task_run_1.log"),
                    },
                    {
                        "task_id": "task_done_2",
                        "command": "echo done",
                        "cwd": str(tmp_path),
                        "pid": 55113,
                        "started_at": time.time() - 20,
                        "started_at_iso": "2026-12-11T00:00:00Z",
                        "ended_at": time.time() - 19,
                        "status": "exited",
                        "exit_code": 0,
                        "killed_tree": False,
                        "log_path": str(task_dir / "task_done_2.log"),
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(tasks_mod, "_proc_status", lambda pid: 0 if pid == 55112 else None)

    assert app._running_tasks_menu_label() == "后台任务 (1)"
    sub_items = app._build_running_tasks_submenu()
    task_entry = sub_items[0]
    assert "task_run_1" in task_entry.text
    assert "PID 55112" in task_entry.text
    assert task_entry.submenu is not None
    sub_action_labels = [item.text for item in task_entry.submenu.items]
    assert "打开任务与审计" in sub_action_labels
    assert any("强杀进程" in lbl for lbl in sub_action_labels)

    # 3) 触发强杀动作并验证 state.json 状态同步更新
    killed_pids: list[int] = []
    monkeypatch.setattr(tasks_mod, "_kill_process_tree", lambda pid: killed_pids.append(pid) or True)
    kill_item = next(item for item in task_entry.submenu.items if "强杀进程" in item.text)
    kill_item(None)

    deadline = time.monotonic() + 2.0
    while not killed_pids and time.monotonic() < deadline:
        time.sleep(0.02)
    assert killed_pids == [55112]

    deadline = time.monotonic() + 2.0
    updated_status = ""
    while time.monotonic() < deadline:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        updated_status = data["tasks"][0]["status"]
        if updated_status == "killed":
            break
        time.sleep(0.02)
    assert updated_status == "killed"


def test_log_hub_command_protocol_and_tray_status_file(tmp_path: Path) -> None:
    import json
    import os
    from win_mcp.ops import tray as tray_mod

    received_cmds: list[str] = []

    def _on_cmd(cmd: str) -> tuple[bool, str]:
        received_cmds.append(cmd)
        if cmd == "restart":
            return True, "restarting"
        return False, f"unknown:{cmd}"

    hub = tray_mod.LogHub(max_lines=10, on_command=_on_cmd)
    hub.start()
    try:
        hub_file = tray_mod._write_log_hub_info(tmp_path, hub)

        # 正确 token 发送 CMD:restart
        ok, msg = tray_mod.send_hub_command(tmp_path, "restart", hub_file=hub_file)
        assert ok is True
        assert msg == "restarting"
        assert received_cmds == ["restart"]

        # 未知命令返回 False
        ok2, msg2 = tray_mod.send_hub_command(tmp_path, "noop", hub_file=hub_file)
        assert ok2 is False
        assert "unknown:noop" in msg2

        # 错误 token 被拒绝
        bad_hub_file = tmp_path / "bad_hub.json"
        bad_hub_file.write_text(
            json.dumps({"host": "127.0.0.1", "port": hub.port, "token": "wrong-token"}),
            encoding="utf-8",
        )
        ok3, _ = tray_mod.send_hub_command(tmp_path, "restart", hub_file=bad_hub_file)
        assert ok3 is False
    finally:
        hub.close()

    # .tray_status.json 原子写入与仅清理归属自身 PID
    status_file = tray_mod._write_tray_status(
        tmp_path,
        {"tray_pid": os.getpid(), "server_state": "running", "bind_port": 54319},
    )
    assert status_file.is_file()
    tray_mod._cleanup_tray_status(tmp_path)
    assert not status_file.exists()

    # 他人 PID 不误删
    tray_mod._write_tray_status(
        tmp_path,
        {"tray_pid": 9999999, "server_state": "running"},
    )
    tray_mod._cleanup_tray_status(tmp_path)
    assert status_file.is_file()



