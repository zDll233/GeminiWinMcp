"""系统托盘常驻管理器：无黑框后台托管 gemini-win-mcp，双击弹出 Windows Terminal 实时彩色日志。"""

from __future__ import annotations

import argparse
import collections
import ctypes
import hmac
import json
import logging
import os
import queue
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from dotenv import dotenv_values

from . import tasks as tasks_ops
from .logging_setup import (
    DEFAULT_LOG_FORMAT,
    SafeDailyFileHandler,
    UvicornDefaultFormatter,
    cleanup_old_logs,
    redact_log_text,
)
from ..guards.command_guard import strip_ansi
from ..settings import ASSETS_DIR, LOG_DIR, PROJECT_ROOT

_MUTEX_NAME = "Local\\gemini-win-mcp-tray-v1"
_AUTORUN_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
_AUTORUN_VALUE_NAME = "gemini-win-mcp"
_DEFAULT_RING_LINES = 1000
_CLIENT_QUEUE_MAXSIZE = 2000

TRAY_LOG_PREFIX = "tray"
TRAY_LOG_MAX_BYTES = 2 * 1024 * 1024
TRAY_LOG_MAX_FILES = 5
TRAY_LOG_RETENTION_DAYS = 7

_TRAY_HANDLER_LOCK = threading.Lock()
_TRAY_FILE_HANDLER: SafeDailyFileHandler | None = None


def is_running_as_admin() -> bool:
    """检测当前进程是否拥有 Windows 管理员权限（UWP/令牌提权 Elevated）。"""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def _get_tray_log_handler(log_dir: Path = LOG_DIR) -> SafeDailyFileHandler:
    """复用 SafeDailyFileHandler 管理托盘按日/大小切分日志文件。"""
    global _TRAY_FILE_HANDLER
    with _TRAY_HANDLER_LOCK:
        if _TRAY_FILE_HANDLER is None:
            handler = SafeDailyFileHandler(
                log_dir=log_dir,
                prefix=TRAY_LOG_PREFIX,
                retention_days=TRAY_LOG_RETENTION_DAYS,
                max_bytes=TRAY_LOG_MAX_BYTES,
                max_files=TRAY_LOG_MAX_FILES,
            )
            handler.setFormatter(
                UvicornDefaultFormatter(fmt=DEFAULT_LOG_FORMAT, use_colors=False)
            )
            _TRAY_FILE_HANDLER = handler
        return _TRAY_FILE_HANDLER


def _write_tray_log(message: str, log_dir: Path | None = None) -> None:
    """复用 SafeDailyFileHandler 将托盘关键事件写入 data/logs/tray/tray-YYYY-MM-DD[.NNN].log。"""
    try:
        admin_tag = "[管理员] " if is_running_as_admin() else ""
        cleaned = redact_log_text(f"{admin_tag}{message}")
        record = logging.LogRecord(
            name="win_mcp.tray",
            level=logging.INFO,
            pathname=__file__,
            lineno=0,
            msg=cleaned,
            args=(),
            exc_info=None,
        )
        handler = _get_tray_log_handler(log_dir if log_dir is not None else LOG_DIR)
        handler.emit(record)
        handler.flush()
    except Exception:
        pass

def _read_bind_address(project_root: Path = PROJECT_ROOT) -> tuple[str, int]:
    """从 .env 读取监听地址与端口，仅用于托盘展示。"""
    env_file = project_root / ".env"
    values = dotenv_values(env_file) if env_file.is_file() else {}
    host = (os.environ.get("MCP_BIND_HOST") or values.get("MCP_BIND_HOST") or "127.0.0.1").strip()
    port_raw = (os.environ.get("MCP_BIND_PORT") or values.get("MCP_BIND_PORT") or "54319").strip()
    try:
        port = int(port_raw)
    except ValueError:
        port = 54319
    return host or "127.0.0.1", port


def _resolve_python_executables(project_root: Path = PROJECT_ROOT) -> tuple[Path, Path]:
    """返回 (python.exe, pythonw.exe) 路径，优先使用项目 .venv。"""
    venv_scripts = project_root / ".venv" / "Scripts"
    py = venv_scripts / "python.exe"
    pyw = venv_scripts / "pythonw.exe"
    if not py.is_file():
        py = Path(sys.executable)
        if py.name.lower() == "pythonw.exe":
            sibling = py.with_name("python.exe")
            if sibling.is_file():
                py = sibling
    if not pyw.is_file():
        sibling_w = py.with_name("pythonw.exe")
        pyw = sibling_w if sibling_w.is_file() else py
    return py, pyw


def is_autorun_enabled() -> bool:
    if sys.platform != "win32":
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _AUTORUN_REG_PATH, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, _AUTORUN_VALUE_NAME)
            return bool(str(val).strip())
    except OSError:
        return False


def set_autorun_enabled(enabled: bool, project_root: Path = PROJECT_ROOT) -> bool:
    if sys.platform != "win32":
        return False
    import winreg

    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _AUTORUN_REG_PATH) as key:
            if enabled:
                _, pyw = _resolve_python_executables(project_root)
                entry = project_root / "tray.py"
                cmd = f'"{pyw}" -X utf8 "{entry}" --silent'
                winreg.SetValueEx(key, _AUTORUN_VALUE_NAME, 0, winreg.REG_SZ, cmd)
            else:
                try:
                    winreg.DeleteValue(key, _AUTORUN_VALUE_NAME)
                except FileNotFoundError:
                    pass
        return True
    except OSError as exc:
        _write_tray_log(f"切换开机自启失败 (enabled={enabled}): {exc}")
        return False


def _enable_dpi_awareness() -> str:
    """在创建任何窗口前开启 Windows Per-Monitor DPI Awareness v2，避免 4K 缩放下托盘菜单模糊。"""
    if sys.platform != "win32":
        return "non-win32"
    try:
        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        set_ctx = getattr(user32, "SetProcessDpiAwarenessContext", None)
        if set_ctx is not None:
            set_ctx.argtypes = [ctypes.c_void_p]
            set_ctx.restype = ctypes.c_bool
            # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 == (DPI_AWARENESS_CONTEXT)-4
            if set_ctx(ctypes.c_void_p(-4)):
                return "per-monitor-v2"
    except Exception:
        pass
    try:
        shcore = ctypes.windll.shcore  # type: ignore[attr-defined]
        # PROCESS_PER_MONITOR_DPI_AWARE == 2
        if shcore.SetProcessDpiAwareness(2) == 0:
            return "per-monitor-v1"
    except Exception:
        pass
    try:
        if ctypes.windll.user32.SetProcessDPIAware():  # type: ignore[attr-defined]
            return "system"
    except Exception:
        pass
    return "unchanged"


def _build_tray_icon_class():
    """在 Windows 下将右键菜单改为左对齐向上展开（托盘图标位于菜单左下角）。"""
    import pystray

    if sys.platform != "win32":
        return pystray.Icon

    from ctypes import wintypes
    from pystray._util import win32 as pystray_win32

    class _LeftAlignedWin32Icon(pystray.Icon):
        def _on_notify(self, wparam, lparam):
            if lparam == pystray_win32.WM_LBUTTONUP:
                self()
            elif self._menu_handle and lparam == pystray_win32.WM_RBUTTONUP:
                try:
                    self.update_menu()
                except Exception:
                    pass
                pystray_win32.SetForegroundWindow(self._hwnd)

                point = wintypes.POINT()
                pystray_win32.GetCursorPos(ctypes.byref(point))

                hmenu, descriptors = self._menu_handle
                index = pystray_win32.TrackPopupMenuEx(
                    hmenu,
                    pystray_win32.TPM_LEFTALIGN
                    | pystray_win32.TPM_BOTTOMALIGN
                    | pystray_win32.TPM_RETURNCMD,
                    point.x,
                    point.y,
                    self._menu_hwnd,
                    None,
                )
                if index > 0:
                    descriptors[index - 1](self)

    return _LeftAlignedWin32Icon


def compose_tray_icon(status: str, icon_path: Path | None = None):
    """基于 assets/icon.png 绘制托盘图标（4x 超采样抗锯齿），并在右下角叠加状态圆点。"""
    from PIL import Image, ImageDraw

    src = icon_path or (ASSETS_DIR / "icon.png")
    target_size = 64
    canvas_size = 256
    if src.is_file():
        base = Image.open(src).convert("RGBA").resize((canvas_size, canvas_size), Image.Resampling.LANCZOS)
    else:
        base = Image.new("RGBA", (canvas_size, canvas_size), (28, 36, 52, 255))
        draw_fallback = ImageDraw.Draw(base)
        draw_fallback.rounded_rectangle(
            (16, 16, canvas_size - 16, canvas_size - 16),
            radius=56,
            fill=(56, 130, 246, 255),
        )

    dot_colors = {
        "running": (34, 197, 94, 255),   # 绿：运行中
        "starting": (250, 204, 21, 255), # 黄：启动/重启中
        "stopped": (148, 163, 184, 255), # 灰：已停止
        "crashed": (239, 68, 68, 255),   # 红：异常退出
    }
    color = dot_colors.get(status, dot_colors["stopped"])
    draw = ImageDraw.Draw(base)
    r = 40
    margin = 12
    border = 8
    cx, cy = canvas_size - r - margin, canvas_size - r - margin
    # 白色外描边 + 状态实心圆，浅色/深色任务栏均清晰
    draw.ellipse(
        (cx - r - border, cy - r - border, cx + r + border, cy + r + border),
        fill=(255, 255, 255, 245),
    )
    draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=color)
    return base.resize((target_size, target_size), Image.Resampling.LANCZOS)


class LogHub:
    """内存环形缓冲 + 仅本机监听的 Token 鉴权实时日志流与控制命令服务。"""

    def __init__(
        self,
        max_lines: int = _DEFAULT_RING_LINES,
        *,
        on_command: Callable[[str], tuple[bool, str]] | None = None,
    ) -> None:
        self._buffer: collections.deque[bytes] = collections.deque(maxlen=max_lines)
        self._clients: set[queue.Queue[bytes | None]] = set()
        self._lock = threading.Lock()
        self._token = secrets.token_urlsafe(24)
        self._on_command = on_command
        self._sock: socket.socket | None = None
        self._port: int = 0
        self._closed = threading.Event()
        self._accept_thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return self._port

    @property
    def token(self) -> str:
        return self._token

    def start(self) -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(8)
        sock.settimeout(0.5)
        self._sock = sock
        self._port = int(sock.getsockname()[1])
        self._closed.clear()
        self._accept_thread = threading.Thread(target=self._accept_loop, name="tray-loghub", daemon=True)
        self._accept_thread.start()
        return self._port

    def publish(self, line: bytes) -> None:
        if not line:
            return
        with self._lock:
            self._buffer.append(line)
            clients = list(self._clients)
        for q in clients:
            try:
                q.put_nowait(line)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(line)
                except Exception:
                    pass

    def publish_banner(self, text: str, ansi_color: str = "\x1b[36m") -> None:
        self.publish(f"{ansi_color}{text}\x1b[0m\r\n".encode("utf-8"))

    def snapshot(self) -> list[bytes]:
        with self._lock:
            return list(self._buffer)

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._closed.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(conn,), daemon=True)
            t.start()

    def _handle_client(self, conn: socket.socket) -> None:
        q: queue.Queue[bytes | None] = queue.Queue(maxsize=_CLIENT_QUEUE_MAXSIZE)
        registered = False
        try:
            conn.settimeout(3.0)
            auth_buf = b""
            while b"\n" not in auth_buf and len(auth_buf) < 256:
                chunk = conn.recv(256)
                if not chunk:
                    return
                auth_buf += chunk
            provided = auth_buf.split(b"\n", 1)[0].strip().decode("utf-8", errors="ignore")
            if " CMD:" in provided:
                tok_part, cmd_part = provided.split(" CMD:", 1)
                if not hmac.compare_digest(tok_part.strip(), self._token):
                    return
                cmd_name = cmd_part.strip().lower()
                if self._on_command is None:
                    conn.sendall(b"ERR unsupported\n")
                    return
                try:
                    ok, msg = self._on_command(cmd_name)
                except Exception as exc:
                    ok, msg = False, str(exc)
                status = "OK" if ok else "ERR"
                clean_msg = " ".join(str(msg).split())[:240]
                conn.sendall(f"{status} {clean_msg}\n".encode("utf-8"))
                return

            if not hmac.compare_digest(provided, self._token):
                return
            conn.settimeout(None)

            with self._lock:
                history = list(self._buffer)
                self._clients.add(q)
                registered = True

            for item in history:
                conn.sendall(item)

            while not self._closed.is_set():
                try:
                    item = q.get(timeout=0.5)
                except queue.Empty:
                    continue
                if item is None:
                    break
                conn.sendall(item)
        except OSError:
            pass
        finally:
            if registered:
                with self._lock:
                    self._clients.discard(q)
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._closed.set()
        with self._lock:
            clients = list(self._clients)
        for q in clients:
            try:
                q.put_nowait(None)
            except Exception:
                pass
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None


def _is_port_listening(host: str, port: int, timeout: float = 0.25) -> bool:
    """探测指定本地回环地址与端口是否仍处于监听/占用状态。"""
    probe_host = "127.0.0.1" if host in {"0.0.0.0", ""} else ("::1" if host == "::" else host)
    family = socket.AF_INET6 if ":" in probe_host else socket.AF_INET
    if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            sock.bind((probe_host, port))
            return False
        except OSError:
            return True
        finally:
            sock.close()
    try:
        with socket.create_connection((probe_host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _wait_for_port_release(
    host: str,
    port: int,
    *,
    timeout_seconds: float = 2.0,
    poll_interval: float = 0.1,
) -> bool:
    """轮询等待旧进程释放监听端口；超时仍未释放返回 False，已释放返回 True。"""
    if port <= 0 or not _is_port_listening(host, port):
        return True
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    step = max(0.01, poll_interval)
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(step, remaining))
        if not _is_port_listening(host, port):
            return True
    return not _is_port_listening(host, port)


class ServerProcessManager:
    """后台无窗口托管 run.py，捕获输出并推送到 LogHub。"""

    def __init__(
        self,
        log_hub: LogHub,
        *,
        project_root: Path = PROJECT_ROOT,
        bind_host: str | None = None,
        bind_port: int | None = None,
        port_wait_timeout: float = 2.0,
        on_state_change: Callable[[str, int | None], None] | None = None,
    ) -> None:
        self._log_hub = log_hub
        self._project_root = project_root
        default_host, default_port = _read_bind_address(project_root)
        self._bind_host = bind_host or default_host
        self._bind_port = bind_port if bind_port is not None else default_port
        self._port_wait_timeout = max(0.0, float(port_wait_timeout))
        self._on_state_change = on_state_change
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._stopping = False
        self._state = "stopped"
        self._last_exit_code: int | None = None

    @property
    def state(self) -> str:
        with self._lock:
            return self._state

    @property
    def last_exit_code(self) -> int | None:
        with self._lock:
            return self._last_exit_code

    @property
    def pid(self) -> int | None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return self._proc.pid
            return None

    def is_running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def _set_state(self, state: str, exit_code: int | None = None) -> None:
        with self._lock:
            self._state = state
            self._last_exit_code = exit_code
        if self._on_state_change is not None:
            try:
                self._on_state_change(state, exit_code)
            except Exception:
                pass

    def start(self) -> bool:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return True
            self._stopping = False

        python_exe, _ = _resolve_python_executables(self._project_root)
        run_py = self._project_root / "run.py"
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUNBUFFERED"] = "1"
        env["WIN_MCP_FORCE_COLOR"] = "1"
        env.pop("WIN_MCP_SKIP_BANNER_HEADER", None)

        creationflags = 0
        if sys.platform == "win32":
            creationflags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP

        self._set_state("starting", None)
        if not _wait_for_port_release(
            self._bind_host,
            self._bind_port,
            timeout_seconds=self._port_wait_timeout,
        ):
            msg = (
                f"端口 {self._bind_host}:{self._bind_port} 在 "
                f"{self._port_wait_timeout:.1f}s 内仍被占用，取消启动"
            )
            _write_tray_log(msg)
            self._log_hub.publish_banner(f"[托盘] {msg}", "\x1b[31m")
            self._set_state("crashed", -1)
            return False

        try:
            proc = subprocess.Popen(
                [str(python_exe), "-X", "utf8", str(run_py)],
                cwd=str(self._project_root),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                bufsize=0,
                creationflags=creationflags,
            )
        except Exception as exc:
            _write_tray_log(f"启动 run.py 失败: {exc}")
            self._log_hub.publish_banner(f"[托盘] 启动服务失败: {exc}", "\x1b[31m")
            self._set_state("crashed", -1)
            return False

        with self._lock:
            self._proc = proc

        self._set_state("running", None)
        reader = threading.Thread(target=self._pump_output, args=(proc,), name="tray-stdout-pump", daemon=True)
        reader.start()
        return True

    def _pump_output(self, proc: subprocess.Popen[bytes]) -> None:
        stream = proc.stdout
        tail_lines: collections.deque[str] = collections.deque(maxlen=12)
        try:
            if stream is not None:
                for raw_line in iter(stream.readline, b""):
                    if not raw_line:
                        break
                    self._log_hub.publish(raw_line)
                    cleaned = redact_log_text(
                        strip_ansi(raw_line.decode("utf-8", errors="replace")).strip()
                    )
                    if cleaned:
                        tail_lines.append(cleaned[:240])
        except Exception as exc:
            _write_tray_log(f"读取子进程输出异常: {exc}")
        finally:
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass
            exit_code = proc.wait()
            with self._lock:
                is_current = self._proc is proc
                stopping = self._stopping
                if is_current:
                    self._proc = None
            if is_current:
                if stopping or exit_code == 0:
                    self._log_hub.publish_banner(f"────────── 服务已停止 (exit={exit_code}) ──────────", "\x1b[90m")
                    self._set_state("stopped", exit_code)
                else:
                    tail_summary = " | ".join(tail_lines) if tail_lines else "<无输出>"
                    _write_tray_log(f"run.py 异常退出 (exit={exit_code}) | tail: {tail_summary}")
                    self._log_hub.publish_banner(f"────────── 服务异常退出 (exit={exit_code}) ──────────", "\x1b[31m")
                    self._set_state("crashed", exit_code)

    def stop(self, timeout: float = 4.0) -> None:
        with self._lock:
            proc = self._proc
            self._stopping = True
        if proc is None or proc.poll() is not None:
            self._set_state("stopped", 0)
            return

        pid = proc.pid
        try:
            proc.terminate()
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self._kill_tree(pid)
            try:
                proc.wait(timeout=2.0)
            except Exception:
                pass
        except OSError:
            pass
        finally:
            with self._lock:
                if self._proc is proc:
                    self._proc = None
            self._set_state("stopped", 0)
    def restart(self) -> None:
        self._log_hub.publish_banner("────────── 正在重启服务... ──────────", "\x1b[36m")
        self.stop()
        time.sleep(0.25)
        self.start()

    @staticmethod
    def _kill_tree(pid: int) -> None:
        if sys.platform == "win32":
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                    timeout=5,
                    check=False,
                )
            except Exception:
                pass


_LOG_VIEWER_TITLE = "gemini-win-mcp · 实时日志"
_INSPECT_VIEWER_TITLE = "gemini-win-mcp · 控制台"
_WT_WINDOW_CLASS = "CASCADIA_HOSTING_WINDOW_CLASS"
_LOG_WINDOW_LOCK = threading.Lock()
_LOG_VIEWER_PROC: subprocess.Popen[Any] | None = None
_INSPECT_WINDOW_LOCK = threading.Lock()
_INSPECT_VIEWER_PROC: subprocess.Popen[Any] | None = None


def _is_window_title_match(title_text: str, target_title: str) -> bool:
    if not title_text or not target_title:
        return False
    return target_title in title_text


def _find_windows_terminal_hwnds() -> list[int]:
    """枚举可见的 Windows Terminal 顶层窗口句柄（按 Z 序）。"""
    if sys.platform != "win32":
        return []
    try:
        from ctypes import wintypes

        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        matched: list[int] = []
        enum_proc_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        def _enum_cb(hwnd: int, _lparam: int) -> bool:
            if not user32.IsWindowVisible(hwnd):
                return True
            buf = ctypes.create_unicode_buffer(256)
            if user32.GetClassNameW(hwnd, buf, 256) > 0 and buf.value == _WT_WINDOW_CLASS:
                matched.append(int(hwnd))
            return True

        user32.EnumWindows(enum_proc_type(_enum_cb), 0)
        return matched
    except Exception:
        return []


def _find_matching_top_level_hwnds(target_title: str = _LOG_VIEWER_TITLE) -> list[int]:
    """枚举可见顶层窗口，返回标题包含目标日志标题的句柄列表（按 Z 序）。"""
    if sys.platform != "win32":
        return []
    try:
        from ctypes import wintypes

        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        matched: list[int] = []
        enum_proc_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        def _enum_cb(hwnd: int, _lparam: int) -> bool:
            if not user32.IsWindowVisible(hwnd):
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            if length <= 0:
                return True
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            if _is_window_title_match(buf.value, target_title):
                matched.append(int(hwnd))
            return True

        user32.EnumWindows(enum_proc_type(_enum_cb), 0)
        if not matched:
            exact = int(user32.FindWindowW(None, target_title) or 0)
            if exact:
                matched.append(exact)
        return matched
    except Exception:
        return []


def _activate_hwnd(hwnd: int) -> None:
    """在 Windows 下恢复并置顶激活指定窗口句柄（含后台托盘前台锁兜底）。"""
    if sys.platform != "win32" or not hwnd:
        return
    try:
        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        sw_restore = 9
        sw_show = 5
        if user32.IsIconic(hwnd):
            user32.ShowWindow(hwnd, sw_restore)
        else:
            user32.ShowWindow(hwnd, sw_show)
        user32.BringWindowToTop(hwnd)
        user32.SetForegroundWindow(hwnd)
        if int(user32.GetForegroundWindow() or 0) != int(hwnd):
            fg_hwnd = int(user32.GetForegroundWindow() or 0)
            fg_tid = int(user32.GetWindowThreadProcessId(fg_hwnd, None)) if fg_hwnd else 0
            cur_tid = int(kernel32.GetCurrentThreadId())
            attached = False
            if fg_tid and fg_tid != cur_tid:
                attached = bool(user32.AttachThreadInput(cur_tid, fg_tid, True))
            try:
                user32.BringWindowToTop(hwnd)
                user32.SetForegroundWindow(hwnd)
            finally:
                if attached:
                    user32.AttachThreadInput(cur_tid, fg_tid, False)
    except Exception:
        pass


def _focus_windows_terminal_tab(target_title: str = _LOG_VIEWER_TITLE) -> bool:
    """通过 Windows UI Automation 在已打开的 Windows Terminal 中定位日志页签并唤醒切换。"""
    if sys.platform != "win32" or not target_title:
        return False
    hwnds = _find_windows_terminal_hwnds()
    if not hwnds:
        return False

    from ctypes import wintypes

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", ctypes.c_ulong),
            ("Data2", ctypes.c_ushort),
            ("Data3", ctypes.c_ushort),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class _VARIANT_I4(ctypes.Structure):
        _fields_ = [
            ("vt", ctypes.c_ushort),
            ("wReserved1", ctypes.c_ushort),
            ("wReserved2", ctypes.c_ushort),
            ("wReserved3", ctypes.c_ushort),
            ("lVal", ctypes.c_long),
            ("_pad", ctypes.c_byte * 12),
        ]

    ole32 = ctypes.windll.ole32  # type: ignore[attr-defined]
    oleaut32 = ctypes.windll.oleaut32  # type: ignore[attr-defined]
    ole32.CLSIDFromString.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_GUID)]
    ole32.CLSIDFromString.restype = ctypes.c_long
    ole32.CoCreateInstance.argtypes = [
        ctypes.POINTER(_GUID),
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_GUID),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    ole32.CoCreateInstance.restype = ctypes.c_long
    oleaut32.SysFreeString.argtypes = [ctypes.c_void_p]

    def _parse_guid(raw: str) -> _GUID:
        g = _GUID()
        ole32.CLSIDFromString(raw, ctypes.byref(g))
        return g

    def _com_call(ptr: int, index: int, restype: Any, argtypes: list[Any], *args: Any) -> Any:
        vtable = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value
        fn_addr = ctypes.cast(vtable, ctypes.POINTER(ctypes.c_void_p))[index]
        fn = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)(fn_addr)
        return fn(ptr, *args)

    def _com_release(ptr_ref: ctypes.c_void_p) -> None:
        if ptr_ref.value:
            try:
                _com_call(ptr_ref.value, 2, ctypes.c_ulong, [])
            except Exception:
                pass
            ptr_ref.value = None

    coinit_hr = ole32.CoInitializeEx(None, 2)  # COINIT_APARTMENTTHREADED
    need_uninit = coinit_hr in (0, 1)
    uia = ctypes.c_void_p()
    cond = ctypes.c_void_p()
    try:
        clsid_uia = _parse_guid("{ff48dba4-60ef-4201-aa87-54103eef594e}")
        iid_uia = _parse_guid("{30cbe57d-d9d0-452a-ab13-7ac5ac4825ee}")
        iid_sel = _parse_guid("{a8efa66a-0fda-421a-9194-38021f3578ea}")
        hr = ole32.CoCreateInstance(
            ctypes.byref(clsid_uia), None, 1, ctypes.byref(iid_uia), ctypes.byref(uia)
        )
        if hr != 0 or not uia.value:
            return False

        var = _VARIANT_I4()
        var.vt = 3  # VT_I4
        var.lVal = 50019  # UIA_TabItemControlTypeId
        # IUIAutomation::CreatePropertyCondition (vtable 23), UIA_ControlTypePropertyId = 30003
        hr = _com_call(
            uia.value,
            23,
            ctypes.c_long,
            [ctypes.c_int, _VARIANT_I4, ctypes.POINTER(ctypes.c_void_p)],
            30003,
            var,
            ctypes.byref(cond),
        )
        if hr != 0 or not cond.value:
            return False

        for hwnd in hwnds:
            win_elem = ctypes.c_void_p()
            tab_arr = ctypes.c_void_p()
            try:
                # IUIAutomation::ElementFromHandle (vtable 6)
                hr = _com_call(
                    uia.value,
                    6,
                    ctypes.c_long,
                    [wintypes.HWND, ctypes.POINTER(ctypes.c_void_p)],
                    hwnd,
                    ctypes.byref(win_elem),
                )
                if hr != 0 or not win_elem.value:
                    continue
                # IUIAutomationElement::FindAll (vtable 6), TreeScope_Descendants = 4
                hr = _com_call(
                    win_elem.value,
                    6,
                    ctypes.c_long,
                    [ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)],
                    4,
                    cond.value,
                    ctypes.byref(tab_arr),
                )
                if hr != 0 or not tab_arr.value:
                    continue
                length = ctypes.c_int(0)
                # IUIAutomationElementArray::get_Length (vtable 3)
                _com_call(
                    tab_arr.value,
                    3,
                    ctypes.c_long,
                    [ctypes.POINTER(ctypes.c_int)],
                    ctypes.byref(length),
                )
                for idx in range(length.value):
                    tab_elem = ctypes.c_void_p()
                    sel_pat = ctypes.c_void_p()
                    try:
                        # IUIAutomationElementArray::GetElement (vtable 4)
                        hr = _com_call(
                            tab_arr.value,
                            4,
                            ctypes.c_long,
                            [ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)],
                            idx,
                            ctypes.byref(tab_elem),
                        )
                        if hr != 0 or not tab_elem.value:
                            continue
                        name_bstr = ctypes.c_void_p()
                        # IUIAutomationElement::get_CurrentName (vtable 23)
                        _com_call(
                            tab_elem.value,
                            23,
                            ctypes.c_long,
                            [ctypes.POINTER(ctypes.c_void_p)],
                            ctypes.byref(name_bstr),
                        )
                        name = ctypes.wstring_at(name_bstr.value) if name_bstr.value else ""
                        if name_bstr.value:
                            oleaut32.SysFreeString(name_bstr)
                        if not _is_window_title_match(name, target_title):
                            continue

                        _activate_hwnd(hwnd)
                        # IUIAutomationElement::GetCurrentPatternAs (vtable 14), UIA_SelectionItemPatternId = 10010
                        hr_pat = _com_call(
                            tab_elem.value,
                            14,
                            ctypes.c_long,
                            [ctypes.c_int, ctypes.POINTER(_GUID), ctypes.POINTER(ctypes.c_void_p)],
                            10010,
                            ctypes.byref(iid_sel),
                            ctypes.byref(sel_pat),
                        )
                        if hr_pat == 0 and sel_pat.value:
                            # IUIAutomationSelectionItemPattern::Select (vtable 3)
                            _com_call(sel_pat.value, 3, ctypes.c_long, [])
                        return True
                    finally:
                        _com_release(sel_pat)
                        _com_release(tab_elem)
            finally:
                _com_release(tab_arr)
                _com_release(win_elem)
        return False
    except Exception:
        return False
    finally:
        _com_release(cond)
        _com_release(uia)
        if need_uninit:
            try:
                ole32.CoUninitialize()
            except Exception:
                pass


def _focus_existing_log_window(title: str = _LOG_VIEWER_TITLE) -> bool:
    """查找已打开的实时日志窗口（含 Windows Terminal 非激活页签）并恢复/置顶唤醒。"""
    if _focus_windows_terminal_tab(title):
        return True
    hwnds = _find_matching_top_level_hwnds(title)
    if not hwnds:
        return False
    for hwnd in hwnds:
        _activate_hwnd(hwnd)
    return True


def _has_active_log_viewer_process() -> bool:
    """检测当前托盘进程是否已拉起且仍存活的实时日志查看器进程。"""
    global _LOG_VIEWER_PROC
    if _LOG_VIEWER_PROC is None:
        return False
    if _LOG_VIEWER_PROC.poll() is not None:
        _LOG_VIEWER_PROC = None
        return False
    return True


def _has_any_log_viewer_window(title: str = _LOG_VIEWER_TITLE) -> bool:
    """即使查看器进程未由当前托盘实例记录（如托盘刚重启），只要已有同标题日志窗口就视为已存在。"""
    return bool(_find_matching_top_level_hwnds(title))


def _acquire_viewer_lockfile(project_root: Path) -> Path:
    lock_dir = project_root / "data" / "logs" / "tray"
    lock_dir.mkdir(parents=True, exist_ok=True)
    return lock_dir / ".live_log_viewer.pid"


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform != "win32":
        return False
    try:
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong(0)
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return int(exit_code.value) == STILL_ACTIVE
            return False
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return False


def _read_running_viewer_pid(project_root: Path) -> int | None:
    pid_file = _acquire_viewer_lockfile(project_root)
    if not pid_file.is_file():
        return None
    try:
        raw = pid_file.read_text(encoding="utf-8").strip()
        pid = int(raw)
        if _is_pid_alive(pid):
            return pid
    except Exception:
        pass
    return None


def _write_running_viewer_pid(project_root: Path, pid: int | None) -> None:
    pid_file = _acquire_viewer_lockfile(project_root)
    try:
        if pid is None or pid <= 0:
            if pid_file.exists():
                pid_file.unlink(missing_ok=True)
            return
        pid_file.write_text(str(int(pid)), encoding="utf-8")
    except Exception:
        pass


def _acquire_hub_info_file(project_root: Path) -> Path:
    lock_dir = project_root / "data" / "logs" / "tray"
    lock_dir.mkdir(parents=True, exist_ok=True)
    return lock_dir / ".log_hub.json"


def _acquire_tray_status_file(project_root: Path) -> Path:
    lock_dir = project_root / "data" / "logs" / "tray"
    lock_dir.mkdir(parents=True, exist_ok=True)
    return lock_dir / ".tray_status.json"


def _write_tray_status(project_root: Path, payload: dict[str, Any]) -> Path:
    """将托盘与受管服务当前运行状态原子写入 .tray_status.json，供 TUI 服务概览页读取。"""
    status_file = _acquire_tray_status_file(project_root)
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    tmp_file = status_file.with_suffix(".json.tmp")
    try:
        tmp_file.write_text(raw, encoding="utf-8")
        os.replace(tmp_file, status_file)
    except Exception:
        try:
            status_file.write_text(raw, encoding="utf-8")
        except Exception:
            pass
        try:
            tmp_file.unlink(missing_ok=True)
        except Exception:
            pass
    return status_file


def _cleanup_tray_status(project_root: Path) -> None:
    status_file = _acquire_tray_status_file(project_root)
    try:
        if not status_file.is_file():
            return
        data = json.loads(status_file.read_text(encoding="utf-8"))
        if isinstance(data, dict) and int(data.get("tray_pid") or 0) == os.getpid():
            status_file.unlink(missing_ok=True)
    except Exception:
        pass


def send_hub_command(
    project_root: Path,
    command: str,
    *,
    hub_file: Path | None = None,
    timeout: float = 2.0,
) -> tuple[bool, str]:
    """向正在运行的托盘 LogHub 发送 Token 鉴权控制指令（restart / stop / start）。"""
    target = hub_file or _acquire_hub_info_file(project_root)
    if not target.is_file():
        return False, "未检测到运行中的托盘（缺少 .log_hub.json）"
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        host = str(data.get("host") or "127.0.0.1").strip() or "127.0.0.1"
        port = int(data["port"])
        token = str(data["token"]).strip()
    except Exception as exc:
        return False, f"读取托盘端点失败: {exc}"
    if port <= 0 or not token:
        return False, "托盘端点配置无效"

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(f"{token} CMD:{command.strip().lower()}\n".encode("utf-8"))
            resp = b""
            while b"\n" not in resp and len(resp) < 512:
                chunk = sock.recv(256)
                if not chunk:
                    break
                resp += chunk
    except OSError as exc:
        return False, f"连接托盘控制通道失败: {exc}"

    text = resp.decode("utf-8", errors="replace").strip()
    if text.startswith("OK"):
        return True, text[2:].strip() or f"已执行 {command}"
    if text.startswith("ERR"):
        return False, text[3:].strip() or f"执行 {command} 失败"
    return False, f"托盘无有效响应（{text or '空响应'}）"


def _write_log_hub_info(project_root: Path, log_hub: LogHub) -> Path:
    """将当前托盘 LogHub 的监听端口与鉴权 token 原子写入本地文件，供已有日志窗口在托盘重启后自动重连。"""
    hub_file = _acquire_hub_info_file(project_root)
    if log_hub.port <= 0 or not log_hub.token:
        return hub_file
    payload = json.dumps(
        {
            "host": "127.0.0.1",
            "port": int(log_hub.port),
            "token": str(log_hub.token),
            "pid": os.getpid(),
        },
        ensure_ascii=False,
    )
    tmp_file = hub_file.with_suffix(".json.tmp")
    try:
        tmp_file.write_text(payload, encoding="utf-8")
        os.replace(tmp_file, hub_file)
    except Exception:
        try:
            hub_file.write_text(payload, encoding="utf-8")
        except Exception:
            pass
        try:
            tmp_file.unlink(missing_ok=True)
        except Exception:
            pass
    return hub_file


def _cleanup_log_hub_info(project_root: Path) -> None:
    """托盘退出时仅清理属于当前进程的 .log_hub.json，避免误删已启动新托盘的端点文件。"""
    hub_file = _acquire_hub_info_file(project_root)
    try:
        if not hub_file.is_file():
            return
        data = json.loads(hub_file.read_text(encoding="utf-8"))
        if isinstance(data, dict) and int(data.get("pid") or 0) == os.getpid():
            hub_file.unlink(missing_ok=True)
    except Exception:
        pass


def open_live_log_terminal(log_hub: LogHub, project_root: Path = PROJECT_ROOT) -> None:
    """优先唤醒已存在的实时日志窗口/页签；若查看器进程已存在则不重复开新标签页。"""
    global _LOG_VIEWER_PROC
    with _LOG_WINDOW_LOCK:
        hub_file = _write_log_hub_info(project_root, log_hub)

        # 1. 优先直接查找并唤醒已存在的终端窗口/页签（兼容多页签与托盘重启）
        if _focus_existing_log_window(_LOG_VIEWER_TITLE):
            return

        # 2. 当前托盘进程内已有运行中的查看器进程（如传统控制台正在初始化）
        if _has_active_log_viewer_process():
            _focus_existing_log_window(_LOG_VIEWER_TITLE)
            return

        # 3. 持久化 PID 仍在运行（真正驻留的 log_viewer.py 进程）
        existing_pid = _read_running_viewer_pid(project_root)
        if existing_pid is not None:
            _focus_existing_log_window(_LOG_VIEWER_TITLE)
            return

        python_exe, _ = _resolve_python_executables(project_root)
        viewer_script = project_root / "src" / "win_mcp" / "ops" / "log_viewer.py"
        pid_file = _acquire_viewer_lockfile(project_root)
        viewer_args = [
            str(python_exe),
            "-X",
            "utf8",
            str(viewer_script),
            "--port",
            str(log_hub.port),
            "--token",
            log_hub.token,
            "--pid-file",
            str(pid_file),
            "--hub-file",
            str(hub_file),
        ]

        wt_exe = shutil.which("wt.exe")
        try:
            if wt_exe:
                # wt.exe 为短命启动器，不记录其 PID，由驻留的 log_viewer.py 自行维护 pid_file
                subprocess.Popen(
                    [
                        wt_exe,
                        "-w",
                        "0",
                        "new-tab",
                        "--title",
                        _LOG_VIEWER_TITLE,
                        "--suppressApplicationTitle",
                        *viewer_args,
                    ],
                    cwd=str(project_root),
                )
                _LOG_VIEWER_PROC = None
            else:
                flags = subprocess.CREATE_NEW_CONSOLE if sys.platform == "win32" else 0
                proc = subprocess.Popen(
                    viewer_args,
                    cwd=str(project_root),
                    creationflags=flags,
                )
                _LOG_VIEWER_PROC = proc
                if getattr(proc, "pid", None) is not None:
                    _write_running_viewer_pid(project_root, proc.pid)
        except Exception as exc:
            _LOG_VIEWER_PROC = None
            _write_tray_log(f"打开实时日志终端失败: {exc}")


def _has_active_inspect_viewer_process() -> bool:
    global _INSPECT_VIEWER_PROC
    if _INSPECT_VIEWER_PROC is None:
        return False
    if _INSPECT_VIEWER_PROC.poll() is not None:
        _INSPECT_VIEWER_PROC = None
        return False
    return True


def _acquire_inspect_lockfile(project_root: Path) -> Path:
    lock_dir = project_root / "data" / "logs" / "tray"
    lock_dir.mkdir(parents=True, exist_ok=True)
    return lock_dir / ".inspect_viewer.pid"


def _read_running_inspect_pid(project_root: Path) -> int | None:
    pid_file = _acquire_inspect_lockfile(project_root)
    if not pid_file.is_file():
        return None
    try:
        raw = pid_file.read_text(encoding="utf-8").strip()
        pid = int(raw)
        if _is_pid_alive(pid):
            return pid
    except Exception:
        pass
    return None


def _write_running_inspect_pid(project_root: Path, pid: int | None) -> None:
    pid_file = _acquire_inspect_lockfile(project_root)
    try:
        if pid is None or pid <= 0:
            if pid_file.exists():
                pid_file.unlink(missing_ok=True)
            return
        pid_file.write_text(str(int(pid)), encoding="utf-8")
    except Exception:
        pass


def open_inspect_terminal(
    project_root: Path = PROJECT_ROOT,
    *,
    initial_tab: str | None = None,
) -> None:
    """打开或唤醒统一 TUI 控制台窗口/页签（复用 Windows Terminal 聚焦逻辑）。"""
    global _INSPECT_VIEWER_PROC
    with _INSPECT_WINDOW_LOCK:
        if _focus_existing_log_window(_INSPECT_VIEWER_TITLE):
            return

        if _has_active_inspect_viewer_process():
            _focus_existing_log_window(_INSPECT_VIEWER_TITLE)
            return

        existing_pid = _read_running_inspect_pid(project_root)
        if existing_pid is not None:
            _focus_existing_log_window(_INSPECT_VIEWER_TITLE)
            return

        python_exe, _ = _resolve_python_executables(project_root)
        inspect_script = project_root / "src" / "win_mcp" / "ops" / "inspect_cli.py"
        pid_file = _acquire_inspect_lockfile(project_root)
        hub_file = _acquire_hub_info_file(project_root)
        viewer_args = [
            str(python_exe),
            "-X",
            "utf8",
            str(inspect_script),
            "--pid-file",
            str(pid_file),
            "--hub-file",
            str(hub_file),
        ]
        if initial_tab:
            viewer_args.extend(["--tab", initial_tab])

        wt_exe = shutil.which("wt.exe")
        try:
            if wt_exe:
                subprocess.Popen(
                    [
                        wt_exe,
                        "-w",
                        "0",
                        "new-tab",
                        "--title",
                        _INSPECT_VIEWER_TITLE,
                        "--suppressApplicationTitle",
                        *viewer_args,
                    ],
                    cwd=str(project_root),
                )
                _INSPECT_VIEWER_PROC = None
            else:
                flags = subprocess.CREATE_NEW_CONSOLE if sys.platform == "win32" else 0
                proc = subprocess.Popen(
                    viewer_args,
                    cwd=str(project_root),
                    creationflags=flags,
                )
                _INSPECT_VIEWER_PROC = proc
                if getattr(proc, "pid", None) is not None:
                    _write_running_inspect_pid(project_root, proc.pid)
        except Exception as exc:
            _INSPECT_VIEWER_PROC = None
            _write_tray_log(f"打开控制台终端失败: {exc}")

def _acquire_single_instance_mutex() -> Any | None:
    """获取 Windows 单实例命名互斥体；已存在则返回 None。"""
    if sys.platform != "win32":
        return object()
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    handle = kernel32.CreateMutexW(None, False, _MUTEX_NAME)
    if not handle:
        return None
    if kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
        kernel32.CloseHandle(handle)
        return None
    return handle


def _release_mutex(handle: Any | None) -> None:
    if sys.platform == "win32" and handle:
        try:
            ctypes.windll.kernel32.CloseHandle(handle)  # type: ignore[attr-defined]
        except Exception:
            pass


class TrayApp:
    """封装系统托盘图标、右键菜单与后台服务联动。"""

    def __init__(
        self,
        project_root: Path = PROJECT_ROOT,
        *,
        open_tui_on_start: bool = False,
    ) -> None:
        self._project_root = project_root
        self._open_tui_on_start = open_tui_on_start
        self._bind_host, self._bind_port = _read_bind_address(project_root)
        self._started_at = time.time()
        self._log_hub = LogHub(on_command=self._handle_hub_command)
        self._server = ServerProcessManager(
            self._log_hub,
            project_root=project_root,
            bind_host=self._bind_host,
            bind_port=self._bind_port,
            on_state_change=self._on_server_state_change,
        )
        self._icon: Any = None
        self._exiting = threading.Event()
        self._icons_cache: dict[str, Any] = {}

    def _publish_tray_status(self) -> None:
        _write_tray_status(
            self._project_root,
            {
                "tray_pid": os.getpid(),
                "admin": is_running_as_admin(),
                "server_state": self._server.state,
                "server_pid": self._server.pid,
                "last_exit_code": self._server.last_exit_code,
                "bind_host": self._bind_host,
                "bind_port": self._bind_port,
                "log_hub_port": self._log_hub.port,
                "started_at": self._started_at,
                "updated_at": time.time(),
            },
        )

    def _handle_hub_command(self, cmd: str) -> tuple[bool, str]:
        if cmd == "restart":
            threading.Thread(target=self._server.restart, daemon=True).start()
            return True, "已触发重启服务"
        if cmd == "stop":
            threading.Thread(target=self._server.stop, daemon=True).start()
            return True, "已触发停止服务"
        if cmd == "start":
            threading.Thread(target=self._server.start, daemon=True).start()
            return True, "已触发启动服务"
        return False, f"未知控制指令: {cmd}"

    def _get_icon_image(self, status: str):
        img = self._icons_cache.get(status)
        if img is None:
            img = compose_tray_icon(status)
            self._icons_cache[status] = img
        return img

    def _raw_status_label(self) -> str:
        state = self._server.state
        if state == "running":
            return f"{self._bind_host}:{self._bind_port}"
        if state == "starting":
            return "正在启动..."
        if state == "crashed":
            code = self._server.last_exit_code
            return f"异常退出(code={code})"
        return "已停止"

    def _status_label(self) -> str:
        base = self._raw_status_label()
        if is_running_as_admin():
            return f"[管理员] {base}"
        return base

    def _tooltip_text(self) -> str:
        raw_status = self._raw_status_label()
        if is_running_as_admin():
            return f"gemini-win-mcp [管理员] {raw_status}"
        return f"gemini-win-mcp {raw_status}"
    def _on_server_state_change(self, state: str, exit_code: int | None) -> None:
        self._publish_tray_status()
        icon = self._icon
        if icon is None or self._exiting.is_set():
            return
        try:
            icon.icon = self._get_icon_image(state)
            icon.title = self._tooltip_text()
            icon.update_menu()
            if state == "crashed":
                icon.notify(
                    f"服务异常退出 (code={exit_code})，左键点击托盘可查看日志",
                    "gemini-win-mcp",
                )
        except Exception:
            pass

    def _action_open_live_log(self, _icon=None, _item=None) -> None:
        open_live_log_terminal(self._log_hub, self._project_root)

    def _action_open_inspect(self, _icon=None, _item=None) -> None:
        open_inspect_terminal(self._project_root)

    def _task_dir(self) -> Path:
        return self._project_root / "data" / "tasks"

    def _list_running_tasks(self) -> list[dict[str, Any]]:
        try:
            items = tasks_ops.load_tasks_snapshot(
                task_dir=self._task_dir(),
                include_ports=False,
            )
        except Exception:
            return []
        return [item for item in items if item.get("status") == "running"]

    def _running_tasks_menu_label(self) -> str:
        return f"后台任务 ({len(self._list_running_tasks())})"

    def _action_kill_task(self, task_id: str, pid: int | None) -> None:
        def _do_kill() -> None:
            killed = False
            if isinstance(pid, int) and pid > 0:
                killed = tasks_ops._kill_process_tree(pid)
            tasks_ops.mark_snapshot_task_killed(
                task_id,
                killed_tree=killed,
                task_dir=self._task_dir(),
            )
            _write_tray_log(
                f"托盘强杀后台任务: task_id={task_id} pid={pid} killed_tree={killed}"
            )
            if self._icon is not None:
                try:
                    self._icon.update_menu()
                except Exception:
                    pass

        threading.Thread(target=_do_kill, daemon=True).start()

    def _build_running_tasks_submenu(self) -> list[Any]:
        import pystray

        running = self._list_running_tasks()
        items: list[Any] = []
        if not running:
            items.append(pystray.MenuItem("暂无运行中任务", None, enabled=False))
        else:
            for task in running:
                task_id = str(task.get("task_id") or "-")
                pid = task.get("pid")
                cmd = " ".join(str(task.get("command") or "").split())
                if len(cmd) > 36:
                    cmd = cmd[:35] + "…"
                pid_tag = f"PID {pid}" if pid else "PID -"
                label = f"{task_id} ({pid_tag}) · {cmd}" if cmd else f"{task_id} ({pid_tag})"
                def _make_kill_cb(tid: str, tpid: int | None):
                    def _cb(_icon: Any, _item: Any) -> None:
                        self._action_kill_task(tid, tpid)

                    return _cb

                task_actions = pystray.Menu(
                    pystray.MenuItem("打开任务与审计", self._action_open_inspect),
                    pystray.MenuItem(
                        f"强杀进程 ({pid_tag})",
                        _make_kill_cb(task_id, pid),
                    ),
                )
                items.append(pystray.MenuItem(label, task_actions))
        items.append(pystray.Menu.SEPARATOR)
        items.append(pystray.MenuItem("打开任务与审计", self._action_open_inspect))
        return items

    def _action_open_log_dir(self, _icon=None, _item=None) -> None:
        try:
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            os.startfile(str(LOG_DIR))  # type: ignore[attr-defined]
        except Exception as exc:
            _write_tray_log(f"打开日志目录失败: {exc}")

    def _action_restart(self, _icon=None, _item=None) -> None:
        threading.Thread(target=self._server.restart, daemon=True).start()

    def _action_toggle_server(self, _icon=None, _item=None) -> None:
        if self._server.is_running():
            threading.Thread(target=self._server.stop, daemon=True).start()
        else:
            threading.Thread(target=self._server.start, daemon=True).start()

    def _action_toggle_autorun(self, _icon=None, _item=None) -> None:
        set_autorun_enabled(not is_autorun_enabled(), self._project_root)
        if self._icon is not None:
            try:
                self._icon.update_menu()
            except Exception:
                pass

    def _action_quit(self, icon=None, _item=None) -> None:
        if self._exiting.is_set():
            return
        self._exiting.set()

        def _shutdown() -> None:
            try:
                self._server.stop()
            finally:
                self._log_hub.close()
                if icon is not None:
                    icon.stop()

        threading.Thread(target=_shutdown, daemon=True).start()

    def _build_menu(self):
        import pystray

        return pystray.Menu(
            pystray.MenuItem(lambda _: self._status_label(), None, enabled=False),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("打开控制台", self._action_open_inspect, default=True),
            pystray.MenuItem("打开日志目录", self._action_open_log_dir),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("重启服务", self._action_restart),
            pystray.MenuItem(
                lambda _: "停止服务" if self._server.is_running() else "启动服务",
                self._action_toggle_server,
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                "开机自启",
                self._action_toggle_autorun,
                checked=lambda _: is_autorun_enabled(),
            ),
            pystray.MenuItem("退出", self._action_quit),
        )

    def run(self) -> None:
        _enable_dpi_awareness()

        icon_cls = _build_tray_icon_class()
        self._log_hub.start()
        _write_log_hub_info(self._project_root, self._log_hub)
        self._publish_tray_status()
        menu = self._build_menu()

        self._icon = icon_cls(
            "gemini-win-mcp",
            icon=self._get_icon_image("starting"),
            title=self._tooltip_text(),
            menu=menu,
        )

        def _setup(icon: Any) -> None:
            icon.visible = True
            self._server.start()
            if self._open_tui_on_start:
                threading.Thread(
                    target=open_inspect_terminal,
                    args=(self._project_root,),
                    daemon=True,
                ).start()

        try:
            self._icon.run(setup=_setup)
        finally:
            self._exiting.set()
            self._server.stop()
            self._log_hub.close()
            _cleanup_log_hub_info(self._project_root)
            _cleanup_tray_status(self._project_root)


def _parse_tray_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--silent", "--no-tui", dest="silent", action="store_true")
    args, _ = parser.parse_known_args(argv if argv is not None else sys.argv[1:])
    return args


def main(argv: list[str] | None = None) -> int:
    _enable_dpi_awareness()
    args = _parse_tray_args(argv)
    mutex = _acquire_single_instance_mutex()
    if mutex is None:
        if not args.silent:
            _write_tray_log("检测到已有托盘实例运行中，自动唤醒控制台窗口")
            open_inspect_terminal(PROJECT_ROOT)
        else:
            _write_tray_log("检测到已有托盘实例运行中（silent），忽略重复启动")
        return 0
    cleanup_old_logs(
        LOG_DIR / TRAY_LOG_PREFIX,
        prefix=TRAY_LOG_PREFIX,
        retention_days=TRAY_LOG_RETENTION_DAYS,
        max_files=TRAY_LOG_MAX_FILES,
    )
    _write_tray_log(
        f"托盘启动 (pid={os.getpid()}, admin={is_running_as_admin()}, silent={args.silent})"
    )
    try:
        app = TrayApp(PROJECT_ROOT, open_tui_on_start=not args.silent)
        app.run()
        return 0
    except Exception:
        _write_tray_log("托盘主进程未捕获异常:\n" + traceback.format_exc())
        return 1
    finally:
        _release_mutex(mutex)


if __name__ == "__main__":
    raise SystemExit(main())
