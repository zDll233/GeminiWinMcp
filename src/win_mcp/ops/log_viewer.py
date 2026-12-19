"""轻量实时日志查看客户端：连接托盘进程的本地 LogHub，实时输出带 ANSI 颜色的日志流。

仅使用 Python 标准库，不依赖 PYTHONPATH，供 Windows Terminal 直接拉起：
    python.exe -X utf8 src/win_mcp/ops/log_viewer.py --port <PORT> --token <TOKEN>
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import socket
import sys
import time


def _write_pid_file(pid_file: str | None) -> None:
    if not pid_file:
        return
    try:
        path = Path(pid_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(str(os.getpid()), encoding="utf-8")
    except Exception:
        pass


def _cleanup_pid_file(pid_file: str | None) -> None:
    if not pid_file:
        return
    try:
        path = Path(pid_file)
        if path.is_file() and path.read_text(encoding="utf-8").strip() == str(os.getpid()):
            path.unlink(missing_ok=True)
    except Exception:
        pass


def _set_console_title(title: str = "gemini-win-mcp · 实时日志") -> None:
    """设置当前控制台窗口标题，供托盘重复查看时识别并唤醒已有窗口。"""
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.kernel32.SetConsoleTitleW(title)  # type: ignore[attr-defined]
    except Exception:
        pass


def _enable_windows_ansi() -> None:
    """确保 Windows 控制台启用 VT100/ANSI 颜色转义序列支持。"""
    if sys.platform != "win32":
        return
    try:
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass


def _write_stdout(data: bytes) -> None:
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(data)
        buf.flush()
    else:
        sys.stdout.write(data.decode("utf-8", errors="replace"))
        sys.stdout.flush()


def _read_hub_endpoint(hub_file: str | None) -> tuple[str, int, str] | None:
    """从托盘写入的端点文件中读取最新的 (host, port, token)。"""
    if not hub_file:
        return None
    try:
        path = Path(hub_file)
        if not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None
        host = str(data.get("host") or "127.0.0.1").strip() or "127.0.0.1"
        port = int(data["port"])
        token = str(data["token"]).strip()
        if port <= 0 or not token:
            return None
        return host, port, token
    except Exception:
        return None


def stream_logs(
    host: str,
    port: int,
    token: str,
    pid_file: str | None = None,
    hub_file: str | None = None,
    reconnect_interval: float = 0.5,
    recv_timeout: float = 0.2,
) -> int:
    _set_console_title()
    _enable_windows_ansi()
    _write_pid_file(pid_file)
    header = (
        "\x1b[90mgemini-win-mcp 实时日志 · 关闭此窗口不会停止后台服务 (Ctrl+C 或点 × 退出)\x1b[0m\r\n"
        "\x1b[90m────────────────────────────────────────────────────────────────────────\x1b[0m\r\n"
    )
    _write_stdout(header.encode("utf-8"))

    cur_host, cur_port, cur_token = host, port, token
    disconnected = False
    wait_notice_shown = False
    poll_sleep = max(0.05, float(reconnect_interval))
    read_timeout = max(0.05, float(recv_timeout))

    try:
        while True:
            if disconnected and hub_file:
                endpoint = _read_hub_endpoint(hub_file)
                if endpoint is None:
                    time.sleep(poll_sleep)
                    continue
                cur_host, cur_port, cur_token = endpoint

            try:
                with socket.create_connection((cur_host, cur_port), timeout=1.0) as sock:
                    sock.sendall(f"{cur_token}\n".encode("utf-8"))
                    # Windows 下无限阻塞的 sock.recv() 不会被 Ctrl+C (SIGINT) 立即打断；
                    # 使用短超时周期性返回 Python 字节码层，使 KeyboardInterrupt 能及时触发。
                    sock.settimeout(read_timeout)
                    received_any = False
                    while True:
                        try:
                            chunk = sock.recv(4096)
                        except TimeoutError:
                            continue
                        if not chunk:
                            break
                        if not received_any:
                            received_any = True
                            if disconnected:
                                _write_stdout(
                                    "\r\n\x1b[32m────────── 已重新连接到托盘日志流 ──────────\x1b[0m\r\n".encode(
                                        "utf-8"
                                    )
                                )
                                disconnected = False
                                wait_notice_shown = False
                        _write_stdout(chunk)
            except OSError as exc:
                if not hub_file:
                    _write_stdout(
                        f"\r\n\x1b[31m[无法连接到托盘日志流 {cur_host}:{cur_port}: {exc}]\x1b[0m\r\n".encode(
                            "utf-8"
                        )
                    )
                    try:
                        input("按回车关闭窗口...")
                    except (EOFError, KeyboardInterrupt):
                        pass
                    return 1
            else:
                if not hub_file:
                    _write_stdout(
                        "\r\n\x1b[33m[托盘日志流已断开，按回车关闭窗口]\x1b[0m\r\n".encode("utf-8")
                    )
                    try:
                        input()
                    except (EOFError, KeyboardInterrupt):
                        pass
                    return 0

            disconnected = True
            if not wait_notice_shown:
                _write_stdout(
                    "\r\n\x1b[33m[托盘日志流已断开，等待托盘重启后自动重连... (Ctrl+C 或点 × 退出)]\x1b[0m\r\n".encode(
                        "utf-8"
                    )
                )
                wait_notice_shown = True
            time.sleep(poll_sleep)
    except KeyboardInterrupt:
        return 0
    finally:
        _cleanup_pid_file(pid_file)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="gemini-win-mcp 实时日志查看器")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--token", required=True)
    parser.add_argument("--pid-file", default=None)
    parser.add_argument("--hub-file", default=None)
    args = parser.parse_args(argv)
    return stream_logs(
        args.host,
        args.port,
        args.token,
        pid_file=args.pid_file,
        hub_file=args.hub_file,
    )


if __name__ == "__main__":
    raise SystemExit(main())
