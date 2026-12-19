"""统一日志系统：双级别分流、毫秒时间戳、Windows 多进程安全按日+按大小切分、脱敏与崩溃钩子。

设计要点：
1. 双级别分流：默认终端 `INFO`（清爽易盯屏），日志文件 `DEBUG`（保留完整诊断细节），
   同时压制 `httpx` / `httpcore` / `watchfiles` 底层刷屏噪声。
2. 控制台与文件统一带毫秒级本地时间戳（如 `2026-12-08 17:58:12.345`），级别列紧凑对齐（`DEBUG` / `INFO ` / `WARN ` / `ERROR` / `CRIT `）。
3. 日志默认落盘到 `data/logs/server-YYYY-MM-DD.log`（超单文件上限自动顺延为 `.001.log` / `.002.log`）：
   - 跨天与超大小均直接切新文件名，绝不调用 `os.rename`，彻底规避 Windows 下 Uvicorn 热重载
     （reloader + worker 双进程）并发轮转触发 `WinError 32`。
   - 双重硬盘上限：单文件上限（默认 10 MB）+ 最多保留文件数（默认 10 个，总计 ≤ 100 MB）+ 按天过期清理（默认 14 天），
     防止日志文件无限增长拖慢读写。
   - 常规级别仅 `flush()` 进 OS 页缓存，仅 `ERROR` 及以上执行 `os.fsync()`，兼顾低 I/O 开销与异常不丢尾。
4. 提供纯 dict（可被 Uvicorn `spawn` 子进程 pickle 传递）的 `build_uvicorn_log_config()`，
   接管 `uvicorn` / `uvicorn.access` / `fastmcp` / `mcp` / `win_mcp` / `root`。
5. 全链路自动脱敏：抹除 Bearer / GitHub / OpenAI token 及 URL 查询串敏感参数（`code` / `state` / `token` 等），
   文件输出同步剥离 ANSI 控制码。
"""

from __future__ import annotations

import atexit
import ctypes
import faulthandler
import logging
import logging.config
import os
import re
import sys
import threading
import time
from copy import copy
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, TextIO

from uvicorn.logging import AccessFormatter as _UvicornAccessFormatter
from uvicorn.logging import DefaultFormatter as _UvicornDefaultFormatter

from ..guards.command_guard import strip_ansi
from ..settings import LOG_DIR, Settings

DEFAULT_LOG_PREFIX = "server"
DEFAULT_CONSOLE_LOG_LEVEL = "info"
DEFAULT_FILE_LOG_LEVEL = "debug"
DEFAULT_MAX_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_FILES = 10
DEFAULT_RETENTION_DAYS = 14
CRASH_LOG_MAX_BYTES = 1 * 1024 * 1024
CRASH_LOG_TRIM_BYTES = 128 * 1024

DEFAULT_LOG_FORMAT = "%(asctime)s | %(leveltag)s | pid=%(process)d | %(name)s | %(message)s"
ACCESS_LOG_FORMAT = (
    '%(asctime)s | %(leveltag)s | pid=%(process)d | %(name)s | '
    '%(client_addr)s - "%(request_line)s" %(status_code)s'
)
CONSOLE_LOG_FORMAT = "%(asctime)s %(leveltag)s %(short_name)s %(message)s"
CONSOLE_ACCESS_LOG_FORMAT = (
    '%(asctime)s %(leveltag)s %(short_name)s '
    '%(client_addr)s - "%(request_line)s" %(status_code)s'
)

_SHORT_LEVEL_NAMES: dict[int, str] = {
    5: "TRAC",
    logging.DEBUG: "DBUG",
    logging.INFO: "INFO",
    logging.WARNING: "WARN",
    logging.ERROR: "ERRO",
    logging.CRITICAL: "CRIT",
}

_LEVEL_ANSI_STYLES: dict[int, str] = {
    5: "\x1b[90m",
    logging.DEBUG: "\x1b[90m",
    logging.INFO: "\x1b[32m",
    logging.WARNING: "\x1b[33m",
    logging.ERROR: "\x1b[1;31m",
    logging.CRITICAL: "\x1b[1;37;41m",
}

_ANSI_RESET = "\x1b[0m"
_ANSI_DIM = "\x1b[90m"
_ANSI_CYAN = "\x1b[36m"
_ANSI_GREEN = "\x1b[32m"
_ANSI_YELLOW = "\x1b[33m"
_ANSI_RED_BOLD = "\x1b[1;31m"

_LOGGER_SHORT_ALIASES: dict[str, str] = {
    "win_mcp.http": "http",
    "win_mcp.main": "main",
    "win_mcp.auth": "auth",
    "win_mcp.auth_provider": "auth",
    "win_mcp.process": "proc",
    "uvicorn": "uvicorn",
    "uvicorn.error": "uvicorn",
    "uvicorn.access": "access",
    "mcp.server.streamable_http": "mcp.http",
    "mcp.server.streamable_http_manager": "mcp.mgr",
    "mcp.server.lowlevel.server": "mcp.rpc",
}

_CONSOLE_NAME_WIDTH = 9
_HTTP_LINE_RE = re.compile(
    r"^(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+"
    r"(?P<path>\S+)\s+->\s+"
    r"(?P<status>\d{3}|-)"
    r"(?P<rest>.*)$"
)
_HTTP_RPC_RE = re.compile(r"(\s+rpc=\S+)")
_HTTP_TAIL_RE = re.compile(r"(\s+(?:probe|id=\S+|client=\S+|req=\S+|sess=\S+))")

# 脱敏正则（仅匹配明确的凭据格式与 URL 查询串敏感参数，避免误伤 error_code/status_code）
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{8,}")
_GHP_RE = re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}")
_OPENAI_RE = re.compile(r"\bsk-[A-Za-z0-9]{16,}")
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:code|state|access_token|refresh_token|client_secret|code_verifier|token|api_key|password)=)([^&\s\"'#]+)"
)
_KV_SECRET_RE = re.compile(
    r"(?i)(\b(?:access_token|refresh_token|client_secret|code_verifier|password|passwd|api_key)\s*[=:]\s*)([^\s,;\"'&}]+)"
)

_LEVEL_MAP: dict[str, int] = {
    "critical": logging.CRITICAL,
    "error": logging.ERROR,
    "warning": logging.WARNING,
    "warn": logging.WARNING,
    "info": logging.INFO,
    "debug": logging.DEBUG,
    "notset": logging.NOTSET,
}

# 同进程内按规范化路径共享写入锁，避免 default/access 双 Handler 写入同文件时交错半行
_FILE_LOCKS_GUARD = threading.Lock()
_FILE_LOCKS: dict[str, threading.Lock] = {}

# 崩溃/退出钩子状态（每个进程仅安装一次）
_HOOKS_LOCK = threading.Lock()
_HOOKS_INSTALLED = False
_CRASH_FH: TextIO | None = None
_PROCESS_STARTED_MONO = time.monotonic()


def is_process_admin() -> bool:
    """检测当前进程是否拥有 Windows 管理员权限。"""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False

def _get_path_lock(path: Path) -> threading.Lock:
    key = os.path.normcase(os.path.abspath(str(path)))
    with _FILE_LOCKS_GUARD:
        lock = _FILE_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _FILE_LOCKS[key] = lock
        return lock


def format_timestamp(epoch: float | None = None) -> str:
    """格式化本地毫秒级时间戳：`2026-12-08 17:58:12.345`。"""
    dt = (
        datetime.fromtimestamp(epoch).astimezone()
        if epoch is not None
        else datetime.now().astimezone()
    )
    return f"{dt.strftime('%Y-%m-%d %H:%M:%S')}.{dt.microsecond // 1000:03d}"


def format_console_timestamp(epoch: float | None = None) -> str:
    """格式化终端紧凑毫秒时间戳：`17:58:12.345`（省略冗余日期）。"""
    dt = (
        datetime.fromtimestamp(epoch).astimezone()
        if epoch is not None
        else datetime.now().astimezone()
    )
    return f"{dt.strftime('%H:%M:%S')}.{dt.microsecond // 1000:03d}"


def shorten_logger_name(name: str) -> str:
    """把冗长的 logger 名映射为简洁可读的终端模块名，并严格限制在列宽以内。"""
    if name in _LOGGER_SHORT_ALIASES:
        short = _LOGGER_SHORT_ALIASES[name]
    elif name.startswith("win_mcp."):
        short = name.removeprefix("win_mcp.")
    elif name.startswith("mcp.server."):
        tail = name.removeprefix("mcp.server.").rsplit(".", 1)[-1]
        short = f"mcp.{tail}"
    elif name.startswith("fastmcp."):
        short = "fastmcp"
    elif "." in name and len(name) > _CONSOLE_NAME_WIDTH:
        short = name.rsplit(".", 1)[-1]
    else:
        short = name
    if len(short) > _CONSOLE_NAME_WIDTH:
        return short[:_CONSOLE_NAME_WIDTH]
    return short


def current_log_path(
    log_dir: Path | str = LOG_DIR,
    *,
    prefix: str = DEFAULT_LOG_PREFIX,
    day: date | None = None,
    part: int = 0,
) -> Path:
    """返回指定日期与分片号对应的日志文件路径（part=0 为 `prefix-YYYY-MM-DD.log`，part>=1 为 `.001.log`）。"""
    target_day = day or datetime.now().astimezone().date()
    day_str = target_day.strftime("%Y-%m-%d")
    if part <= 0:
        return Path(log_dir) / f"{prefix}-{day_str}.log"
    return Path(log_dir) / f"{prefix}-{day_str}.{part:03d}.log"


def normalize_level_no(level: str | int | None, default: int = logging.INFO) -> int:
    """规范化日志级别为标准整数值。"""
    if isinstance(level, int):
        return level
    raw = str(level or "").strip().lower()
    return _LEVEL_MAP.get(raw, default)


def normalize_level_name(level: str | int | None, default: str = "info") -> str:
    """规范化日志级别名称（大写标准名）。"""
    default_no = _LEVEL_MAP.get(default.strip().lower(), logging.INFO)
    return logging.getLevelName(normalize_level_no(level, default=default_no))


def effective_log_level(
    settings: Settings | None = None,
    *,
    console_level: str | None = None,
    file_level: str | None = None,
) -> str:
    """返回 logger 层的有效最低级别（取终端级别与文件级别中更细的那个，保证双通道分流生效）。"""
    raw_console = (
        console_level
        if console_level is not None
        else (settings.log_level if settings is not None else DEFAULT_CONSOLE_LOG_LEVEL)
    )
    raw_file = (
        file_level
        if file_level is not None
        else (settings.file_log_level if settings is not None else DEFAULT_FILE_LOG_LEVEL)
    )
    console_no = normalize_level_no(raw_console, default=logging.INFO)
    file_no = normalize_level_no(raw_file, default=logging.DEBUG)
    return logging.getLevelName(min(console_no, file_no))


def redact_log_text(text: str) -> str:
    """对日志文本和 URL 查询串执行脱敏。"""
    if not text:
        return text
    out = _BEARER_RE.sub("Bearer ***", text)
    out = _GHP_RE.sub("ghp_***", out)
    out = _OPENAI_RE.sub("sk-***", out)
    out = _QUERY_SECRET_RE.sub(r"\1***", out)
    out = _KV_SECRET_RE.sub(r"\1***", out)
    return out


class RedactingFilter(logging.Filter):
    """可选日志过滤器（保留给 dictConfig 与独立单测；核心脱敏由 Formatter 兜底覆盖含堆栈文本）。"""

    def filter(self, record: logging.LogRecord) -> bool:
        if (
            record.name == "uvicorn.access"
            and isinstance(record.args, tuple)
            and len(record.args) == 5
        ):
            client_addr, method, full_path, http_version, status_code = record.args
            if isinstance(full_path, str):
                record.args = (
                    client_addr,
                    method,
                    redact_log_text(full_path),
                    http_version,
                    status_code,
                )
        return True


_CONSOLE_SUPPRESSED_MESSAGES: dict[str, frozenset[str]] = {
    "mcp.server.streamable_http": frozenset({"Terminating session: None"}),
    "mcp.server.streamable_http_manager": frozenset({"StreamableHTTP session manager started"}),
    "uvicorn.error": frozenset(
        {
            "Waiting for application startup.",
            "Application startup complete.",
        }
    ),
}


class ConsoleNoiseFilter(logging.Filter):
    """压制终端高频或纯生命周期过渡噪声（文件日志仍保留完整记录）。"""

    def filter(self, record: logging.LogRecord) -> bool:
        if record.levelno < logging.WARNING:
            suppressed = _CONSOLE_SUPPRESSED_MESSAGES.get(record.name)
            if suppressed and record.getMessage() in suppressed:
                return False
        return True


def _format_level_tag(
    formatter: _UvicornDefaultFormatter | _UvicornAccessFormatter,
    record: logging.LogRecord,
) -> str:
    short = _SHORT_LEVEL_NAMES.get(record.levelno, record.levelname[:4].ljust(4))
    if not formatter.use_colors:
        return short
    style = _LEVEL_ANSI_STYLES.get(record.levelno)
    if style:
        return f"{style}{short}{_ANSI_RESET}"
    return formatter.color_level_name(short, record.levelno)


def _format_short_name(
    formatter: _UvicornDefaultFormatter | _UvicornAccessFormatter,
    record: logging.LogRecord,
) -> str:
    short = shorten_logger_name(record.name)
    padded = short.ljust(_CONSOLE_NAME_WIDTH)
    if formatter.use_colors:
        return f"{_ANSI_CYAN}{padded}{_ANSI_RESET}"
    return padded


def _colorize_http_message(message: str) -> str:
    m = _HTTP_LINE_RE.match(message)
    if not m:
        return message
    method = m.group("method")
    path = m.group("path")
    status = m.group("status")
    rest = m.group("rest")

    status_color = _ANSI_DIM
    if status.isdigit():
        code = int(status)
        if 200 <= code < 300:
            status_color = _ANSI_GREEN
        elif 300 <= code < 400:
            status_color = _ANSI_CYAN
        elif 400 <= code < 500:
            status_color = _ANSI_YELLOW
        elif code >= 500:
            status_color = _ANSI_RED_BOLD

    colored_rest = _HTTP_RPC_RE.sub(rf"{_ANSI_CYAN}\1{_ANSI_RESET}", rest)
    colored_rest = _HTTP_TAIL_RE.sub(rf"{_ANSI_DIM}\1{_ANSI_RESET}", colored_rest)
    return (
        f"{method:<4} {path} {_ANSI_DIM}->{_ANSI_RESET} "
        f"{status_color}{status}{_ANSI_RESET}{colored_rest}"
    )


class UvicornDefaultFormatter(_UvicornDefaultFormatter):
    """带本地毫秒时间戳 + 自动脱敏的通用 Formatter（控制台可着色紧凑，文件侧完整纯文本）。"""

    def __init__(
        self,
        fmt: str | None = None,
        datefmt: str | None = None,
        style: str = "%",
        use_colors: bool | None = None,
        compact_time: bool = False,
    ) -> None:
        super().__init__(fmt=fmt, datefmt=datefmt, style=style, use_colors=use_colors)
        self.compact_time = compact_time

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:  # noqa: N802
        ts = format_console_timestamp(record.created) if self.compact_time else format_timestamp(record.created)
        if self.use_colors and self.compact_time:
            return f"{_ANSI_DIM}{ts}{_ANSI_RESET}"
        return ts

    def formatMessage(self, record: logging.LogRecord) -> str:  # noqa: N802
        recordcopy = copy(record)
        recordcopy.__dict__["leveltag"] = _format_level_tag(self, recordcopy)
        recordcopy.__dict__["short_name"] = _format_short_name(self, recordcopy)
        if is_process_admin() and recordcopy.name != "win_mcp.http":
            base_msg = str(recordcopy.__dict__.get("message") or recordcopy.getMessage())
            if "[管理员]" not in base_msg:
                recordcopy.__dict__["message"] = f"[管理员] {base_msg}"
        if self.use_colors and "color_message" in recordcopy.__dict__:
            recordcopy.msg = recordcopy.__dict__["color_message"]
            recordcopy.__dict__["message"] = recordcopy.getMessage()
        elif self.use_colors and recordcopy.name == "win_mcp.http":
            recordcopy.__dict__["message"] = _colorize_http_message(recordcopy.__dict__["message"])
        return logging.Formatter.formatMessage(self, recordcopy)

    def format(self, record: logging.LogRecord) -> str:
        rendered = super().format(record)
        rendered = redact_log_text(rendered)
        if not self.use_colors:
            rendered = strip_ansi(rendered)
        return rendered


class UvicornAccessFormatter(_UvicornAccessFormatter):
    """带本地毫秒时间戳 + 查询串脱敏的访问日志 Formatter。"""

    def __init__(
        self,
        fmt: str | None = None,
        datefmt: str | None = None,
        style: str = "%",
        use_colors: bool | None = None,
        compact_time: bool = False,
    ) -> None:
        super().__init__(fmt=fmt, datefmt=datefmt, style=style, use_colors=use_colors)
        self.compact_time = compact_time

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:  # noqa: N802
        ts = format_console_timestamp(record.created) if self.compact_time else format_timestamp(record.created)
        if self.use_colors and self.compact_time:
            return f"{_ANSI_DIM}{ts}{_ANSI_RESET}"
        return ts

    def formatMessage(self, record: logging.LogRecord) -> str:  # noqa: N802
        recordcopy = copy(record)
        recordcopy.__dict__["leveltag"] = _format_level_tag(self, recordcopy)
        recordcopy.__dict__["short_name"] = _format_short_name(self, recordcopy)
        if isinstance(recordcopy.args, tuple) and len(recordcopy.args) == 5:
            client_addr, method, full_path, http_version, status_code = recordcopy.args
            recordcopy.args = (
                client_addr,
                method,
                redact_log_text(str(full_path)),
                http_version,
                status_code,
            )
            return super().formatMessage(recordcopy)
        return logging.Formatter.formatMessage(self, recordcopy)

    def format(self, record: logging.LogRecord) -> str:
        rendered = super().format(record)
        rendered = redact_log_text(rendered)
        if not self.use_colors:
            rendered = strip_ansi(rendered)
        return rendered


def _log_file_pattern(prefix: str) -> re.Pattern[str]:
    return re.compile(rf"^{re.escape(prefix)}-(\d{{4}}-\d{{2}}-\d{{2}})(?:\.(\d{{3,}}))?\.log$")


def _iter_log_files(log_dir: Path, prefix: str) -> list[tuple[date, int, Path]]:
    """列出目录下所有匹配 `{prefix}-YYYY-MM-DD[.NNN].log` 的文件，按 `(日期, 分片号)` 升序排列。"""
    if not log_dir.exists() or not log_dir.is_dir():
        return []
    pattern = _log_file_pattern(prefix)
    matched: list[tuple[date, int, Path]] = []
    try:
        entries = list(log_dir.iterdir())
    except OSError:
        return []
    for entry in entries:
        if not entry.is_file():
            continue
        m = pattern.match(entry.name)
        if not m:
            continue
        try:
            file_day = date.fromisoformat(m.group(1))
            part_num = int(m.group(2)) if m.group(2) is not None else 0
        except ValueError:
            continue
        matched.append((file_day, part_num, entry))
    matched.sort(key=lambda item: (item[0], item[1]))
    return matched


def cleanup_old_logs(
    log_dir: Path | str,
    *,
    prefix: str = DEFAULT_LOG_PREFIX,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    max_files: int | None = DEFAULT_MAX_FILES,
    today: date | None = None,
    keep_path: Path | None = None,
) -> list[Path]:
    """清理超期或超出数量上限的 `{prefix}-YYYY-MM-DD[.NNN].log` 文件，返回已删除路径列表。"""
    days = max(1, int(retention_days))
    base = Path(log_dir)
    entries = _iter_log_files(base, prefix)
    if not entries:
        return []

    ref_day = today or datetime.now().astimezone().date()
    cutoff = ref_day - timedelta(days=days - 1)
    keep_norm = os.path.normcase(os.path.abspath(str(keep_path))) if keep_path is not None else None

    def _is_protected(path: Path) -> bool:
        if keep_norm is None:
            return False
        return os.path.normcase(os.path.abspath(str(path))) == keep_norm

    removed: list[Path] = []
    remaining: list[tuple[date, int, Path]] = []

    # 1) 先清理早于保留天数的日志
    for file_day, part_num, entry in entries:
        if file_day < cutoff and not _is_protected(entry):
            try:
                entry.unlink()
                removed.append(entry)
                continue
            except OSError:
                # Windows 下若被另一进程或编辑器占用则跳过，下次切换时再清
                pass
        remaining.append((file_day, part_num, entry))

    # 2) 再按总文件数上限从最旧开始淘汰，兜底防止单日暴涨打满磁盘
    if max_files is not None and max_files > 0 and len(remaining) > max_files:
        excess = len(remaining) - max_files
        for _file_day, _part_num, entry in remaining:
            if excess <= 0:
                break
            if _is_protected(entry):
                continue
            try:
                entry.unlink()
                removed.append(entry)
                excess -= 1
            except OSError:
                continue

    return removed


class SafeDailyFileHandler(logging.Handler):
    """Windows 多进程安全的按日 + 按大小切分落盘 Handler。

    按本地日期写入 `{log_dir}/{prefix}-YYYY-MM-DD.log`（超 `max_bytes` 顺延 `.001.log` / `.002.log`）：
    - 跨天与超大小均直接切新文件，绝不做 `os.rename`，彻底避开多进程热重载时的 `WinError 32`；
    - 结合 `max_bytes` + `max_files` + `retention_days` 三重约束，避免文件无限增大带来读写开销；
    - 常规日志仅 `flush()` 到页缓存，`ERROR` 及以上额外 `os.fsync()`。
    """

    def __init__(
        self,
        log_dir: str | Path | None = None,
        prefix: str = DEFAULT_LOG_PREFIX,
        retention_days: int = DEFAULT_RETENTION_DAYS,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_files: int = DEFAULT_MAX_FILES,
        encoding: str = "utf-8",
        fsync_level: int = logging.ERROR,
        subdir: str | None = None,
    ) -> None:
        super().__init__()
        self.prefix = prefix
        base = Path(log_dir) if log_dir is not None else Path(LOG_DIR)
        sub = prefix if subdir is None else subdir
        self.log_dir = (base / sub) if (sub and base.name != sub) else base
        self.retention_days = max(1, int(retention_days))
        self.max_bytes = max(0, int(max_bytes))
        self.max_files = max(1, int(max_files))
        self.encoding = encoding
        self.fsync_level = fsync_level
        self._current_day: str | None = None
        self._current_path: Path | None = None
        self._stream: TextIO | None = None
        self.log_dir.mkdir(parents=True, exist_ok=True)

    @property
    def current_path(self) -> Path:
        return self._current_path or current_log_path(self.log_dir, prefix=self.prefix)

    def _today(self) -> date:
        return datetime.now().astimezone().date()

    def _pick_writable_path(self, today_date: date, incoming_bytes: int) -> Path:
        """选出当日最新且未超 `max_bytes` 的分片文件；均已满则顺延下一分片号。"""
        today_entries = [
            (part_num, entry)
            for file_day, part_num, entry in _iter_log_files(self.log_dir, self.prefix)
            if file_day == today_date
        ]
        if not today_entries:
            return current_log_path(self.log_dir, prefix=self.prefix, day=today_date, part=0)

        latest_part, latest_path = today_entries[-1]
        if self.max_bytes <= 0:
            return latest_path
        try:
            current_size = latest_path.stat().st_size
        except OSError:
            return latest_path
        if current_size == 0 or current_size + incoming_bytes <= self.max_bytes:
            return latest_path
        return current_log_path(
            self.log_dir, prefix=self.prefix, day=today_date, part=latest_part + 1
        )

    def _stream_within_limit(self, incoming_bytes: int) -> bool:
        if self._stream is None or self._stream.closed:
            return False
        if self.max_bytes <= 0:
            return True
        try:
            current_size = os.fstat(self._stream.fileno()).st_size
        except OSError:
            return False
        return current_size == 0 or current_size + incoming_bytes <= self.max_bytes

    def _ensure_stream_locked(self, incoming_bytes: int) -> tuple[TextIO, Path]:
        """在已持有目录锁的前提下确保当前可写流有效且未超限。"""
        today_date = self._today()
        today_str = today_date.strftime("%Y-%m-%d")
        if (
            self._stream is not None
            and not self._stream.closed
            and self._current_day == today_str
            and self._stream_within_limit(incoming_bytes)
        ):
            assert self._current_path is not None
            return self._stream, self._current_path

        self._close_stream()
        self.log_dir.mkdir(parents=True, exist_ok=True)
        target = self._pick_writable_path(today_date, incoming_bytes)
        self._stream = target.open("a", encoding=self.encoding, errors="replace")
        self._current_day = today_str
        self._current_path = target
        cleanup_old_logs(
            self.log_dir,
            prefix=self.prefix,
            retention_days=self.retention_days,
            max_files=self.max_files,
            today=today_date,
            keep_path=target,
        )
        return self._stream, target

    def _close_stream(self) -> None:
        if self._stream is not None:
            try:
                if not self._stream.closed:
                    self._stream.flush()
                    self._stream.close()
            except OSError:
                pass
            finally:
                self._stream = None

    def _write_formatted(self, line: str, levelno: int) -> Path:
        incoming_bytes = len(line.encode(self.encoding, errors="replace"))
        dir_lock = _get_path_lock(self.log_dir)
        with dir_lock:
            stream, target = self._ensure_stream_locked(incoming_bytes)
            stream.write(line)
            stream.flush()
            if levelno >= self.fsync_level:
                try:
                    os.fsync(stream.fileno())
                except OSError:
                    pass
            return target

    def emit(self, record: logging.LogRecord) -> None:
        try:
            line = self.format(record) + "\n"
            self._write_formatted(line, record.levelno)
        except RecursionError:
            raise
        except Exception:  # noqa: BLE001
            self.handleError(record)

    def flush(self) -> None:
        dir_lock = _get_path_lock(self.log_dir)
        with dir_lock:
            if self._stream is not None and not self._stream.closed:
                try:
                    self._stream.flush()
                except OSError:
                    pass

    def write_line(self, message: str, *, levelno: int = logging.INFO) -> Path:
        """复用 SafeDailyFileHandler 的按日+按大小切分逻辑写入单行消息。"""
        rec = logging.LogRecord(
            name=f"win_mcp.{self.prefix}",
            level=levelno,
            pathname=__file__,
            lineno=0,
            msg=message.rstrip("\r\n"),
            args=(),
            exc_info=None,
        )
        line = self.format(rec) + "\n"
        return self._write_formatted(line, levelno)

    def close(self) -> None:
        dir_lock = _get_path_lock(self.log_dir)
        with dir_lock:
            self._close_stream()
        super().close()


def build_uvicorn_log_config(
    settings: Settings | None = None,
    *,
    log_dir: Path | str | None = None,
    log_level: str | None = None,
    file_log_level: str | None = None,
    max_bytes: int | None = None,
    max_files: int | None = None,
    retention_days: int | None = None,
) -> dict[str, Any]:
    """构建可供 `uvicorn.run(..., log_config=...)` 与 `dictConfig` 使用的纯 dict 配置。

    - 终端 Handler 使用 `log_level`（默认 `INFO`），保持窗口清爽；
    - 文件 Handler 使用 `file_log_level`（默认 `DEBUG`），落盘完整诊断信息，并受 `max_bytes` / `max_files` / `retention_days` 约束；
    - 返回值只包含基础类型，确保 Windows `spawn` 热重载子进程可 pickle。
    """
    resolved_dir = Path(
        log_dir if log_dir is not None else (settings.log_dir if settings is not None else LOG_DIR)
    )
    resolved_console = normalize_level_name(
        log_level
        if log_level is not None
        else (settings.log_level if settings is not None else DEFAULT_CONSOLE_LOG_LEVEL),
        default=DEFAULT_CONSOLE_LOG_LEVEL,
    )
    resolved_file = normalize_level_name(
        file_log_level
        if file_log_level is not None
        else (settings.file_log_level if settings is not None else DEFAULT_FILE_LOG_LEVEL),
        default=DEFAULT_FILE_LOG_LEVEL,
    )
    resolved_effective = effective_log_level(
        settings,
        console_level=resolved_console,
        file_level=resolved_file,
    )
    resolved_max_bytes = max(
        0,
        int(
            max_bytes
            if max_bytes is not None
            else (settings.log_max_bytes if settings is not None else DEFAULT_MAX_BYTES)
        ),
    )
    resolved_max_files = max(
        1,
        int(
            max_files
            if max_files is not None
            else (settings.log_max_files if settings is not None else DEFAULT_MAX_FILES)
        ),
    )
    resolved_retention = max(
        1,
        int(
            retention_days
            if retention_days is not None
            else (settings.log_retention_days if settings is not None else DEFAULT_RETENTION_DAYS)
        ),
    )
    # 第三方高频底层库默认压在 WARNING，仅在用户主动把终端也调成 DEBUG 时才放开
    third_party_level = "DEBUG" if resolved_console == "DEBUG" else "WARNING"
    # win_mcp.http 已在终端统一展示含耗时与字节数的请求行；uvicorn.access 终端默认压至 WARNING 避免双倍刷屏，文件仍完整落盘
    console_access_level = resolved_console if resolved_console == "DEBUG" else "WARNING"
    console_default_filters = ["redact"] if resolved_console == "DEBUG" else ["redact", "console_noise"]

    # 允许在管道捕获场景（如托盘后台托管）通过环境变量强制输出 ANSI 颜色
    force_color_raw = (
        os.environ.get("WIN_MCP_FORCE_COLOR") or os.environ.get("FORCE_COLOR") or ""
    ).strip().lower()
    console_use_colors: bool | None = True if force_color_raw in {"1", "true", "yes", "on"} else None

    return {
        "version": 1,
        "disable_existing_loggers": False,
        "filters": {
            "redact": {
                "()": "win_mcp.ops.logging_setup.RedactingFilter",
            },
            "console_noise": {
                "()": "win_mcp.ops.logging_setup.ConsoleNoiseFilter",
            },
        },
        "formatters": {
            "default": {
                "()": "win_mcp.ops.logging_setup.UvicornDefaultFormatter",
                "fmt": CONSOLE_LOG_FORMAT,
                "use_colors": console_use_colors,
                "compact_time": True,
            },
            "access": {
                "()": "win_mcp.ops.logging_setup.UvicornAccessFormatter",
                "fmt": CONSOLE_ACCESS_LOG_FORMAT,
                "use_colors": console_use_colors,
                "compact_time": True,
            },
            "file_default": {
                "()": "win_mcp.ops.logging_setup.UvicornDefaultFormatter",
                "fmt": DEFAULT_LOG_FORMAT,
                "use_colors": False,
                "compact_time": False,
            },
            "file_access": {
                "()": "win_mcp.ops.logging_setup.UvicornAccessFormatter",
                "fmt": ACCESS_LOG_FORMAT,
                "use_colors": False,
                "compact_time": False,
            },
        },
        "handlers": {
            "console_default": {
                "class": "logging.StreamHandler",
                "level": resolved_console,
                "formatter": "default",
                "stream": "ext://sys.stderr",
                "filters": console_default_filters,
            },
            "console_access": {
                "class": "logging.StreamHandler",
                "level": console_access_level,
                "formatter": "access",
                "stream": "ext://sys.stdout",
                "filters": ["redact"],
            },
            "file_default": {
                "()": "win_mcp.ops.logging_setup.SafeDailyFileHandler",
                "level": resolved_file,
                "formatter": "file_default",
                "log_dir": str(resolved_dir / DEFAULT_LOG_PREFIX),
                "prefix": DEFAULT_LOG_PREFIX,
                "retention_days": resolved_retention,
                "max_bytes": resolved_max_bytes,
                "max_files": resolved_max_files,
                "filters": ["redact"],
            },
            "file_access": {
                "()": "win_mcp.ops.logging_setup.SafeDailyFileHandler",
                "level": resolved_file,
                "formatter": "file_access",
                "log_dir": str(resolved_dir / DEFAULT_LOG_PREFIX),
                "prefix": DEFAULT_LOG_PREFIX,
                "retention_days": resolved_retention,
                "max_bytes": resolved_max_bytes,
                "max_files": resolved_max_files,
                "filters": ["redact"],
            },
        },
        "loggers": {
            "uvicorn": {
                "handlers": [],
                "level": resolved_effective,
                "propagate": True,
            },
            "uvicorn.error": {
                "handlers": [],
                "level": resolved_effective,
                "propagate": True,
            },
            "uvicorn.access": {
                "handlers": ["console_access", "file_access"],
                "level": resolved_effective,
                "propagate": False,
            },
            "win_mcp": {
                "handlers": [],
                "level": resolved_effective,
                "propagate": True,
            },
            "fastmcp": {
                "handlers": [],
                "level": resolved_effective,
                "propagate": True,
            },
            "mcp": {
                "handlers": [],
                "level": resolved_effective,
                "propagate": True,
            },
            "httpx": {
                "handlers": [],
                "level": third_party_level,
                "propagate": True,
            },
            "httpcore": {
                "handlers": [],
                "level": third_party_level,
                "propagate": True,
            },
            "watchfiles": {
                "handlers": [],
                "level": third_party_level,
                "propagate": True,
            },
        },
        "root": {
            "handlers": ["console_default", "file_default"],
            "level": resolved_effective,
        },
    }


def reconcile_fastmcp_logger(level: str | int | None = None) -> None:
    """收编 FastMCP 自带 logger（移除 RichHandler 并恢复传播到 root）。

    `import fastmcp` 在模块加载期会把 `fastmcp` logger 设为 `propagate=False` + `RichHandler`，
    热重载子进程在 `uvicorn` 应用 `log_config` 之后才 `import win_mcp.main`，因此必须二次收编。
    """
    fastmcp_logger = logging.getLogger("fastmcp")
    for hdlr in fastmcp_logger.handlers[:]:
        fastmcp_logger.removeHandler(hdlr)
        try:
            hdlr.close()
        except Exception:  # noqa: BLE001
            pass
    fastmcp_logger.propagate = True
    if level is not None:
        fastmcp_logger.setLevel(normalize_level_name(level))


def has_file_logging_configured() -> bool:
    """判断 root logger 是否已挂载 `SafeDailyFileHandler`。"""
    root = logging.getLogger()
    return any(isinstance(h, SafeDailyFileHandler) for h in root.handlers)


def configure_logging(
    settings: Settings | None = None,
    *,
    log_dir: Path | str | None = None,
    log_level: str | None = None,
    file_log_level: str | None = None,
    max_bytes: int | None = None,
    max_files: int | None = None,
    retention_days: int | None = None,
    install_hooks: bool = True,
) -> dict[str, Any]:
    """应用统一日志配置并返回 `log_config` 字典。"""
    config = build_uvicorn_log_config(
        settings,
        log_dir=log_dir,
        log_level=log_level,
        file_log_level=file_log_level,
        max_bytes=max_bytes,
        max_files=max_files,
        retention_days=retention_days,
    )
    logging.config.dictConfig(config)
    reconcile_fastmcp_logger(config["root"]["level"])
    if install_hooks:
        resolved_dir = Path(
            log_dir
            if log_dir is not None
            else (settings.log_dir if settings is not None else LOG_DIR)
        )
        install_process_hooks(resolved_dir)
    return config


def _trim_crash_log_if_needed(crash_path: Path) -> None:
    """进程启动时若 crash.log 超过上限，仅保留尾部完整行，避免长期累积。"""
    try:
        # 若当前进程已打开 crash.log 交给 faulthandler，跳过原地重写，避免破坏已绑定的 fd
        if _CRASH_FH is not None and not _CRASH_FH.closed:
            fh_name = getattr(_CRASH_FH, "name", None)
            if fh_name and os.path.normcase(os.path.abspath(str(fh_name))) == os.path.normcase(
                os.path.abspath(str(crash_path))
            ):
                return
        if not crash_path.exists():
            return
        size = crash_path.stat().st_size
        if size <= CRASH_LOG_MAX_BYTES:
            return
        with crash_path.open("rb") as fh:
            fh.seek(max(0, size - CRASH_LOG_TRIM_BYTES))
            tail = fh.read()
        nl = tail.find(b"\n")
        if nl != -1 and nl + 1 < len(tail):
            tail = tail[nl + 1 :]
        crash_path.write_bytes(b"[crash.log trimmed on startup]\n" + tail)
    except OSError:
        pass


def cleanup_all_log_files(
    log_dir: Path | str = LOG_DIR,
    *,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    max_files: int = DEFAULT_MAX_FILES,
    task_dir: Path | str | None = None,
    keep_finished_tasks: int = 20,
    audit_dir: Path | str | None = None,
) -> dict[str, int]:
    """Server 启动时按日志类型统一清理超期与超量日志文件。"""
    from ..settings import AUDIT_DIR, TASK_DIR
    from . import audit as audit_mod
    from . import tasks as tasks_mod

    base_dir = Path(log_dir)
    base_dir.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}

    # 1) Server 日志（含兼容根目录遗留分片）
    server_dir = base_dir / DEFAULT_LOG_PREFIX
    server_removed = 0
    for d in (server_dir, base_dir):
        if d.is_dir():
            server_removed += len(
                cleanup_old_logs(
                    d,
                    prefix=DEFAULT_LOG_PREFIX,
                    retention_days=retention_days,
                    max_files=max_files,
                )
            )
    counts["server"] = server_removed

    # 2) Tray 日志：直接复用 cleanup_old_logs，按 (日期, 分片号) 准确排序淘汰
    tray_dir = base_dir / "tray"
    tray_retention = max(1, min(int(retention_days), 7))
    tray_max_files = max(1, min(int(max_files), 5))
    tray_removed = 0
    for d in (tray_dir, base_dir):
        if d.is_dir():
            tray_removed += len(
                cleanup_old_logs(
                    d,
                    prefix="tray",
                    retention_days=tray_retention,
                    max_files=tray_max_files,
                )
            )
    counts["tray"] = tray_removed

    # 3) Crash 日志：启动时超限留尾
    _trim_crash_log_if_needed(base_dir / "crash.log")

    # 4) 审计日志归档切片：默认使用 AUDIT_DIR（不依赖 log_dir.parent 推导）
    resolved_audit_dir = Path(audit_dir) if audit_dir is not None else AUDIT_DIR
    audit_max_backups = min(audit_mod.MAX_AUDIT_BACKUPS, max(0, int(max_files) - 1))
    counts["audit"] = audit_mod.cleanup_audit_logs(
        audit_dir=resolved_audit_dir,
        max_backups=audit_max_backups,
        retention_days=retention_days,
    )

    # 5) 后台任务日志：跳过运行中任务，并裁剪遗留的超大已结束日志
    resolved_task_dir = Path(task_dir) if task_dir is not None else TASK_DIR
    counts["tasks"] = tasks_mod.cleanup_task_logs(
        keep_finished=keep_finished_tasks,
        task_dir=resolved_task_dir,
    )

    return counts


def install_process_hooks(log_dir: Path | str = LOG_DIR) -> None:
    """幂等安装进程崩溃与退出兜底钩子（faulthandler / excepthook / threading / atexit）。

    仅负责进程级崩溃与退出钩子（并在打开 crash.log 前对其做超限留尾裁剪）；
    服务级日志目录清理统一收口到 ASGI lifespan 启动阶段执行，避免 reload 模式下父子进程重复清理。
    """
    global _HOOKS_INSTALLED, _CRASH_FH
    with _HOOKS_LOCK:
        if _HOOKS_INSTALLED:
            return
        _HOOKS_INSTALLED = True

        target_dir = Path(log_dir)
        target_dir.mkdir(parents=True, exist_ok=True)
        crash_path = target_dir / "crash.log"
        _trim_crash_log_if_needed(crash_path)
        try:
            _CRASH_FH = crash_path.open("a", encoding="utf-8", errors="replace")
            _CRASH_FH.write(
                f"\n--- process start pid={os.getpid()} ts={format_timestamp()} ---\n"
            )
            _CRASH_FH.flush()
            faulthandler.enable(file=_CRASH_FH, all_threads=True)
        except Exception:  # noqa: BLE001
            # 某些受限流或测试环境可能不支持 faulthandler
            pass

        orig_sys_excepthook = sys.excepthook
        proc_logger = logging.getLogger("win_mcp.process")

        def _sys_excepthook(exc_type: type[BaseException], exc_value: BaseException, exc_tb: Any) -> None:
            if issubclass(exc_type, KeyboardInterrupt):
                proc_logger.info("进程收到 KeyboardInterrupt，准备退出 (pid=%d)", os.getpid())
            else:
                proc_logger.critical(
                    "主线程未捕获异常导致进程中止 (pid=%d)",
                    os.getpid(),
                    exc_info=(exc_type, exc_value, exc_tb),
                )
            orig_sys_excepthook(exc_type, exc_value, exc_tb)

        sys.excepthook = _sys_excepthook

        orig_thread_excepthook = threading.excepthook

        def _thread_excepthook(args: threading.ExceptHookArgs) -> None:
            thread_name = args.thread.name if args.thread is not None else "unknown"
            proc_logger.error(
                "后台线程未捕获异常 (thread=%s pid=%d)",
                thread_name,
                os.getpid(),
                exc_info=(args.exc_type, args.exc_value, args.exc_traceback),
            )
            orig_thread_excepthook(args)

        threading.excepthook = _thread_excepthook

        def _on_exit() -> None:
            uptime = time.monotonic() - _PROCESS_STARTED_MONO
            try:
                proc_logger.info("进程退出 (pid=%d uptime_s=%.2f)", os.getpid(), uptime)
                logging.shutdown()
            except Exception:  # noqa: BLE001
                pass
            if _CRASH_FH is not None and not _CRASH_FH.closed:
                try:
                    _CRASH_FH.flush()
                    _CRASH_FH.close()
                except OSError:
                    pass

        atexit.register(_on_exit)
