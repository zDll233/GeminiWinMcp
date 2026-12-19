"""后台任务注册表：control_background_task / inspect_background_tasks 的底座。

* 每个任务把 stdout/stderr 直接落盘到 data/tasks/<task_id>.log，避免管道缓冲区写满阻塞子进程。
* 终止时使用 `taskkill /F /T /PID` 清理整棵进程树。
* 状态在进程内保存；服务重启后旧日志文件仍在磁盘上可读。
"""

from __future__ import annotations

import codecs
import json
import logging
import os
import re
import subprocess
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

TZ_CN = timezone(timedelta(hours=8))

from . import audit
from ..guards.command_guard import (
    CREATE_NEW_PROCESS_GROUP,
    CREATE_NO_WINDOW,
    _ANSI_ESCAPE_RE,
    _kill_process_tree,
    build_argv,
    clean_env,
    strip_ansi,
)
from ..settings import TASK_DIR

logger = logging.getLogger("win_mcp.tasks")

_LOCK = threading.Lock()
_TRIM_LOCK = threading.Lock()
_TASKS: dict[str, "TaskRecord"] = {}
_MAX_FINISHED_TASK_LOGS = 20
_STATE_FILENAME = "state.json"
MAX_TASK_LOG_BYTES = 5 * 1024 * 1024
_TASK_LOG_TRIM_BYTES = 512 * 1024
_TASK_LOG_TRIM_MARKER = b"[task log trimmed]\n"


def _trim_task_log_if_needed(log_path: Path) -> None:
    """加锁限制单个已结束任务日志文件的体积上限，防止超大历史日志堆积。"""
    with _TRIM_LOCK:
        try:
            if MAX_TASK_LOG_BYTES <= 0 or not log_path.is_file():
                return
            size = log_path.stat().st_size
            if size <= MAX_TASK_LOG_BYTES:
                return
            keep_len = min(_TASK_LOG_TRIM_BYTES, max(64, MAX_TASK_LOG_BYTES // 2))
            with log_path.open("rb") as fh:
                fh.seek(max(0, size - keep_len))
                tail = fh.read()
            nl = tail.find(b"\n")
            if nl != -1 and nl + 1 < len(tail):
                tail = tail[nl + 1 :]
            log_path.write_bytes(_TASK_LOG_TRIM_MARKER + tail)
        except OSError:
            pass


def cleanup_task_logs(keep_finished: int = _MAX_FINISHED_TASK_LOGS, task_dir: Path | None = None) -> int:
    """清理多余的历史任务日志文件，并对保留的已结束超大日志做体积裁剪。"""
    target_dir = task_dir or TASK_DIR
    if not target_dir.exists():
        return 0

    with _LOCK:
        active_ids = {
            rec.task_id for rec in _TASKS.values() if rec.status == "running"
        }

    keep_n = max(0, int(keep_finished))
    finished_logs: list[tuple[float, Path]] = []
    for log_file in target_dir.glob("*.log"):
        if not log_file.is_file():
            continue
        task_id = log_file.stem
        if task_id in active_ids:
            continue
        try:
            mtime = log_file.stat().st_mtime
        except OSError:
            continue
        finished_logs.append((mtime, log_file))

    finished_logs.sort(key=lambda pair: pair[0], reverse=True)
    for _, kept_log in finished_logs[:keep_n]:
        _trim_task_log_if_needed(kept_log)

    if len(finished_logs) <= keep_n:
        return 0

    removed = 0
    for _, stale_log in finished_logs[keep_n:]:
        try:
            stale_log.unlink()
            removed += 1
        except OSError:
            pass
    return removed


@dataclass
class TaskRecord:
    task_id: str
    command: str
    cwd: str
    powershell: str
    log_path: Path
    pid: int
    started_at: float
    started_at_iso: str
    status: str = "running"
    exit_code: int | None = None
    ended_at: float | None = None
    killed_tree: bool = False

    @property
    def duration_ms(self) -> int:
        with _LOCK:
            end = self.ended_at if self.ended_at is not None else time.time()
            started = self.started_at
        return int((end - started) * 1000)

    def to_dict(self, *, tail_chars: int = 0) -> dict[str, Any]:
        with _LOCK:
            status = self.status
            exit_code = self.exit_code
            ended_at = self.ended_at
            killed_tree = self.killed_tree
            started_at = self.started_at
            log_path = self.log_path
        now_ts = time.time()
        end = ended_at if ended_at is not None else now_ts
        try:
            log_mtime = log_path.stat().st_mtime if log_path.exists() else None
        except OSError:
            log_mtime = None
        if ended_at is not None:
            updated_ts = float(ended_at)
        elif log_mtime is not None:
            updated_ts = max(float(started_at), float(log_mtime))
        else:
            updated_ts = float(now_ts)
        data: dict[str, Any] = {
            "task_id": self.task_id,
            "status": status,
            "pid": self.pid,
            "command": self.command,
            "cwd": self.cwd,
            "started_at": self.started_at_iso,
            "created_at": float(started_at),
            "updated_at": updated_ts,
            "duration_ms": int((end - started_at) * 1000),
            "log_path": str(log_path),
            "log_size_bytes": log_path.stat().st_size if log_path.exists() else 0,
        }
        if exit_code is not None:
            data["exit_code"] = exit_code
        if killed_tree:
            data["killed_tree"] = True
        if tail_chars:
            tail, trunc = tail_log(self.task_id, tail_chars)
            if tail:
                data["log_tail"] = tail
            if trunc:
                data["log_truncated"] = True
        return data


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _single_line_cmd(command: str, max_len: int = 120) -> str:
    redacted = audit.redact(command, "command")
    text = " ".join(str(redacted).split())
    if len(text) > max_len:
        return text[: max(1, max_len - 1)] + "…"
    return text


def _state_file(task_dir: Path | None = None) -> Path:
    return (task_dir or TASK_DIR) / _STATE_FILENAME


def _serialize_record_locked(record: TaskRecord) -> dict[str, Any]:
    return {
        "task_id": record.task_id,
        "command": record.command,
        "cwd": record.cwd,
        "pid": record.pid,
        "started_at": record.started_at,
        "started_at_iso": record.started_at_iso,
        "ended_at": record.ended_at,
        "status": record.status,
        "exit_code": record.exit_code,
        "killed_tree": record.killed_tree,
        "log_path": str(record.log_path),
    }


def _atomic_write_json(target: Path, payload: dict[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(f"{target.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    try:
        tmp_path.write_text(raw, encoding="utf-8")
        os.replace(tmp_path, target)
    except OSError:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def _persist_tasks_state_locked(task_dir: Path | None = None) -> None:
    """在 _LOCK 内同步原子写入 data/tasks/state.json（活跃任务 + 最近 20 条已结束任务）。"""
    running: list[TaskRecord] = []
    finished: list[TaskRecord] = []
    for rec in _TASKS.values():
        if rec.status == "running":
            running.append(rec)
        else:
            finished.append(rec)

    running.sort(key=lambda r: r.started_at, reverse=True)
    finished.sort(key=lambda r: (r.ended_at or r.started_at), reverse=True)
    kept = running + finished[:_MAX_FINISHED_TASK_LOGS]

    payload = {
        "version": 1,
        "updated_at": _now_iso(),
        "tasks": [_serialize_record_locked(r) for r in kept],
    }
    _atomic_write_json(_state_file(task_dir), payload)


def _refresh_status(record: TaskRecord) -> None:
    """非阻塞地刷新运行状态（不等待子进程）。"""
    with _LOCK:
        if record.status != "running":
            return
        pid = record.pid
    try:
        stat = _proc_status(pid)
    except OSError:
        stat = None
    if stat is None:
        with _LOCK:
            if record.status == "running":
                record.status = "exited"
                record.ended_at = record.ended_at or time.time()


def _proc_status(pid: int) -> int | None:
    """返回 None 表示进程已退出。"""
    try:
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return None
        try:
            code = ctypes.c_ulong(0)
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return None if code.value != STILL_ACTIVE else 0
            return None
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        pass
    # 非 Windows / ctypes 不可用时的兜底
    try:
        os.kill(pid, 0)
    except OSError:
        return None
    return 0


def start_task(
    powershell: str,
    command: str,
    *,
    cwd: Path,
    env_extra: dict[str, str] | None = None,
    passthrough_env: tuple[str, ...] = (),
    unrestricted: bool = False,
) -> TaskRecord:
    cleanup_task_logs()
    task_id = f"task_{uuid.uuid4().hex[:10]}"
    TASK_DIR.mkdir(parents=True, exist_ok=True)
    log_path = TASK_DIR / f"{task_id}.log"

    argv = build_argv(powershell, command)
    log_fh = log_path.open("ab")
    try:
        process = subprocess.Popen(
            argv,
            cwd=str(cwd),
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            env=clean_env(env_extra, passthrough_names=passthrough_env, unrestricted=unrestricted),
            creationflags=CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
        )
    finally:
        log_fh.close()

    record = TaskRecord(
        task_id=task_id,
        command=command,
        cwd=str(cwd),
        powershell=powershell,
        log_path=log_path,
        pid=process.pid,
        started_at=time.time(),
        started_at_iso=_now_iso(),
    )
    with _LOCK:
        _TASKS[task_id] = record
        _persist_tasks_state_locked()

    logger.info(
        "TASK START: task_id=%s pid=%d cwd=%s cmd=%s",
        task_id,
        record.pid,
        record.cwd,
        _single_line_cmd(command),
    )

    watcher = threading.Thread(target=_watch, args=(record, process), daemon=True)
    watcher.start()
    return record


def _watch(record: TaskRecord, process: subprocess.Popen[bytes]) -> None:
    try:
        code = process.wait()
        _trim_task_log_if_needed(record.log_path)
        with _LOCK:
            record.exit_code = code
            if record.status != "killed":
                record.status = "exited" if code == 0 else "failed"
            record.ended_at = record.ended_at or time.time()
            final_status = record.status
            duration_ms = int((record.ended_at - record.started_at) * 1000)
            if record.task_id in _TASKS:
                _persist_tasks_state_locked()
        logger.info(
            "TASK EXIT: task_id=%s pid=%d status=%s exit_code=%s duration_ms=%d",
            record.task_id,
            record.pid,
            final_status,
            code,
            duration_ms,
        )
    except Exception:  # pragma: no cover - 理论上不会发生
        _trim_task_log_if_needed(record.log_path)
        with _LOCK:
            if record.status != "killed":
                record.status = "unknown"
            record.ended_at = record.ended_at or time.time()
            final_status = record.status
            duration_ms = int((record.ended_at - record.started_at) * 1000)
            if record.task_id in _TASKS:
                _persist_tasks_state_locked()
        logger.info(
            "TASK EXIT: task_id=%s pid=%d status=%s exit_code=%s duration_ms=%d",
            record.task_id,
            record.pid,
            final_status,
            record.exit_code,
            duration_ms,
        )


def get_task(task_id: str) -> TaskRecord | None:
    with _LOCK:
        record = _TASKS.get(task_id)
    if record:
        _refresh_status(record)
        if record.status != "running":
            _trim_task_log_if_needed(record.log_path)
    return record


def list_tasks() -> list[TaskRecord]:
    with _LOCK:
        records = list(_TASKS.values())
    for record in records:
        _refresh_status(record)
    return sorted(records, key=lambda r: r.started_at, reverse=True)


def terminate_task(task_id: str) -> tuple[bool, str]:
    record = get_task(task_id)
    if record is None:
        return False, f"未找到任务：{task_id}"
    with _LOCK:
        if record.status != "running":
            return False, f"任务已结束（status={record.status}, exit_code={record.exit_code}）"
        record.status = "killed"
        pid = record.pid
    killed = _kill_process_tree(pid)
    with _LOCK:
        record.killed_tree = killed
        record.ended_at = record.ended_at or time.time()
        if record.task_id in _TASKS:
            _persist_tasks_state_locked()
    logger.info(
        "TASK KILL: task_id=%s pid=%d killed_tree=%s",
        task_id,
        pid,
        killed,
    )
    return True, f"已强制终止进程树 pid={pid}（taskkill /F /T）"


def _resolve_log_path(task_id: str) -> Path:
    with _LOCK:
        record = _TASKS.get(task_id)
        if record is not None:
            return record.log_path
    return TASK_DIR / f"{task_id}.log"


_INCOMPLETE_ANSI_TAIL_RE = re.compile(
    r"\x1b(?:\[[0-9;?]*[ -/]*|\][^\x07\x1b]*\x1b?)?$"
)


def _slice_raw_for_visible_chars(
    text: str, limit_chars: int, *, reached_eof: bool
) -> tuple[str, str]:
    """从原始解码文本头部切出最多 limit_chars 个可见字符，返回 (raw_chunk, clean_chunk)。

    保证不在 ANSI/VT 转义序列中间截断，且 raw_chunk 严格对应原始解码文本的前缀，
    以便调用方按原始 UTF-8 字节偏移计算 next_offset。
    """
    if "\x1b" not in text:
        chunk = text[:limit_chars]
        return chunk, chunk

    effective_end = len(text)
    if not reached_eof:
        tail_match = _INCOMPLETE_ANSI_TAIL_RE.search(text)
        if tail_match is not None and tail_match.start() > 0:
            effective_end = tail_match.start()

    visible_parts: list[str] = []
    visible_count = 0
    pos = 0
    cut_pos = 0

    for match in _ANSI_ESCAPE_RE.finditer(text, 0, effective_end):
        seg = text[pos : match.start()]
        if seg:
            remaining = limit_chars - visible_count
            if len(seg) >= remaining:
                visible_parts.append(seg[:remaining])
                cut_pos = pos + remaining
                visible_count = limit_chars
                break
            visible_parts.append(seg)
            visible_count += len(seg)
        pos = match.end()
        cut_pos = pos
    else:
        seg = text[pos:effective_end]
        if seg:
            remaining = limit_chars - visible_count
            if len(seg) >= remaining:
                visible_parts.append(seg[:remaining])
                cut_pos = pos + remaining
            else:
                visible_parts.append(seg)
                cut_pos = effective_end

    if cut_pos == 0 and text:
        cut_pos = min(len(text), limit_chars)
        raw_chunk = text[:cut_pos]
        return raw_chunk, strip_ansi(raw_chunk)

    raw_chunk = text[:cut_pos]
    return raw_chunk, "".join(visible_parts)


def tail_log(task_id: str, max_chars: int) -> tuple[str, bool]:
    log_path = _resolve_log_path(task_id)
    if not log_path.exists() or max_chars <= 0:
        return "", False
    size = log_path.stat().st_size
    read_window = max(max_chars * 6, 4096)
    seeked = size > read_window
    with log_path.open("rb") as fh:
        if seeked:
            fh.seek(max(0, size - read_window))
        data = fh.read()
    text = strip_ansi(data.decode("utf-8", errors="replace"))
    if len(text) > max_chars:
        return text[-max_chars:], True
    return text, seeked


def _consumed_bytes_for_chars(raw: bytes, target_chars: int) -> int:
    """计算从 raw 头部解码出 target_chars 个字符所消耗的精确字节数。"""
    dec = codecs.getincrementaldecoder("utf-8")("replace")
    produced = 0
    for idx in range(len(raw)):
        out = dec.decode(raw[idx : idx + 1], final=False)
        if out:
            produced += len(out)
            if produced >= target_chars:
                return idx + 1
    return len(raw)


def read_log_from(
    task_id: str, offset: int = 0, max_chars: int = 8000
) -> tuple[str, int, bool, int]:
    """按字节偏移增量读取任务日志，返回 (chunk, next_offset, truncated, log_size_bytes)。"""
    log_path = _resolve_log_path(task_id)
    if not log_path.exists():
        return "", 0, False, 0

    start = max(0, int(offset))
    limit_chars = max(1, int(max_chars))

    with log_path.open("rb") as fh:
        size = os.fstat(fh.fileno()).st_size
        if start > size:
            head = fh.read(len(_TASK_LOG_TRIM_MARKER))
            if head == _TASK_LOG_TRIM_MARKER:
                # 文件刚被裁剪变小导致旧偏移失效，重置到裁剪后头部以免丢失退出前的尾部日志
                start = 0
            else:
                return "", size, False, size
        elif start == size:
            return "", size, False, size
        fh.seek(start)
        to_read = min(size - start, max(limit_chars * 4 + 4, 256))
        raw = fh.read(to_read)

    reached_eof = start + len(raw) >= size
    dec = codecs.getincrementaldecoder("utf-8")("replace")
    text = dec.decode(raw, final=reached_eof)
    pending = 0 if reached_eof else len(dec.getstate()[0])
    valid_raw = raw[:-pending] if pending else raw

    raw_chunk, clean_chunk = _slice_raw_for_visible_chars(
        text, limit_chars, reached_eof=reached_eof
    )
    if len(raw_chunk) == len(text):
        consumed = len(valid_raw)
    else:
        try:
            valid_raw.decode("utf-8", errors="strict")
            consumed = len(raw_chunk.encode("utf-8"))
        except UnicodeDecodeError:
            consumed = _consumed_bytes_for_chars(valid_raw, len(raw_chunk))

    next_offset = start + consumed
    truncated = next_offset < size
    return clean_chunk, next_offset, truncated, size


def _list_process_links() -> list[tuple[int, int]]:
    """通过 Windows CreateToolhelp32Snapshot 采集所有 (pid, ppid) 进程父子关系。"""
    if os.name != "nt":
        return []
    try:
        import ctypes
        from ctypes import wintypes

        TH32CS_SNAPPROCESS = 0x00000002
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create_snapshot = kernel32.CreateToolhelp32Snapshot
        create_snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        create_snapshot.restype = wintypes.HANDLE

        process32_first = kernel32.Process32FirstW
        process32_first.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        process32_first.restype = wintypes.BOOL

        process32_next = kernel32.Process32NextW
        process32_next.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        process32_next.restype = wintypes.BOOL

        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [wintypes.HANDLE]
        close_handle.restype = wintypes.BOOL

        snap = create_snapshot(TH32CS_SNAPPROCESS, 0)
        if not snap or snap == INVALID_HANDLE_VALUE:
            return []
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            links: list[tuple[int, int]] = []
            if process32_first(snap, ctypes.byref(entry)):
                while True:
                    links.append((int(entry.th32ProcessID), int(entry.th32ParentProcessID)))
                    if not process32_next(snap, ctypes.byref(entry)):
                        break
            return links
        finally:
            close_handle(snap)
    except Exception:
        return []


def _build_children_map(links: list[tuple[int, int]]) -> dict[int, list[int]]:
    children: dict[int, list[int]] = {}
    for pid, ppid in links:
        if pid <= 0 or pid == ppid:
            continue
        children.setdefault(ppid, []).append(pid)
    for child_list in children.values():
        child_list.sort()
    return children


def _descendant_pids(root_pid: int, children_map: dict[int, list[int]]) -> list[int]:
    """返回 root_pid 及其全部后代 PID（按广度优先、同层按 PID 升序，防环）。"""
    ordered: list[int] = []
    visited: set[int] = set()
    queue: deque[int] = deque([root_pid])
    while queue:
        pid = queue.popleft()
        if pid in visited:
            continue
        visited.add(pid)
        ordered.append(pid)
        for child_pid in children_map.get(pid, ()):
            if child_pid not in visited:
                queue.append(child_pid)
    return ordered


def _parse_netstat_listening(output: str) -> dict[int, list[str]]:
    """解析 netstat -ano 输出，返回 {pid: [local_addr, ...]}（按出现顺序去重）。"""
    ports: dict[int, list[str]] = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP" or parts[3].upper() != "LISTENING":
            continue
        try:
            pid = int(parts[4])
        except ValueError:
            continue
        addr = parts[1]
        bucket = ports.setdefault(pid, [])
        if addr not in bucket:
            bucket.append(addr)
    return ports


def _open_ports() -> dict[int, list[str]]:
    """当前本机 TCP LISTENING 端口快照（含 IPv4/IPv6），用于 inspect 展示。"""
    try:
        out = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            creationflags=CREATE_NO_WINDOW,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    return _parse_netstat_listening(out)


def task_ports(records: list[TaskRecord]) -> dict[str, str]:
    running_records: list[tuple[str, int]] = []
    for record in records:
        with _LOCK:
            if record.status == "running":
                running_records.append((record.task_id, record.pid))
    if not running_records:
        return {}

    mapping = _open_ports()
    if not mapping:
        return {}

    children_map = _build_children_map(_list_process_links())
    result: dict[str, str] = {}
    for task_id, root_pid in running_records:
        for pid in _descendant_pids(root_pid, children_map):
            addrs = mapping.get(pid)
            if not addrs:
                continue
            result[task_id] = addrs if isinstance(addrs, str) else addrs[0]
            break
    return result


def _scan_task_logs_fallback(target_dir: Path, limit: int = 50) -> list[dict[str, Any]]:
    """当 state.json 缺失或损坏时，降级扫描 data/tasks/*.log 展示历史任务列表。"""
    if not target_dir.is_dir():
        return []
    entries: list[tuple[float, int, Path]] = []
    for log_file in target_dir.glob("*.log"):
        if not log_file.is_file():
            continue
        try:
            st = log_file.stat()
        except OSError:
            continue
        entries.append((st.st_mtime, st.st_size, log_file))
    entries.sort(key=lambda item: item[0], reverse=True)

    out: list[dict[str, Any]] = []
    for mtime, size, log_file in entries[:limit]:
        iso = datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        out.append(
            {
                "task_id": log_file.stem,
                "status": "unknown",
                "pid": None,
                "port": "",
                "command": "(历史日志，无快照)",
                "cwd": "",
                "started_at": mtime,
                "started_at_iso": iso,
                "created_at": mtime,
                "ended_at": mtime,
                "updated_at": mtime,
                "duration_ms": 0,
                "exit_code": None,
                "killed_tree": False,
                "log_path": str(log_file),
                "log_size_bytes": size,
                "source": "log_scan",
            }
        )
    out.sort(key=lambda item: (float(item["updated_at"]), float(item["created_at"]), str(item["task_id"])))
    return out


def load_tasks_snapshot(
    task_dir: Path | None = None,
    *,
    include_ports: bool = True,
) -> list[dict[str, Any]]:
    """跨进程读取任务快照，校正存活状态与监听端口；缺失快照时降级扫描 *.log。"""
    target_dir = task_dir or TASK_DIR
    state_path = _state_file(target_dir)
    if not state_path.is_file():
        return _scan_task_logs_fallback(target_dir)

    try:
        raw = json.loads(state_path.read_text(encoding="utf-8"))
        raw_tasks = raw.get("tasks") if isinstance(raw, dict) else None
        if not isinstance(raw_tasks, list):
            return _scan_task_logs_fallback(target_dir)
    except (OSError, json.JSONDecodeError):
        return _scan_task_logs_fallback(target_dir)

    now = time.time()
    items: list[dict[str, Any]] = []
    alive_records: list[TaskRecord] = []

    for entry in raw_tasks:
        if not isinstance(entry, dict):
            continue
        task_id = str(entry.get("task_id") or "").strip()
        if not task_id:
            continue
        pid_raw = entry.get("pid")
        pid = int(pid_raw) if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) else None
        status = str(entry.get("status") or "unknown")
        started_at = float(entry.get("started_at") or now)
        ended_at_raw = entry.get("ended_at")
        ended_at = float(ended_at_raw) if isinstance(ended_at_raw, (int, float)) else None
        created_raw = entry.get("created_at")
        created_at = (
            float(created_raw)
            if isinstance(created_raw, (int, float)) and not isinstance(created_raw, bool)
            else started_at
        )
        log_path_str = str(entry.get("log_path") or (target_dir / f"{task_id}.log"))
        log_path = Path(log_path_str)
        try:
            log_st = log_path.stat() if log_path.is_file() else None
        except OSError:
            log_st = None
        log_size = log_st.st_size if log_st is not None else 0
        log_mtime = float(log_st.st_mtime) if log_st is not None else None

        if status == "running":
            alive = False
            if pid is not None and pid > 0:
                try:
                    alive = _proc_status(pid) is not None
                except OSError:
                    alive = False
            if not alive:
                status = "exited/stale"
                ended_at = ended_at or (log_mtime if log_mtime is not None else now)
            else:
                alive_records.append(
                    TaskRecord(
                        task_id=task_id,
                        command=str(entry.get("command") or ""),
                        cwd=str(entry.get("cwd") or ""),
                        powershell="",
                        log_path=log_path,
                        pid=pid,  # type: ignore[arg-type]
                        started_at=started_at,
                        started_at_iso=str(entry.get("started_at_iso") or ""),
                        status="running",
                    )
                )

        updated_raw = entry.get("updated_at")
        if ended_at is not None:
            updated_at = float(ended_at)
        elif isinstance(updated_raw, (int, float)) and not isinstance(updated_raw, bool):
            updated_at = float(updated_raw)
        elif log_mtime is not None:
            updated_at = max(started_at, log_mtime)
        else:
            updated_at = started_at

        end_ref = ended_at if ended_at is not None else (updated_at if status != "running" else now)
        duration_ms = max(0, int((end_ref - started_at) * 1000))
        items.append(
            {
                "task_id": task_id,
                "status": status,
                "pid": pid,
                "port": "",
                "command": str(entry.get("command") or ""),
                "cwd": str(entry.get("cwd") or ""),
                "started_at": started_at,
                "started_at_iso": str(entry.get("started_at_iso") or ""),
                "created_at": created_at,
                "ended_at": ended_at,
                "updated_at": updated_at,
                "duration_ms": duration_ms,
                "exit_code": entry.get("exit_code"),
                "killed_tree": bool(entry.get("killed_tree", False)),
                "log_path": str(log_path),
                "log_size_bytes": log_size,
                "source": "snapshot",
            }
        )

    if include_ports and alive_records:
        ports_map = task_ports(alive_records)
        for item in items:
            port = ports_map.get(item["task_id"])
            if port:
                item["port"] = port

    items.sort(
        key=lambda item: (
            0 if item["status"] == "running" else 1,
            float(item["updated_at"]),
            float(item["created_at"]),
            str(item["task_id"]),
        )
    )
    return items


def mark_snapshot_task_killed(
    task_id: str,
    *,
    killed_tree: bool = True,
    task_dir: Path | None = None,
) -> bool:
    """供外部 CLI 强杀进程后同步更新 state.json 中对应记录的状态。"""
    state_path = _state_file(task_dir)
    if not state_path.is_file():
        return False
    try:
        raw = json.loads(state_path.read_text(encoding="utf-8"))
        raw_tasks = raw.get("tasks") if isinstance(raw, dict) else None
        if not isinstance(raw_tasks, list):
            return False
    except (OSError, json.JSONDecodeError):
        return False

    updated = False
    now = time.time()
    for entry in raw_tasks:
        if isinstance(entry, dict) and entry.get("task_id") == task_id:
            entry["status"] = "killed"
            entry["killed_tree"] = bool(killed_tree)
            entry["ended_at"] = entry.get("ended_at") or now
            updated = True
            break
    if updated:
        raw["updated_at"] = _now_iso()
        _atomic_write_json(state_path, raw)
    return updated
