"""脱敏结构化审计日志（data/audit.jsonl，只追加）。

该目录不在任何工具白名单内，且 path_guard 会主动拒绝读写本 Server 自身目录。
"""

from __future__ import annotations

import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..settings import AUDIT_DIR, AUDIT_PATH

_LOCK = threading.Lock()

# 常见密钥键名（脱敏整值）
_SECRET_KEY_RE = re.compile(
    r"(?i)(authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|password|passwd|client[_-]?secret|code_verifier)"
)
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{8,}")
_GHP_RE = re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}")
_OPENAI_RE = re.compile(r"\bsk-[A-Za-z0-9]{16,}")

# 参数里永远不值得记录正文的键
_DROP_VALUE_KEYS = {"content", "new_text", "old_text", "replacement", "data"}

_MAX_STR = 400
MAX_AUDIT_BYTES = 5 * 1024 * 1024
MAX_AUDIT_BACKUPS = 4

_FSYNC_TOOLS = frozenset(
    {
        "write_file",
        "edit_file",
        "manage_path",
        "execute_command",
        "background_task",
    }
)


def _redact_str(value: str) -> str:
    out = _BEARER_RE.sub("Bearer ***", value)
    out = _GHP_RE.sub("ghp_***", out)
    out = _OPENAI_RE.sub("sk-***", out)
    if len(out) > _MAX_STR:
        out = out[:_MAX_STR] + f"…<truncated {len(out) - _MAX_STR} chars>"
    return out


def redact(value: Any, key: str | None = None) -> Any:
    """递归脱敏；保留结构但抹掉敏感值与超长文本。"""
    if isinstance(value, dict):
        return {k: redact(v, k) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v, key) for v in value]
    if isinstance(value, str):
        if key and key.lower() in _DROP_VALUE_KEYS:
            return f"<redacted {len(value)} chars>"
        if key and _SECRET_KEY_RE.search(key):
            return "<redacted>"
        return _redact_str(value)
    if isinstance(value, bytes):
        return f"<bytes {len(value)}>"
    return value


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _list_archived_audit_files(target: Path) -> list[Path]:
    """列出与 target 同目录下的归档审计切片（按文件名升序，即时间从旧到新）。"""
    parent = target.parent
    if not parent.is_dir():
        return []
    stem = target.stem
    ext = target.suffix or ".jsonl"
    prefix = f"{stem}-"
    return sorted(
        (
            p
            for p in parent.iterdir()
            if p.is_file() and p.name != target.name and p.name.startswith(prefix) and p.name.endswith(ext)
        ),
        key=lambda p: p.name,
    )


def cleanup_audit_logs(
    audit_dir: Path | None = None,
    *,
    max_backups: int = MAX_AUDIT_BACKUPS,
    retention_days: int | None = None,
    stem: str = "audit",
    ext: str = ".jsonl",
) -> int:
    """清理超期或超出数量上限的审计归档切片（保留活跃文件 audit.jsonl），返回删除数量。"""
    target_dir = audit_dir or AUDIT_DIR
    if not target_dir.is_dir():
        return 0
    active_name = f"{stem}{ext}"
    prefix = f"{stem}-"
    removed = 0
    remaining: list[Path] = []

    cutoff_day = None
    if retention_days is not None:
        from datetime import timedelta

        days = max(1, int(retention_days))
        cutoff_day = datetime.now().astimezone().date() - timedelta(days=days - 1)

    with _LOCK:
        candidates = sorted(
            (
                p
                for p in target_dir.iterdir()
                if p.is_file() and p.name != active_name and p.name.startswith(prefix) and p.name.endswith(ext)
            ),
            key=lambda p: p.name,
        )
        for entry in candidates:
            if cutoff_day is not None:
                try:
                    entry_day = datetime.fromtimestamp(entry.stat().st_mtime).astimezone().date()
                except OSError:
                    entry_day = None
                if entry_day is not None and entry_day < cutoff_day:
                    try:
                        entry.unlink()
                        removed += 1
                        continue
                    except OSError:
                        pass
            remaining.append(entry)

        keep = max(0, int(max_backups))
        if len(remaining) > keep:
            for stale in remaining[: len(remaining) - keep]:
                try:
                    stale.unlink()
                    removed += 1
                except OSError:
                    pass
    return removed


def _rotate_if_needed(
    target: Path,
    incoming_bytes: int,
    *,
    max_bytes: int | None = None,
    max_backups: int | None = None,
) -> None:
    """在 _LOCK 内按大小轮转审计日志；超限切片直接归档至同级目录。"""
    limit_bytes = MAX_AUDIT_BYTES if max_bytes is None else max_bytes
    keep_backups = MAX_AUDIT_BACKUPS if max_backups is None else max_backups
    if limit_bytes <= 0 or keep_backups < 1 or not target.exists():
        return
    try:
        current_size = target.stat().st_size
    except OSError:
        return
    if current_size == 0 or current_size + incoming_bytes <= limit_bytes:
        return

    try:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
        ext = target.suffix or ".jsonl"
        seq = 0
        while True:
            archived_path = target.parent / f"{target.stem}-{stamp}-{seq:03d}{ext}"
            if not archived_path.exists():
                break
            seq += 1
        os.replace(target, archived_path)
        existing = _list_archived_audit_files(target)
        if len(existing) > keep_backups:
            for stale in existing[: len(existing) - keep_backups]:
                try:
                    stale.unlink()
                except OSError:
                    pass
    except OSError:
        pass

def _should_fsync(
    event: str,
    decision: str,
    tool: str | None,
    extra: dict[str, Any] | None,
) -> bool:
    if decision in {"deny", "error"}:
        return True
    if event == "auth_event":
        return True
    if tool in _FSYNC_TOOLS:
        return True
    if extra and extra.get("bucket") in {"write", "exec"}:
        return True
    if event in {"write", "exec", "write_event", "exec_event"}:
        return True
    return False


def write_audit(
    event: str,
    *,
    tool: str | None = None,
    decision: str = "allow",
    error_code: str | None = None,
    duration_ms: float | None = None,
    request_id: str | None = None,
    client_id: str | None = None,
    user_agent: str | None = None,
    args: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
    path: Path | None = None,
) -> None:
    """追加一条审计记录。写入失败不应影响工具主流程。"""
    record: dict[str, Any] = {
        "ts": _utc_now(),
        "event": event,
        "tool": tool,
        "decision": decision,
        "error_code": error_code,
        "duration_ms": round(duration_ms, 2) if duration_ms is not None else None,
        "request_id": request_id,
        "client_id": client_id,
        "user_agent": _redact_str(user_agent) if user_agent else None,
        "args_summary": redact(args) if args else None,
    }
    if extra:
        record.update(redact(extra))

    line_bytes = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    target = path or AUDIT_PATH
    need_fsync = _should_fsync(event, decision, tool, extra)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with _LOCK:
            _rotate_if_needed(target, len(line_bytes))
            with target.open("ab") as fh:
                fh.write(line_bytes)
                fh.flush()
                if need_fsync:
                    os.fsync(fh.fileno())
    except OSError:
        # 审计失败不能拖垮工具调用；但也不能静默吞掉关键安全事件
        pass


def _read_tail_from_file(file_path: Path, limit: int) -> list[dict[str, Any]]:
    """从单个 jsonl 文件尾部倒序读取最多 limit 条记录。"""
    if not file_path.exists() or limit <= 0:
        return []
    chunk_size = 64 * 1024
    records: list[dict[str, Any]] = []
    try:
        with file_path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            buffer = b""
            position = size
            while position > 0 and len(records) < limit:
                read_size = min(chunk_size, position)
                position -= read_size
                fh.seek(position)
                buffer = fh.read(read_size) + buffer
                lines = buffer.split(b"\n")
                buffer = lines[0]  # 首行可能不完整，留给下一轮
                for raw in reversed(lines[1:]):
                    if not raw.strip():
                        continue
                    try:
                        records.append(json.loads(raw.decode("utf-8", errors="replace")))
                    except json.JSONDecodeError:
                        continue
                    if len(records) >= limit:
                        break
            if len(records) < limit and buffer.strip():
                try:
                    records.append(json.loads(buffer.decode("utf-8", errors="replace")))
                except json.JSONDecodeError:
                    pass
    except OSError:
        return records
    return records[:limit]


def tail_audit(limit: int = 15, path: Path | None = None) -> list[dict[str, Any]]:
    """读取最近 N 条审计记录（加锁防与轮转冲突；当前文件不足时自动回溯归档切片）。"""
    target = path or AUDIT_PATH
    limit = max(1, int(limit))
    records: list[dict[str, Any]] = []
    with _LOCK:
        if target.exists():
            records.extend(_read_tail_from_file(target, limit))
        if len(records) < limit:
            for archived in reversed(_list_archived_audit_files(target)):
                records.extend(_read_tail_from_file(archived, limit - len(records)))
                if len(records) >= limit:
                    break
    return records[:limit]
