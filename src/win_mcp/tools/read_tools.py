"""只读工具 1-6：

1. get_workspace_info
2. list_directory
3. read_file
4. search_files
5. search_content
6. git_inspect

全部标记 readOnlyHint=True / destructiveHint=False / openWorldHint=False。
所有实现函数直接携带 `Annotated[..., Field(...)]` 注解，FastMCP 据此生成扁平 JSON Schema。
"""

from __future__ import annotations

import ast
import base64
import codecs
import fnmatch
import json
import math
import os
import platform
import re
import shutil
import string
import sys
import time
from collections import deque
from pathlib import Path, PurePosixPath
from typing import Annotated, Any, Iterable

from fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field

from .outline import extract_outline

from .. import __version__
from ..ops import tasks
from ..ops.audit import tail_audit
from ..guards.command_guard import run_argv
from ..helpers import alias_display, resolve_param_path, to_iso
from ..guards.path_guard import (
    PathGuardError,
    is_denied_path,
    is_probably_binary,
    is_reparse_point,
    sanitize_relative,
)
from ..guards.policy import Limits, Policy
from ..guards.rate_limit import READ
from ..runtime import ToolError, audited, get_runtime, ok_out, sparse_dict

READ_ONLY = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

# 只读工具默认跳过的噪声目录
SKIP_DIR_NAMES = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", ".idea", ".vscode",
    "dist", "build", ".next", ".pytest_cache", ".ruff_cache", ".mypy_cache",
    "target", "obj", ".gradle", ".tox",
}

_MAX_REGEX_LEN = 200
_UTF8_BOM = b"\xef\xbb\xbf"


def _policy() -> Policy:
    return get_runtime().policy


def _is_sensitive_name(name: str, policy: Policy) -> bool:
    if policy.is_unrestricted:
        return False
    lowered = name.lower()
    if lowered in policy.deny_segments:
        return True
    return any(fnmatch.fnmatchcase(lowered, pattern) for pattern in policy.deny_globs)


# =========================================================================== 1
def get_workspace_info(
    include_audit_tail: Annotated[bool, Field(description="附带最近审计日志。")] = True,
    audit_limit: Annotated[int, Field(ge=1, le=50, description="审计条目数（1-50）。")] = 10,
) -> str:
    """返回工作区配置概览、系统信息、安全黑名单、限额与最近审计日志。"""
    runtime = get_runtime()
    policy = runtime.policy
    settings = runtime.settings
    limits = policy.limits

    roots: list[dict[str, Any]] = []
    for root in policy.roots:
        real = Path(os.path.realpath(root.path))
        exists = real.exists()
        roots.append(
            {
                "alias": root.alias,
                "path": str(real),
                "exists": exists,
                "is_dir": real.is_dir() if exists else False,
            }
        )

    drives: list[dict[str, Any]] = []
    if os.name == "nt":
        for letter in string.ascii_uppercase:
            drive = f"{letter}:\\"
            if os.path.exists(drive):
                drives.append({"drive": drive})

    all_tasks = tasks.list_tasks()

    from ..auth.state import state_summary

    first_root = policy.roots[0]
    first_real = Path(os.path.realpath(first_root.path))

    payload: dict[str, Any] = {
        "server": {
            "name": settings.server_name,
            "version": __version__,
            "base_url": settings.base_url,
            "mcp_endpoint": settings.resource_url,
            "bind": f"{settings.bind_host}:{settings.bind_port}",
            "transport": "streamable-http",
            "stateless_http": True,
            "protocol": "2025-11-25",
            "auth": "fastmcp GitHubProvider(OAuthProxy) + GitHub 用户名白名单",
            "allowed_github_logins": list(settings.allowed_logins),
        },
        # 登录态持久化自检：重启后 key 指纹与状态文件数应与重启前一致
        "auth_persistence": state_summary(settings),
        "workspace_roots": roots,
        "system": {
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "machine": platform.machine(),
            "hostname": platform.node(),
            "python": sys.version.split()[0],
            "process_cwd": os.getcwd(),
            "user": os.environ.get("USERNAME") or os.environ.get("USER"),
            "drives": drives,
        },
        "safety": {
            "deny_absolute_prefixes": [] if policy.is_unrestricted else list(policy.deny_absolute_prefixes),
            "deny_segments": [] if policy.is_unrestricted else list(policy.deny_segments),
            "deny_globs": [] if policy.is_unrestricted else list(policy.deny_globs),
            "write_deny_extensions": [] if policy.is_unrestricted else list(policy.write_deny_extensions),
            "dangerous_command_patterns": (
                [] if policy.is_unrestricted else [p.pattern for p in policy.dangerous_command_patterns]
            ),
            "self_directory_access": policy.self_directory_access,
            "write_protected_files": [p.name for p in policy.write_protected_files],
            "reparse_point_following": "allowed" if policy.is_unrestricted else "denied",
        },
        "limits": {
            "max_read_bytes": limits.max_read_bytes,
            "max_read_chars": limits.max_read_chars,
            "default_read_lines": limits.default_read_lines,
            "max_read_lines": limits.max_read_lines,
            "max_write_bytes": limits.max_write_bytes,
            "max_edit_file_bytes": limits.max_edit_file_bytes,
            "max_diff_chars": limits.max_diff_chars,
            "max_command_output_chars": limits.max_command_output_chars,
            "max_directory_entries": limits.max_directory_entries,
            "max_directory_depth": limits.max_directory_depth,
            "max_search_files": limits.max_search_files,
            "max_search_results": limits.max_search_results,
            "search_clip_line_chars": limits.search_clip_line_chars,
            "default_command_timeout_seconds": limits.default_command_timeout_seconds,
            "max_command_timeout_seconds": limits.max_command_timeout_seconds,
            "search_timeout_seconds": limits.search_timeout_seconds,
            "background_log_tail_chars": limits.background_log_tail_chars,
            "max_background_wait_seconds": limits.max_background_wait_seconds,
        },
        "rate_limits": {
            "read_per_minute": policy.rate_limits.read_per_minute,
            "write_per_minute": policy.rate_limits.write_per_minute,
            "exec_per_minute": policy.rate_limits.exec_per_minute,
        },
        "background_tasks": {
            "running": len([t for t in all_tasks if t.status == "running"]),
            "total": len(all_tasks),
        },
        "path_conventions": {
            "absolute": (
                f"示例：{first_real / 'my-project' / 'README.md'}（任意盘符绝对路径）"
                if policy.is_unrestricted
                else f"示例：{first_real / 'my-project' / 'README.md'}（白名单根目录内绝对路径）"
            ),
            "aliased": f"示例：{first_root.alias}:my-project/README.md（工作区快捷别名）",
            "line_slice": f"示例：{first_root.alias}:my-project/app.py:10-50（read_file 支持）",
        },
    }
    if include_audit_tail:
        payload["recent_audit"] = tail_audit(max(1, min(int(audit_limit), 50)))
    return ok_out(**payload)


# =========================================================================== 2
def _list_single_directory(
    policy: Policy,
    *,
    path: str,
    pattern: str | None = None,
    recursive: bool = False,
    max_depth: int | None = None,
    include_hidden: bool = False,
    include_metadata: bool = False,
    max_entries: int = 200,
) -> dict[str, Any]:
    limits = policy.limits
    target = resolve_param_path(policy, path, must_exist=True)
    if not target.path.is_dir():
        raise ToolError("NOT_A_DIRECTORY", f"{target.path} 不是目录。")

    depth_limit = (
        max(1, min(int(max_depth), limits.max_directory_depth))
        if max_depth is not None
        else None
    )
    eff_max_entries = max(1, min(int(max_entries), limits.max_directory_entries))
    skip_dirs = SKIP_DIR_NAMES | set(policy.extra_skip_dirs)
    entries: list[dict[str, Any]] = []
    truncated = False
    skipped_sensitive = 0

    def scan(directory: Path) -> list[os.DirEntry[str]]:
        try:
            return list(os.scandir(directory))
        except (PermissionError, OSError):
            return []

    queue: deque[tuple[Path, int]] = deque([(target.path, 1)])
    while queue and not truncated:
        current, depth = queue.popleft()
        for item in scan(current):
            name = item.name
            try:
                is_link = item.is_symlink()
                is_dir = item.is_dir(follow_symlinks=False)
            except OSError:
                continue

            item_path = Path(item.path)
            if not policy.is_unrestricted and (is_link or is_reparse_point(item_path)):
                skipped_sensitive += 1
                continue
            if not policy.is_unrestricted and is_denied_path(policy, item_path):
                skipped_sensitive += 1
                continue
            if not include_hidden and name.startswith("."):
                continue
            if name.lower() in skip_dirs:
                continue
            if pattern and not is_dir and not fnmatch.fnmatchcase(name.lower(), pattern.lower()):
                continue

            rel = os.path.relpath(item_path, target.path).replace("\\", "/")
            info: dict[str, Any] = {
                "rel": rel,
                "type": "dir" if is_dir else "file",
            }
            if include_metadata:
                try:
                    stat_res = item.stat(follow_symlinks=False)
                    if not is_dir:
                        info["size_bytes"] = stat_res.st_size
                    info["modified_at"] = to_iso(stat_res.st_mtime)
                except OSError:
                    pass

            entries.append(info)
            if len(entries) >= eff_max_entries:
                truncated = True
                break
            should_descend = (depth < depth_limit) if depth_limit is not None else recursive
            if is_dir and should_descend:
                queue.append((item_path, depth + 1))

    entries.sort(key=lambda e: (e["type"] != "dir", e["rel"].lower()))
    return {
        "base": str(target.path),
        "alias": alias_display(target),
        "recursive": recursive if depth_limit is None else depth_limit > 1,
        "max_depth": depth_limit,
        "pattern": pattern,
        "entries": entries,
        "count": len(entries),
        "skipped_sensitive": skipped_sensitive,
        "truncated": truncated,
    }


def list_directory(
    path: Annotated[str | None, Field(description="目录路径（绝对路径或 alias:相对路径）。")] = None,
    paths: Annotated[
        list[str] | None,
        Field(description="批量列出多个目录路径（与 path 二选一，错误隔离）。"),
    ] = None,
    pattern: Annotated[str | None, Field(description="文件名 glob 过滤（如 *.py）。")] = None,
    recursive: Annotated[bool, Field(description="递归子目录。")] = False,
    max_depth: Annotated[
        int | None, Field(ge=1, description="遍历深度（上限由 policy.limits.max_directory_depth 决定）。")
    ] = None,
    include_hidden: Annotated[bool, Field(description="包含点开头隐藏项。")] = False,
    include_metadata: Annotated[bool, Field(description="附带大小与修改时间。")] = False,
    max_entries: Annotated[
        int, Field(ge=1, description="每目录最多返回条目数（上限由 policy.limits.max_directory_entries 决定）。")
    ] = 200,
) -> str:
    """列出单个或多个目录内容（相对路径与类型，可选元信息）。"""
    policy = _policy()
    if paths is not None:
        if path:
            raise ToolError("INVALID_ARGS", "paths 批量模式与 path 不能混用。")
        if not isinstance(paths, list) or not paths:
            raise ToolError("INVALID_ARGS", "paths 必须是非空目录路径列表。")

        dirs_out: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0
        for raw_p in paths:
            try:
                data = _list_single_directory(
                    policy,
                    path=raw_p,
                    pattern=pattern,
                    recursive=recursive,
                    max_depth=max_depth,
                    include_hidden=include_hidden,
                    include_metadata=include_metadata,
                    max_entries=max_entries,
                )
            except (PathGuardError, ToolError) as exc:
                failed += 1
                err_item: dict[str, Any] = {
                    "path": raw_p,
                    "ok": False,
                    "error_code": exc.code,
                    "message": exc.message,
                }
                if exc.hint:
                    err_item["hint"] = exc.hint
                dirs_out.append(err_item)
                continue
            succeeded += 1
            item_payload = {"ok": True, **data}
            if item_payload.get("alias"):
                item_payload.pop("base", None)
            dirs_out.append(sparse_dict(item_payload))

        return ok_out(
            mode="batch",
            directories=dirs_out,
            count=len(dirs_out),
            succeeded=succeeded,
            failed=failed,
        )

    if not path:
        raise ToolError("INVALID_ARGS", "必须提供 path 或 paths。")
    data = _list_single_directory(
        policy,
        path=path,
        pattern=pattern,
        recursive=recursive,
        max_depth=max_depth,
        include_hidden=include_hidden,
        include_metadata=include_metadata,
        max_entries=max_entries,
    )
    return ok_out(**data)


# =========================================================================== 3
def _decode_bytes_strict(raw: bytes, encoding: str) -> tuple[str, str]:
    """严格解码：encoding='auto' 时按 utf-8(-sig) -> gb18030 尝试；显式编码严格校验。"""
    enc = (encoding or "auto").strip()
    if enc.lower() == "auto":
        candidates = ("utf-8-sig", "gb18030") if raw.startswith(_UTF8_BOM) else ("utf-8", "gb18030")
        for candidate in candidates:
            try:
                return raw.decode(candidate, errors="strict"), candidate
            except UnicodeDecodeError:
                continue
        raise ToolError(
            "DECODE_ERROR",
            "无法以 UTF-8 或 GB18030 严格解码该文件。",
            "请确认文件为文本文件并显式指定 encoding 参数（如 'latin-1'）。",
        )

    try:
        codecs.lookup(enc)
    except LookupError as exc:
        raise ToolError("INVALID_ARGS", f"未知编码：{enc}") from exc

    try:
        return raw.decode(enc, errors="strict"), enc
    except UnicodeDecodeError as exc:
        raise ToolError(
            "DECODE_ERROR",
            f"按 {enc} 解码失败：{exc}",
            "可尝试 encoding='auto'、'gb18030' 或 'latin-1'。",
        ) from exc


def _stream_encoding_candidates(probe: bytes, encoding: str) -> list[str]:
    """为大文件流式读取确定按优先级排列的候选编码列表。"""
    enc = (encoding or "auto").strip()
    if enc.lower() != "auto":
        try:
            codecs.lookup(enc)
        except LookupError as exc:
            raise ToolError("INVALID_ARGS", f"未知编码：{enc}") from exc
        return [enc]

    base_order = ("utf-8-sig", "gb18030") if probe.startswith(_UTF8_BOM) else ("utf-8", "gb18030")
    candidates: list[str] = []
    for cand in base_order:
        try:
            codecs.getincrementaldecoder(cand)("strict").decode(probe, final=False)
            candidates.append(cand)
        except UnicodeDecodeError:
            continue
    if not candidates:
        raise ToolError(
            "DECODE_ERROR",
            "无法以 UTF-8 或 GB18030 流式解码该文件。",
            "请确认文件为文本文件并显式指定 encoding 参数。",
        )
    return candidates


def _accumulate_lines(
    line_pairs: Iterable[tuple[int, str]],
    *,
    start_line: int,
    char_budget: int,
    line_numbers: bool,
) -> tuple[list[str], int, bool, bool]:
    """按行累加并在 char_budget 内精确截断，返回 (展示行列表, 实际结束行号, truncated_chars, stopped_before_next)。"""
    selected: list[str] = []
    current_len = 0
    actual_end = start_line - 1
    truncated_chars = False
    stopped_before_next = False

    for line_no, raw_line in line_pairs:
        disp = f"{line_no} | {raw_line}" if line_numbers else raw_line
        if not selected:
            if len(disp) <= char_budget:
                selected.append(disp)
                current_len = len(disp)
                actual_end = line_no
            else:
                selected.append(disp[:char_budget])
                truncated_chars = True
                actual_end = line_no
                break
        else:
            added = 1 + len(disp)
            if current_len + added <= char_budget:
                selected.append(disp)
                current_len += added
                actual_end = line_no
            else:
                truncated_chars = True
                stopped_before_next = True
                break

    return selected, actual_end, truncated_chars, stopped_before_next


_LINE_SLICE_RE = re.compile(r":(\d+)(?:-(\d+))?$")


def _split_line_slice(policy: Policy, raw_path: str) -> tuple[str, int | None, int | None]:
    """在路径校验前剥离尾部 `:start` 或 `:start-end` 行号切片。

    注意：绝不误剥盘符（如 `C:10`）、别名本身（如 `ws:10`）或以冒号/斜杠结尾的前缀（如 `ws::10`）。
    """
    text = str(raw_path).strip()
    match = _LINE_SLICE_RE.search(text)
    if not match:
        return text, None, None
    prefix = text[: match.start()]
    if not prefix or prefix[-1] in (":", "/", "\\"):
        return text, None, None
    if len(prefix) == 1 and prefix.isascii() and prefix.isalpha():
        return text, None, None
    if policy.root(prefix) is not None:
        return text, None, None

    start = int(match.group(1))
    end = int(match.group(2)) if match.group(2) is not None else None
    if start < 1:
        raise ToolError("INVALID_RANGE", f"行号切片起始行必须 >= 1：{match.group(0)}")
    if end is not None and end < start:
        raise ToolError(
            "INVALID_RANGE",
            f"行号切片结束行 {end} 小于起始行 {start}：{match.group(0)}",
        )
    return prefix, start, end

def _format_read_meta(data: dict[str, Any]) -> tuple[str, str]:
    header_path = data.get("alias") or data["path"]
    encoding = data["encoding"]
    total_lines = data.get("total_lines")
    if data.get("outline"):
        meta = ["outline", f"{total_lines} lines" if total_lines is not None else "streamed"]
        if encoding != "utf-8":
            meta.append(encoding)
        if data.get("truncated_chars"):
            meta.append("truncated")
        return header_path, ", ".join(meta)

    start_line = data["start_line"]
    end_line = data["end_line"]
    line_range = (
        f"L{start_line}-{end_line}/{total_lines}"
        if total_lines is not None
        else f"L{start_line}-{end_line}+"
    )
    meta = [line_range]
    if encoding != "utf-8":
        meta.append(encoding)
    if data.get("streamed"):
        meta.append("streamed")
    if data.get("truncated_chars"):
        meta.append("truncated_chars")
    if data.get("has_more"):
        meta.append(f"has_more next={end_line + 1}")
    return header_path, ", ".join(meta)


def _format_single_read_plaintext(data: dict[str, Any]) -> str:
    header_path, meta_str = _format_read_meta(data)
    return f"# {header_path} ({meta_str})\n{data['content']}"


def _allocate_fair_budgets(needed: list[int], total_budget: int) -> list[int]:
    """Max-min 公平水池分配：小文件优先吃满实际所需，大文件均分剩余预算，避免单文件饿死后续文件。"""
    n = len(needed)
    if n == 0:
        return []
    if sum(needed) <= total_budget:
        return list(needed)

    alloc = [0] * n
    remaining = max(0, total_budget)
    active = [i for i, need in enumerate(needed) if need > 0]
    while active and remaining > 0:
        share = remaining // len(active)
        if share == 0:
            for idx in active:
                if remaining <= 0:
                    break
                alloc[idx] += 1
                remaining -= 1
            break
        next_active: list[int] = []
        progress = False
        for idx in active:
            want = needed[idx] - alloc[idx]
            if want <= share:
                alloc[idx] += want
                remaining -= want
                progress = True
            else:
                alloc[idx] += share
                remaining -= share
                next_active.append(idx)
                progress = True
        active = next_active
        if not progress:
            break
    return alloc


def _read_single_file(
    policy: Policy,
    *,
    path: str | None = None,
    start_line: int = 1,
    max_lines: int | None = None,
    char_budget: int,
    encoding: str = "auto",
    line_numbers: bool = False,
    outline: bool = False,
) -> dict[str, Any]:
    limits = policy.limits
    slice_start: int | None = None
    slice_end: int | None = None
    clean_path = path
    if path is not None and str(path).strip():
        clean_path, slice_start, slice_end = _split_line_slice(policy, str(path))

    target = resolve_param_path(policy, clean_path, must_exist=True)
    if target.path.is_dir():
        raise ToolError("IS_DIRECTORY", f"{target.path} 是目录，请改用 list_directory。")

    size = target.path.stat().st_size
    eff_start = slice_start if slice_start is not None else max(1, int(start_line))
    requested_lines = limits.default_read_lines if max_lines is None else int(max_lines)
    eff_max_lines = (
        (slice_end - slice_start + 1)
        if (slice_start is not None and slice_end is not None)
        else max(1, min(requested_lines, limits.max_read_lines))
    )
    budget = max(1, int(char_budget))

    if outline:
        if size <= limits.max_read_bytes:
            raw = target.path.read_bytes()
            if is_probably_binary(raw[:4096]):
                raise ToolError("BINARY_FILE", f"{target.path} 看起来是二进制文件，read_file 只处理文本。")
            text, detected_encoding = _decode_bytes_strict(raw, encoding)
            partial_truncated = False
        else:
            with target.path.open("rb") as bin_fh:
                probe = bin_fh.read(limits.max_read_bytes)
            if is_probably_binary(probe[:4096]):
                raise ToolError("BINARY_FILE", f"{target.path} 看起来是二进制文件，read_file 只处理文本。")
            candidates = _stream_encoding_candidates(probe, encoding)
            detected_encoding = candidates[0]
            text = ""
            for cand in candidates:
                try:
                    text = codecs.getincrementaldecoder(cand)("strict").decode(probe, final=False)
                    detected_encoding = cand
                    break
                except UnicodeDecodeError:
                    continue
            else:
                raise ToolError(
                    "DECODE_ERROR",
                    f"按 {candidates[-1]} 流式解码失败。",
                    "可尝试显式指定正确的 encoding（如 'gb18030' 或 'latin-1'）。",
                )
            partial_truncated = True

        text = text.replace("\r\n", "\n").replace("\r", "\n")
        total_lines_outline: int | None = None if partial_truncated else len(text.split("\n"))
        if total_lines_outline is not None and eff_start > total_lines_outline:
            raise ToolError(
                "START_LINE_OUT_OF_RANGE",
                f"start_line={eff_start} 超过文件总行数 {total_lines_outline}。",
            )
        outline_text, outline_truncated = extract_outline(
            text,
            target.path.suffix,
            start_line=eff_start,
            end_line=slice_end,
            char_budget=budget,
        )
        return {
            "path": str(target.path),
            "alias": alias_display(target),
            "encoding": detected_encoding,
            "outline": True,
            "total_lines": total_lines_outline,
            "truncated": partial_truncated or outline_truncated,
            "truncated_chars": partial_truncated or outline_truncated,
            "content": outline_text,
        }

    start_line = eff_start
    max_lines_eff = max(1, min(eff_max_lines, limits.max_read_lines))

    if size <= limits.max_read_bytes:
        raw = target.path.read_bytes()
        if is_probably_binary(raw[:4096]):
            raise ToolError("BINARY_FILE", f"{target.path} 看起来是二进制文件，read_file 只处理文本。")

        text, detected_encoding = _decode_bytes_strict(raw, encoding)
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        lines = text.split("\n")
        total_lines: int | None = len(lines)

        if start_line > total_lines:
            raise ToolError(
                "START_LINE_OUT_OF_RANGE",
                f"start_line={start_line} 超过文件总行数 {total_lines}。",
            )

        page_end = min(total_lines, start_line + max_lines_eff - 1)
        selected, actual_end, truncated_chars, _ = _accumulate_lines(
            ((idx, lines[idx - 1]) for idx in range(start_line, page_end + 1)),
            start_line=start_line,
            char_budget=budget,
            line_numbers=line_numbers,
        )
        has_more = actual_end < total_lines
        streamed = False
    else:
        with target.path.open("rb") as bin_fh:
            probe = bin_fh.read(65536)
        if is_probably_binary(probe[:4096]):
            raise ToolError("BINARY_FILE", f"{target.path} 看起来是二进制文件，read_file 只处理文本。")

        candidates = _stream_encoding_candidates(probe, encoding)
        last_decode_exc: UnicodeDecodeError | None = None
        selected = []
        actual_end = start_line - 1
        truncated_chars = False
        has_more = False
        total_lines = None
        detected_encoding = candidates[0]

        for cand in candidates:
            try:
                with target.path.open("r", encoding=cand, errors="strict", newline=None) as fh:
                    seen = 0
                    while seen < start_line - 1:
                        if fh.readline() == "":
                            break
                        seen += 1
                    if seen < start_line - 1:
                        raise ToolError(
                            "START_LINE_OUT_OF_RANGE",
                            f"start_line={start_line} 超过文件总行数 {seen}。",
                        )

                    eof_reached = False

                    def _page_iter() -> Iterable[tuple[int, str]]:
                        nonlocal eof_reached
                        for offset in range(max_lines_eff):
                            raw_line = fh.readline()
                            if raw_line == "":
                                eof_reached = True
                                return
                            yield start_line + offset, raw_line.rstrip("\r\n")

                    selected, actual_end, truncated_chars, stopped_before_next = _accumulate_lines(
                        _page_iter(),
                        start_line=start_line,
                        char_budget=budget,
                        line_numbers=line_numbers,
                    )
                    if not selected:
                        # start_line 正好在末尾空位置
                        raise ToolError(
                            "START_LINE_OUT_OF_RANGE",
                            f"start_line={start_line} 超过文件总行数 {seen}。",
                        )

                    if stopped_before_next:
                        has_more = True
                    elif eof_reached:
                        has_more = False
                        total_lines = actual_end
                    else:
                        has_more = fh.readline() != ""
                        if not has_more:
                            total_lines = actual_end

                    detected_encoding = cand
                    last_decode_exc = None
                    break
            except UnicodeDecodeError as exc:
                last_decode_exc = exc
                continue

        if last_decode_exc is not None:
            raise ToolError(
                "DECODE_ERROR",
                f"按 {candidates[-1]} 流式解码失败：{last_decode_exc}",
                "可尝试显式指定正确的 encoding（如 'gb18030' 或 'latin-1'）。",
            ) from last_decode_exc
        streamed = True

    return {
        "path": str(target.path),
        "alias": alias_display(target),
        "encoding": detected_encoding,
        "size_bytes": size,
        "total_lines": total_lines,
        "start_line": start_line,
        "end_line": actual_end,
        "returned_lines": actual_end - start_line + 1,
        "truncated": truncated_chars or has_more,
        "truncated_chars": truncated_chars,
        "has_more": has_more,
        "next_start_line": actual_end + 1 if has_more else None,
        "streamed": streamed,
        "content": "\n".join(selected),
    }


def read_file(
    path: Annotated[
        str | None, Field(description="单文件路径（绝对路径或 alias:相对路径，支持 :start-end）。")
    ] = None,
    paths: Annotated[
        list[str] | None,
        Field(description="批量读取路径列表（每项可带 :start-end），按公平水池共享 max_chars 预算，返回纯文本。"),
    ] = None,
    start_line: Annotated[int, Field(ge=1, description="起始行号（1 起）。")] = 1,
    max_lines: Annotated[
        int | None,
        Field(ge=1, description="最多返回行数（默认由 policy.limits.default_read_lines 决定）。"),
    ] = None,
    max_chars: Annotated[int | None, Field(description="最大字符数预算（上限由 policy.limits.max_read_chars 决定）。")] = None,
    encoding: Annotated[str, Field(description="文本编码（默认 auto）。")] = "auto",
    line_numbers: Annotated[bool, Field(description="每行前附带行号。")] = False,
    outline: Annotated[bool, Field(description="仅提取类/函数/标题大纲与行号。")] = False,
) -> str:
    """读取单个或多个文本文件（支持行号切片、公平预算批量读取与结构大纲）。"""
    policy = _policy()
    limits = policy.limits
    char_budget = max_chars if max_chars and max_chars > 0 else limits.max_read_chars
    char_budget = min(int(char_budget), limits.max_read_chars)

    if paths is not None:
        if path:
            raise ToolError("INVALID_ARGS", "paths 批量模式与 path 不能混用。")
        if not isinstance(paths, list) or not paths:
            raise ToolError("INVALID_ARGS", "paths 必须是非空路径列表。")

        # Phase 1：先按单文件上限探测各文件实际需求，错误按条目隔离
        probed: list[tuple[str, dict[str, Any] | None, dict[str, Any] | None]] = []
        succeeded_indices: list[int] = []
        needed_chars: list[int] = []

        for idx, raw_p in enumerate(paths):
            try:
                data = _read_single_file(
                    policy,
                    path=raw_p,
                    start_line=start_line,
                    max_lines=max_lines,
                    char_budget=char_budget,
                    encoding=encoding,
                    line_numbers=line_numbers,
                    outline=outline,
                )
            except (PathGuardError, ToolError) as exc:
                err_item: dict[str, Any] = {
                    "path": raw_p,
                    "error_code": exc.code,
                    "message": exc.message,
                }
                if exc.hint:
                    err_item["hint"] = exc.hint
                probed.append((raw_p, None, err_item))
                continue
            probed.append((raw_p, data, None))
            succeeded_indices.append(idx)
            needed_chars.append(len(data["content"]))

        # Phase 2：超出总预算时按 max-min 公平水池重算每个大文件的精确截断切片
        budget_exhausted = False
        if sum(needed_chars) > char_budget and succeeded_indices:
            fair_allocs = _allocate_fair_budgets(needed_chars, char_budget)
            for idx, alloc_chars in zip(succeeded_indices, fair_allocs):
                raw_p, data, _ = probed[idx]
                assert data is not None
                if alloc_chars <= 0:
                    budget_exhausted = True
                    probed[idx] = (
                        raw_p,
                        None,
                        {
                            "path": raw_p,
                            "error_code": "BUDGET_EXHAUSTED",
                            "message": "批量读取总字符预算已耗尽，请分批读取剩余文件。",
                        },
                    )
                elif len(data["content"]) > alloc_chars:
                    trimmed = _read_single_file(
                        policy,
                        path=raw_p,
                        start_line=start_line,
                        max_lines=max_lines,
                        char_budget=alloc_chars,
                        encoding=encoding,
                        line_numbers=line_numbers,
                        outline=outline,
                    )
                    probed[idx] = (raw_p, trimmed, None)

        succeeded = 0
        failed = 0
        total_used = 0
        any_truncated = budget_exhausted
        sections: list[str] = []

        for raw_p, data, err_item in probed:
            if err_item is not None:
                failed += 1
                err_lines = [f"=== {raw_p} [ERROR {err_item['error_code']}] ===", err_item["message"]]
                if err_item.get("hint"):
                    err_lines.append(f"hint: {err_item['hint']}")
                sections.append("\n".join(err_lines))
                continue
            assert data is not None
            succeeded += 1
            total_used += len(data["content"])
            if data.get("truncated"):
                any_truncated = True
            header_path, meta_str = _format_read_meta(data)
            sections.append(f"=== {header_path} ({meta_str}) ===\n{data['content']}")

        summary_parts = [
            f"{succeeded}/{len(probed)} ok",
            f"{total_used}/{char_budget} chars",
        ]
        if failed:
            summary_parts.append(f"{failed} failed")
        if any_truncated:
            summary_parts.append("truncated")
        banner = f"# batch ({', '.join(summary_parts)})"
        return banner + "\n\n" + "\n\n".join(sections)

    data = _read_single_file(
        policy,
        path=path,
        start_line=start_line,
        max_lines=max_lines,
        char_budget=char_budget,
        encoding=encoding,
        line_numbers=line_numbers,
        outline=outline,
    )
    return _format_single_read_plaintext(data)



# =========================================================================== 注册
def register(mcp: FastMCP) -> None:
    """把 6 个只读工具注册到 FastMCP（统一 output_schema=None，杜绝 structuredContent）。"""
    from . import git_tools, search_tools

    for fn, name, description in (
        (
            get_workspace_info,
            "get_workspace_info",
            "返回工作区根目录、系统信息、安全策略、限额与最近审计日志。",
        ),
        (
            list_directory,
            "list_directory",
            "列出单个或多个目录内容（支持 paths 批量、max_depth 与 include_metadata），跳过噪声与敏感项。",
        ),
        (
            read_file,
            "read_file",
            "读取单个或批量文本文件（均返回零转义纯文本），支持 :start-end 切片、公平水池预算与 outline 大纲提取。",
        ),
        (
            search_tools.search_files,
            "search_files",
            "按文件名或 glob 查找文件（支持 exclude_globs），按修改时间倒序返回相对路径。",
        ),
        (
            search_tools.search_content,
            "search_content",
            "检索单个或多个关键词/正则（支持 queries 并发批量、exclude_globs 与 files_only），按文件分组返回。",
        ),
        (
            git_tools.git_inspect,
            "git_inspect",
            "查看 git 仓库状态、diff、log、branch、show、remote、rev_parse 或并发 overview（可选 include_diff）。",
        ),
    ):
        wrapped = audited(READ)(fn)
        mcp.tool(
            name=name,
            description=description,
            annotations=READ_ONLY,
            output_schema=None,
        )(wrapped)
