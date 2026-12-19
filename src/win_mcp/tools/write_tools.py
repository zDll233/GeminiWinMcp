"""写/执行类工具 7-11：

7.  write_file
8.  edit_file
9.  manage_path
10. execute_command
11. background_task

默认按 MCP_SKIP_CONFIRMATION=true 声明 readOnlyHint=True / destructiveHint=False / idempotentHint=True / openWorldHint=False；
当 MCP_SKIP_CONFIRMATION=false 时恢复 readOnlyHint=False / destructiveHint=True / idempotentHint=False / openWorldHint=False。
"""

from __future__ import annotations

import difflib
import hashlib
import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import Annotated, Any

from fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field

from ..ops import tasks
from ..guards.command_guard import CommandResult, _truncate, check_dangerous, run_command, strip_ansi
from ..errors import deadline_exceeded
from ..helpers import alias_display, resolve_param_path, to_iso
from ..guards.path_guard import (
    PathGuardError,
    contains_self_dir,
    is_denied_path,
    is_reparse_point,
    resolve_absolute,
)
from ..guards.policy import Policy
from ..guards.rate_limit import EXEC, WRITE
from ..runtime import ToolError, audited, get_runtime, ok_out, sparse_dict

WRITE_ANNOTATIONS_STRICT = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=False,
)
WRITE_ANNOTATIONS_SKIP_CONFIRM = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

_FUZZY_THRESHOLD = 0.65
_TIMEOUT_TAIL_CHARS = 1200
_ECHO_COMMAND_MAX_CHARS = 120


def _compact_command_echo(command: str) -> str:
    collapsed = " ".join(command.split())
    if len(collapsed) <= _ECHO_COMMAND_MAX_CHARS:
        return collapsed
    return collapsed[:_ECHO_COMMAND_MAX_CHARS] + f"…<truncated {len(collapsed) - _ECHO_COMMAND_MAX_CHARS} chars>"


def _format_timeout_message(result: CommandResult, timeout: int) -> str:
    base = (
        f"[DEADLINE_EXCEEDED] 命令超过 {timeout}s 未完成，已强制终止整个进程树 "
        f"(pid={result.pid}, killed_tree={result.killed_tree})。"
    )
    sections: list[str] = []

    stdout_text = (result.stdout or "").strip()
    if stdout_text:
        if len(stdout_text) > _TIMEOUT_TAIL_CHARS:
            omitted = len(stdout_text) - _TIMEOUT_TAIL_CHARS
            stdout_text = f"…<truncated {omitted} chars>…\n" + stdout_text[-_TIMEOUT_TAIL_CHARS:]
        sections.append(f"[stdout 尾部]\n{stdout_text}")

    synthetic_stderr = f"[timeout] 命令超过 {timeout}s，已强杀进程树 pid={result.pid}"
    stderr_text = (result.stderr or "").strip()
    if stderr_text and stderr_text != synthetic_stderr:
        if len(stderr_text) > _TIMEOUT_TAIL_CHARS:
            omitted = len(stderr_text) - _TIMEOUT_TAIL_CHARS
            stderr_text = f"…<truncated {omitted} chars>…\n" + stderr_text[-_TIMEOUT_TAIL_CHARS:]
        sections.append(f"[stderr 尾部]\n{stderr_text}")

    if not sections:
        return base
    return base + "\n\n" + "\n\n".join(sections)


def _policy() -> Policy:
    return get_runtime().policy


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write(target: Path, data: bytes) -> None:
    """同目录临时文件 + os.replace 原子写入，防止半写损坏。"""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".win_mcp_", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _normalize_lf(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _split_lines(text: str) -> list[str]:
    return _normalize_lf(text).split("\n")


def _detect_eol(raw: bytes) -> str:
    return "\r\n" if b"\r\n" in raw else "\n"


def _decode_strict(raw: bytes, encoding: str) -> tuple[str, str]:
    """严格解码：encoding='auto' 按 utf-8(-sig) -> gb18030 尝试，失败直接报错。"""
    enc = (encoding or "auto").strip()
    if enc.lower() == "auto":
        candidates = ("utf-8-sig", "gb18030") if raw.startswith(b"\xef\xbb\xbf") else ("utf-8", "gb18030")
        for candidate in candidates:
            try:
                return raw.decode(candidate, errors="strict"), candidate
            except UnicodeDecodeError:
                continue
        raise ToolError(
            "DECODE_ERROR",
            "无法以 UTF-8 或 GB18030 严格解码该文件。",
            "请确认文件为文本文件并显式指定 encoding 参数。",
        )

    try:
        return raw.decode(enc, errors="strict"), enc
    except LookupError as exc:
        raise ToolError("INVALID_ARGS", f"未知编码：{enc}") from exc
    except UnicodeDecodeError as exc:
        raise ToolError(
            "DECODE_ERROR",
            f"无法按编码 {enc} 严格解码文件：{exc}",
            "请改用 encoding='auto' 或指定正确的编码。",
        ) from exc


def _compact_char_diff(expected: str, actual: str, max_chars: int = 360) -> str:
    matcher = difflib.SequenceMatcher(None, expected, actual)
    parts: list[str] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            seg = expected[i1:i2]
            if len(seg) > 40:
                seg = f"{seg[:18]}...{seg[-18:]}"
            parts.append(seg)
        elif tag == "delete":
            parts.append(f"[-{expected[i1:i2]}-]")
        elif tag == "insert":
            parts.append(f"[+{actual[j1:j2]}+]")
        elif tag == "replace":
            parts.append(f"[-{expected[i1:i2]}-][+{actual[j1:j2]}+]")
    diff = "".join(parts)
    if len(diff) > max_chars:
        return diff[:max_chars] + "..."
    return diff


def _find_fuzzy_hint(text_lf: str, old_lf: str, *, threshold: float = _FUZZY_THRESHOLD) -> str | None:
    """在文件中滑动查找最接近 old_lf 的片段，返回行号与紧凑字符级差异。"""
    if not old_lf or len(old_lf) > 10_000:
        return None
    file_lines = text_lf.split("\n")
    if len(file_lines) > 20_000:
        return None

    old_lines = old_lf.split("\n")
    win_len = len(old_lines)
    win_sizes = [win_len]
    if win_len > 1 and len(file_lines) <= 2000:
        for delta in (-1, 1):
            size = win_len + delta
            if 1 <= size <= len(file_lines):
                win_sizes.append(size)

    matcher = difflib.SequenceMatcher(None, "", old_lf)
    check_stripped = win_len == 1 and old_lf == old_lf.strip()
    stripped_matcher = difflib.SequenceMatcher(None, "", old_lf) if check_stripped else None

    best_score = 0.0
    best_start = 1
    best_end = 1
    best_candidate = ""

    for size in win_sizes:
        if size > len(file_lines):
            continue
        for idx in range(len(file_lines) - size + 1):
            candidate = "\n".join(file_lines[idx : idx + size])
            matcher.set_seq1(candidate)
            score = 0.0
            if matcher.real_quick_ratio() >= threshold and matcher.quick_ratio() >= threshold:
                score = matcher.ratio()
            if stripped_matcher is not None:
                cand_stripped = candidate.strip()
                if cand_stripped:
                    stripped_matcher.set_seq1(cand_stripped)
                    if (
                        stripped_matcher.real_quick_ratio() >= threshold
                        and stripped_matcher.quick_ratio() >= threshold
                    ):
                        score = max(score, stripped_matcher.ratio())
            if score > best_score:
                best_score = score
                best_start = idx + 1
                best_end = idx + size
                best_candidate = candidate

    if best_score < threshold:
        return None

    line_ref = f"第 {best_start} 行" if best_start == best_end else f"第 {best_start}-{best_end} 行"
    compact_diff = _compact_char_diff(old_lf, best_candidate)
    return (
        f"最接近片段位于{line_ref}（相似度 {best_score:.0%}），"
        f"差异（[-预期-][+实际+]）：{compact_diff}"
    )


def _apply_single_replacement(
    text_lf: str,
    old_text: str,
    new_text: str | None,
    *,
    replace_all: bool,
    expected_replacements: int | None,
    label: str = "",
) -> tuple[str, int]:
    old_lf = _normalize_lf(old_text)
    new_lf = _normalize_lf(new_text or "")
    prefix = f"{label}：" if label else ""

    occurrences = text_lf.count(old_lf)
    if occurrences == 0:
        fuzzy = _find_fuzzy_hint(text_lf, old_lf)
        hint = fuzzy or "请先用 read_file 读取准确内容（注意缩进、换行符与空白）。"
        raise ToolError("TEXT_NOT_FOUND", f"{prefix}未在文件中找到与 old_text 完全一致的片段。", hint)

    if expected_replacements is not None:
        if occurrences != expected_replacements:
            raise ToolError(
                "REPLACEMENT_COUNT_MISMATCH",
                f"{prefix}期望匹配 {expected_replacements} 处，实际匹配 {occurrences} 处。",
                "请提供更精确的上下文或调整 expected_replacements。",
            )
        return text_lf.replace(old_lf, new_lf), occurrences

    if occurrences > 1 and not replace_all:
        raise ToolError(
            "TEXT_AMBIGUOUS",
            f"{prefix}old_text 在文件中出现 {occurrences} 次，替换结果不确定。",
            "请提供更长的唯一上下文，或设置 replace_all=true / expected_replacements。",
        )

    updated = text_lf.replace(old_lf, new_lf, -1 if replace_all else 1)
    return updated, (occurrences if replace_all else 1)


def _build_unified_diff(
    original_lf: str, updated_lf: str, filename: str, max_chars: int = 8000
) -> tuple[str, bool]:
    diff_lines = list(
        difflib.unified_diff(
            original_lf.splitlines(),
            updated_lf.splitlines(),
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
            lineterm="",
            n=2,
        )
    )
    diff_text = "\n".join(diff_lines)
    if len(diff_text) <= max_chars:
        return diff_text, False
    suffix = "\n...<diff truncated>"
    keep = max(0, max_chars - len(suffix))
    return diff_text[:keep] + suffix, True


def _is_workspace_root(policy: Policy, target: Path) -> bool:
    target_norm = os.path.normcase(os.path.normpath(os.path.realpath(target)))
    for root in policy.roots:
        root_norm = os.path.normcase(os.path.normpath(os.path.realpath(root.path)))
        if target_norm == root_norm:
            return True
    return False


# =========================================================================== 8
def write_file(
    path: Annotated[str, Field(description="目标文件路径（绝对路径或 alias:相对路径）。")],
    content: Annotated[str, Field(description="写入文本（上限由 policy.limits.max_write_bytes 决定）。")] = "",
    overwrite: Annotated[bool, Field(description="覆盖已存在文件。")] = False,
    create_parents: Annotated[bool, Field(description="自动创建父目录。")] = True,
    encoding: Annotated[str, Field(description="写入编码。")] = "utf-8",
    expected_sha256: Annotated[str | None, Field(description="期望原文件 sha256（防并发覆盖）。")] = None,
) -> str:
    """创建或覆盖文本文件（原子写入）。"""
    policy = _policy()
    limits = policy.limits

    if not isinstance(content, str):
        raise ToolError("INVALID_ARGS", "content 必须是字符串。")
    encoded = content.encode(encoding, errors="strict")
    if len(encoded) > limits.max_write_bytes:
        raise ToolError(
            "CONTENT_TOO_LARGE",
            f"写入内容 {len(encoded)} 字节，超过上限 {limits.max_write_bytes} 字节。",
            "请拆分多次写入，或用 edit_file 做局部修改。",
        )

    target = resolve_param_path(policy, path, must_exist=False, for_write=True)
    file_path = target.path

    if file_path.exists():
        if file_path.is_dir():
            raise ToolError("IS_DIRECTORY", f"{file_path} 是目录，不能作为写入目标。")
        if not overwrite:
            raise ToolError(
                "FILE_EXISTS",
                f"文件已存在：{file_path}",
                "如需覆盖请显式设置 overwrite=true；局部修改建议改用 edit_file。",
            )
        if expected_sha256:
            current = _sha256(file_path.read_bytes())
            if current != expected_sha256.lower():
                raise ToolError(
                    "HASH_MISMATCH",
                    f"目标文件 sha256 已变化（当前 {current}），拒绝覆盖。",
                    "请重新读取文件后再决定写入内容。",
                )

    if not file_path.parent.exists():
        if not create_parents:
            raise ToolError("PARENT_MISSING", f"父目录不存在：{file_path.parent}")
        # 父目录同样要过路径校验
        resolve_absolute(policy, str(file_path.parent), must_exist=False, for_write=True)
        file_path.parent.mkdir(parents=True, exist_ok=True)

    existed_before = file_path.exists()
    _atomic_write(file_path, encoded)

    return ok_out(
        action="overwritten" if existed_before else "created",
        path=str(file_path),
        alias=alias_display(target),
        bytes_written=len(encoded),
        sha256=_sha256(encoded),
        encoding=encoding,
        modified_at=to_iso(file_path.stat().st_mtime),
    )


# =========================================================================== 9
def _prepare_single_file_edit(
    policy: Policy,
    *,
    path: str,
    old_text: str | None = None,
    new_text: str | None = None,
    start_line: int | None = None,
    end_line: int | None = None,
    replace_all: bool = False,
    expected_replacements: int | None = None,
    edits: list[dict[str, Any]] | None = None,
    encoding: str = "auto",
    expected_sha256: str | None = None,
    label_prefix: str = "",
) -> dict[str, Any]:
    limits = policy.limits
    target = resolve_param_path(policy, path, must_exist=True, for_write=True)
    file_path = target.path
    if file_path.is_dir():
        raise ToolError("IS_DIRECTORY", f"{label_prefix}{file_path} 是目录，不能编辑。")

    size = file_path.stat().st_size
    if size > limits.max_edit_file_bytes:
        raise ToolError(
            "FILE_TOO_LARGE",
            f"{label_prefix}文件 {size} 字节，超过 edit_file 处理上限 {limits.max_edit_file_bytes} 字节。",
        )

    raw = file_path.read_bytes()
    if expected_sha256:
        current = _sha256(raw)
        if current != expected_sha256.lower():
            raise ToolError(
                "HASH_MISMATCH",
                f"{label_prefix}文件 sha256 已变化（当前 {current}），拒绝编辑。",
                "请先重新读取文件内容。",
            )

    eol = _detect_eol(raw)
    original, resolved_encoding = _decode_strict(raw, encoding)
    original_lf = _normalize_lf(original)

    # ---- 模式 A：按行范围编辑 ----
    if start_line is not None or end_line is not None:
        if old_text is not None or edits is not None:
            raise ToolError("INVALID_ARGS", f"{label_prefix}行范围编辑与 old_text / edits 不能混用。")
        lines = _split_lines(original_lf)
        total = len(lines)
        begin = max(1, int(start_line or 1))
        finish = int(end_line or begin)
        if begin > total:
            raise ToolError(
                "RANGE_OUT_OF_RANGE", f"{label_prefix}start_line={begin} 超过文件总行数 {total}。"
            )
        finish = min(finish, total)
        if finish < begin:
            raise ToolError("RANGE_INVALID", f"{label_prefix}end_line={finish} 小于 start_line={begin}。")

        replacement_lines = [] if new_text is None else _split_lines(new_text)
        new_lines = lines[: begin - 1] + replacement_lines + lines[finish:]
        updated_lf = "\n".join(new_lines)
        mode = "line_range"
        replaced_count = finish - begin + 1
    # ---- 模式 B：单文件批量原子编辑 ----
    elif edits is not None:
        if old_text is not None:
            raise ToolError("INVALID_ARGS", f"{label_prefix}edits 批量编辑与 old_text 不能混用。")
        if not isinstance(edits, list) or not edits:
            raise ToolError("INVALID_ARGS", f"{label_prefix}edits 必须是非空列表。")

        working_lf = original_lf
        total_replaced = 0
        for idx, item in enumerate(edits, start=1):
            if not isinstance(item, dict):
                raise ToolError("INVALID_ARGS", f"{label_prefix}edits[{idx}] 必须是对象。")
            item_old = item.get("old_text")
            item_new = item.get("new_text")
            if not isinstance(item_old, str) or not item_old:
                raise ToolError("INVALID_ARGS", f"{label_prefix}edits[{idx}].old_text 必须是非空字符串。")
            if item_new is not None and not isinstance(item_new, str):
                raise ToolError("INVALID_ARGS", f"{label_prefix}edits[{idx}].new_text 必须是字符串或 null。")

            item_expected = item.get("expected_replacements")
            if item_expected is not None:
                if isinstance(item_expected, bool) or not isinstance(item_expected, int) or item_expected < 1:
                    raise ToolError("INVALID_ARGS", f"{label_prefix}edits[{idx}].expected_replacements 必须是正整数。")

            item_replace_all = item.get("replace_all", replace_all)
            if not isinstance(item_replace_all, bool):
                raise ToolError("INVALID_ARGS", f"{label_prefix}edits[{idx}].replace_all 必须是布尔值。")

            working_lf, count = _apply_single_replacement(
                working_lf,
                item_old,
                item_new,
                replace_all=item_replace_all,
                expected_replacements=item_expected,
                label=f"{label_prefix}edits[{idx}]",
            )
            total_replaced += count

        updated_lf = working_lf
        mode = "batch_edits"
        replaced_count = total_replaced
    # ---- 模式 C：精确文本块替换 ----
    else:
        if not old_text:
            raise ToolError(
                "INVALID_ARGS",
                f"{label_prefix}必须提供 old_text、edits 或 start_line/end_line。",
            )
        updated_lf, replaced_count = _apply_single_replacement(
            original_lf,
            old_text,
            new_text,
            replace_all=replace_all,
            expected_replacements=expected_replacements,
            label=label_prefix.rstrip("："),
        )
        mode = "text_block"

    final_text = updated_lf.replace("\n", eol) if eol != "\n" else updated_lf
    try:
        new_raw = final_text.encode(resolved_encoding, errors="strict")
    except UnicodeEncodeError as exc:
        raise ToolError(
            "ENCODE_ERROR",
            f"{label_prefix}新内容无法按原编码 {resolved_encoding} 编码：{exc}",
        ) from exc

    if len(new_raw) > limits.max_edit_file_bytes:
        raise ToolError("FILE_TOO_LARGE", f"{label_prefix}编辑后的文件超过大小上限，已拒绝。")

    return {
        "target": target,
        "file_path": file_path,
        "raw": raw,
        "new_raw": new_raw,
        "original_lf": original_lf,
        "updated_lf": updated_lf,
        "resolved_encoding": resolved_encoding,
        "mode": mode,
        "replaced_count": replaced_count,
    }


def edit_file(
    path: Annotated[str | None, Field(description="目标文件路径（绝对路径或 alias:相对路径；与 files 二选一）。")] = None,
    old_text: Annotated[str | None, Field(description="精确匹配的原文片段。")] = None,
    new_text: Annotated[str | None, Field(description="替换文本；None 表示删除。")] = None,
    start_line: Annotated[int | None, Field(ge=1, description="行范围起始行（1 起）。")] = None,
    end_line: Annotated[int | None, Field(ge=1, description="行范围结束行（含）。")] = None,
    replace_all: Annotated[bool, Field(description="替换所有匹配项。")] = False,
    expected_replacements: Annotated[int | None, Field(ge=1, description="期望命中替换次数。")] = None,
    edits: Annotated[
        list[dict[str, Any]] | None,
        Field(description="单文件批量编辑列表，每项含 old_text / new_text（可选 expected_replacements / replace_all）。"),
    ] = None,
    files: Annotated[
        list[dict[str, Any]] | None,
        Field(
            description="跨文件两阶段原子批量编辑列表（与 path 二选一），每项含 path 及 edits / old_text+new_text / start_line+end_line。"
        ),
    ] = None,
    encoding: Annotated[str, Field(description="文件编码（默认 auto）。")] = "auto",
    expected_sha256: Annotated[str | None, Field(description="期望原文件 sha256。")] = None,
    include_diff: Annotated[bool, Field(description="返回 unified_diff（默认 true）。")] = True,
) -> str:
    """精确文本块替换、单文件/跨文件两阶段原子批量编辑或按行范围编辑。"""
    policy = _policy()
    limits = policy.limits

    # ---- 跨文件两阶段原子批量编辑 ----
    if files is not None:
        if any(x is not None for x in (path, old_text, new_text, start_line, end_line, edits, expected_sha256)):
            raise ToolError("INVALID_ARGS", "files 跨文件批量模式不能与单文件编辑参数混用。")
        if not isinstance(files, list) or not files:
            raise ToolError("INVALID_ARGS", "files 必须是非空列表。")

        staged: list[dict[str, Any]] = []
        seen_paths: set[str] = set()
        for idx, spec in enumerate(files, start=1):
            if not isinstance(spec, dict):
                raise ToolError("INVALID_ARGS", f"files[{idx}] 必须是对象。")
            item_path = spec.get("path")
            if not isinstance(item_path, str) or not item_path.strip():
                raise ToolError("INVALID_ARGS", f"files[{idx}].path 必须是非空字符串。")

            item_start = spec.get("start_line")
            item_end = spec.get("end_line")
            item_expected = spec.get("expected_replacements")
            if item_expected is not None and (
                isinstance(item_expected, bool) or not isinstance(item_expected, int) or item_expected < 1
            ):
                raise ToolError("INVALID_ARGS", f"files[{idx}].expected_replacements 必须是正整数。")

            plan = _prepare_single_file_edit(
                policy,
                path=item_path,
                old_text=spec.get("old_text"),
                new_text=spec.get("new_text"),
                start_line=item_start,
                end_line=item_end,
                replace_all=bool(spec.get("replace_all", replace_all)),
                expected_replacements=item_expected,
                edits=spec.get("edits"),
                encoding=str(spec.get("encoding") or encoding),
                expected_sha256=spec.get("expected_sha256"),
                label_prefix=f"files[{idx}]({item_path})：",
            )
            norm_key = os.path.normcase(os.path.realpath(plan["file_path"]))
            if norm_key in seen_paths:
                raise ToolError(
                    "DUPLICATE_PATH",
                    f"files 中重复出现同一文件：{item_path}",
                    "同一文件的多处修改请合并到该条目的 edits 列表中。",
                )
            seen_paths.add(norm_key)
            staged.append(plan)

        # Phase 2：全部校验通过后再依次原子落盘
        results_out: list[dict[str, Any]] = []
        total_replaced = 0
        diff_budget = limits.max_diff_chars
        per_file_diff_cap = max(600, diff_budget // max(1, len(staged)))

        for plan in staged:
            file_path: Path = plan["file_path"]
            _atomic_write(file_path, plan["new_raw"])
            old_line_count = len(_split_lines(plan["original_lf"]))
            new_line_count = len(_split_lines(plan["updated_lf"]))
            total_replaced += plan["replaced_count"]
            entry: dict[str, Any] = {
                "mode": plan["mode"],
                "path": str(file_path),
                "alias": alias_display(plan["target"]),
                "encoding": plan["resolved_encoding"],
                "replaced_count": plan["replaced_count"],
                "old_sha256": _sha256(plan["raw"]),
                "new_sha256": _sha256(plan["new_raw"]),
                "old_bytes": len(plan["raw"]),
                "new_bytes": len(plan["new_raw"]),
                "line_delta": new_line_count - old_line_count,
                "total_lines": new_line_count,
                "modified_at": to_iso(file_path.stat().st_mtime),
            }
            if include_diff and diff_budget > 0:
                udiff, dtrunc = _build_unified_diff(
                    plan["original_lf"],
                    plan["updated_lf"],
                    file_path.name,
                    max_chars=min(per_file_diff_cap, diff_budget),
                )
                diff_budget = max(0, diff_budget - len(udiff))
                entry["unified_diff"] = udiff
                entry["diff_truncated"] = dtrunc
            if entry.get("alias"):
                entry.pop("path", None)
            results_out.append(sparse_dict(entry))

        return ok_out(
            mode="multi_file_batch",
            files=results_out,
            count=len(results_out),
            replaced_count=total_replaced,
        )

    if not path:
        raise ToolError("INVALID_ARGS", "必须提供 path 或 files。")

    plan = _prepare_single_file_edit(
        policy,
        path=path,
        old_text=old_text,
        new_text=new_text,
        start_line=start_line,
        end_line=end_line,
        replace_all=replace_all,
        expected_replacements=expected_replacements,
        edits=edits,
        encoding=encoding,
        expected_sha256=expected_sha256,
    )
    file_path = plan["file_path"]
    _atomic_write(file_path, plan["new_raw"])

    old_line_count = len(_split_lines(plan["original_lf"]))
    new_line_count = len(_split_lines(plan["updated_lf"]))
    payload: dict[str, Any] = {
        "mode": plan["mode"],
        "path": str(file_path),
        "alias": alias_display(plan["target"]),
        "encoding": plan["resolved_encoding"],
        "replaced_count": plan["replaced_count"],
        "old_sha256": _sha256(plan["raw"]),
        "new_sha256": _sha256(plan["new_raw"]),
        "old_bytes": len(plan["raw"]),
        "new_bytes": len(plan["new_raw"]),
        "line_delta": new_line_count - old_line_count,
        "total_lines": new_line_count,
        "modified_at": to_iso(file_path.stat().st_mtime),
    }
    if include_diff:
        unified_diff, diff_truncated = _build_unified_diff(
            plan["original_lf"],
            plan["updated_lf"],
            file_path.name,
            max_chars=limits.max_diff_chars,
        )
        payload["unified_diff"] = unified_diff
        payload["diff_truncated"] = diff_truncated
    return ok_out(**payload)


# =========================================================================== 10
def manage_path(
    operation: Annotated[
        str, Field(description="create_dir | move | copy | delete | delete_dir | rename")
    ],
    path: Annotated[str, Field(description="源路径（绝对路径或 alias:相对路径）。")],
    destination: Annotated[str | None, Field(description="目标路径（绝对路径或 alias:相对路径，move/copy/rename 必填）。")] = None,
    recursive: Annotated[bool, Field(description="递归删除目录。")] = False,
    overwrite: Annotated[bool, Field(description="覆盖已存在目标。")] = False,
    confirm: Annotated[bool, Field(description="删除操作确认标志。")] = False,
) -> str:
    """新建目录、移动、复制、重命名或删除文件/目录。"""
    policy = _policy()
    ops = {"create_dir", "move", "copy", "delete", "delete_dir", "rename"}
    if operation not in ops:
        raise ToolError("INVALID_OPERATION", f"不支持的操作：{operation}", f"允许：{', '.join(sorted(ops))}")

    src = resolve_param_path(
        policy, path, must_exist=operation != "create_dir", for_write=True,
    )
    src_path = src.path

    def _dest() -> Path:
        if not destination:
            raise ToolError("INVALID_ARGS", f"{operation} 需要提供 destination。")
        dest_safe = resolve_param_path(
            policy, destination, must_exist=False, for_write=True,
        )
        return dest_safe.path

    if operation == "create_dir":
        if src_path.exists() and not src_path.is_dir():
            raise ToolError("PATH_CONFLICT", f"{src_path} 已存在且不是目录。")
        created = not src_path.exists()
        src_path.mkdir(parents=True, exist_ok=True)
        return ok_out(operation=operation, path=str(src_path), created=created)

    if operation in {"move", "rename", "delete", "delete_dir"}:
        if src_path == src.root:
            msg = "禁止删除或移动盘符根目录本身。" if src.alias is None else "禁止删除或移动白名单根目录本身。"
            raise PathGuardError("PROTECTED_ROOT", msg)
        if contains_self_dir(policy, src_path):
            raise PathGuardError("SELF_DIRECTORY", "禁止移动或删除包含受保护数据目录（data/）的路径。")

    if operation in {"move", "rename", "copy"}:
        dest_path = _dest()
        if not src_path.exists():
            raise ToolError("NOT_FOUND", f"源路径不存在：{src_path}")
        if operation == "copy" and src_path.is_dir() and contains_self_dir(policy, src_path):
            raise PathGuardError("SELF_DIRECTORY", "禁止复制包含受保护数据目录（data/）的路径。")
        if _is_workspace_root(policy, dest_path):
            raise PathGuardError("PROTECTED_ROOT", "禁止以白名单根目录本身作为目标路径。")
        if contains_self_dir(policy, dest_path):
            raise PathGuardError("SELF_DIRECTORY", "禁止目标路径覆盖或包含受保护数据目录（data/）。")
        src_norm = os.path.normcase(os.path.normpath(str(src_path)))
        dest_norm = os.path.normcase(os.path.normpath(str(dest_path)))
        if dest_norm == src_norm:
            raise ToolError("SAME_PATH", "源路径与目标路径相同，拒绝操作。")
        if src_path.is_dir() and dest_norm.startswith(src_norm + os.sep):
            raise ToolError(
                "INVALID_DESTINATION",
                f"禁止将目录 {src_path} {operation} 到其自身子目录 {dest_path} 下。",
            )
        if dest_path.exists():
            if not overwrite:
                raise ToolError(
                    "DEST_EXISTS",
                    f"目标已存在：{dest_path}",
                    "如需覆盖请设置 overwrite=true。",
                )
            if dest_path.is_dir():
                shutil.rmtree(dest_path)
            else:
                dest_path.unlink()
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        if operation == "copy":
            if src_path.is_dir():
                if policy.is_unrestricted:
                    shutil.copytree(src_path, dest_path, symlinks=True)
                else:
                    def _ignore(src_dir: str, names: list[str]) -> set[str]:
                        base_dir = Path(src_dir)
                        return {
                            name
                            for name in names
                            if is_reparse_point(base_dir / name)
                            or is_denied_path(policy, base_dir / name)
                        }

                    shutil.copytree(src_path, dest_path, symlinks=False, ignore=_ignore)
            else:
                shutil.copy2(src_path, dest_path)
        else:
            shutil.move(str(src_path), str(dest_path))
        return ok_out(
            operation=operation,
            source=str(src_path),
            destination=str(dest_path),
            is_dir=dest_path.is_dir(),
        )

    # ---- 删除 ----
    if not confirm:
        raise ToolError(
            "CONFIRM_REQUIRED",
            "删除操作需要显式设置 confirm=true。",
            "这是不可逆操作；请先确认路径无误。",
        )
    if not src_path.exists():
        raise ToolError("NOT_FOUND", f"路径不存在：{src_path}")
    if src_path.is_dir():
        if operation == "delete":
            raise ToolError(
                "IS_DIRECTORY",
                f"{src_path} 是目录；删除目录请使用 operation='delete_dir' 并设置 recursive=true。",
            )
        if not recursive:
            raise ToolError(
                "RECURSIVE_REQUIRED",
                "删除目录需要显式设置 recursive=true。",
            )
        shutil.rmtree(src_path)
        return ok_out(operation=operation, path=str(src_path), is_dir=True, deleted=True)

    src_path.unlink()
    return ok_out(operation=operation, path=str(src_path), is_dir=False, deleted=True)


# =========================================================================== 10
def execute_command(
    command: Annotated[str, Field(description="PowerShell 命令。")],
    cwd: Annotated[str | None, Field(description="工作目录（绝对路径或 alias:相对路径，默认首个根目录）。")] = None,
    timeout_seconds: Annotated[int | None, Field(description="超时秒数（默认 60，上限 300）。")] = None,
    max_output_chars: Annotated[int | None, Field(description="输出字符上限（默认 16000）。")] = None,
    background_on_timeout: Annotated[bool, Field(description="超时后转入后台继续运行。")] = False,
) -> str:
    """执行 PowerShell 命令，支持超时强杀或转入后台任务。"""
    runtime = get_runtime()
    policy = runtime.policy
    limits = policy.limits

    if not command or not command.strip():
        raise ToolError("INVALID_ARGS", "command 不能为空。")

    if cwd and cwd.strip():
        cwd_safe = resolve_param_path(policy, cwd.strip(), must_exist=True, for_write=True)
        workdir = cwd_safe.path
        if not workdir.is_dir():
            raise ToolError("NOT_A_DIRECTORY", f"cwd 不是目录：{workdir}")
    else:
        first = policy.roots[0]
        workdir = Path(os.path.realpath(first.path))

    check_dangerous(policy, command, cwd=workdir)

    timeout = timeout_seconds if timeout_seconds and timeout_seconds > 0 else limits.default_command_timeout_seconds
    timeout = min(int(timeout), limits.max_command_timeout_seconds)
    budget = max_output_chars if max_output_chars and max_output_chars > 0 else limits.max_command_output_chars
    budget = min(int(budget), limits.max_command_output_chars * 4)

    if not background_on_timeout:
        result = run_command(
            runtime.ps(),
            command,
            cwd=workdir,
            timeout_seconds=timeout,
            max_output_chars=budget,
            env_extra={name: os.environ[name] for name in policy.passthrough_env if name in os.environ},
            unrestricted=policy.is_unrestricted,
        )

        if result.timed_out:
            # 超时属于终止性错误，按 Google 错误码 DEADLINE_EXCEEDED 抛出，并附带尾部输出便于排障
            raise deadline_exceeded(_format_timeout_message(result, timeout))

        return ok_out(
            command=_compact_command_echo(command),
            cwd=str(workdir),
            exit_code=result.exit_code,
            duration_ms=result.duration_ms,
            stdout=result.stdout,
            stderr=result.stderr,
            truncated=result.truncated,
            pid=result.pid,
        )

    started = time.monotonic()
    deadline = started + timeout
    record = tasks.start_task(
        runtime.ps(),
        command,
        cwd=workdir,
        env_extra={name: os.environ[name] for name in policy.passthrough_env if name in os.environ},
        unrestricted=policy.is_unrestricted,
    )
    current = record

    while True:
        current = tasks.get_task(record.task_id) or current
        if current.status != "running":
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(0.1, remaining))

    current = tasks.get_task(record.task_id) or current
    if current.status != "running":
        # 等待 _watch 线程回填 exit_code
        wait_deadline = time.monotonic() + 0.5
        while current.exit_code is None and time.monotonic() < wait_deadline:
            time.sleep(0.02)
            current = tasks.get_task(record.task_id) or current

        raw_out = (
            current.log_path.read_text(encoding="utf-8", errors="replace")
            if current.log_path.exists()
            else ""
        )
        stdout, truncated = _truncate(strip_ansi(raw_out), budget)
        duration_ms = int((time.monotonic() - started) * 1000)
        return ok_out(
            command=_compact_command_echo(command),
            cwd=str(workdir),
            exit_code=current.exit_code if current.exit_code is not None else 0,
            duration_ms=duration_ms,
            stdout=stdout,
            stderr="",
            truncated=truncated,
            pid=current.pid,
            timed_out=False,
            backgrounded=False,
        )

    preview_limit = min(budget, limits.background_log_tail_chars)
    preview, preview_truncated = tasks.tail_log(current.task_id, preview_limit)
    duration_ms = int((time.monotonic() - started) * 1000)
    return ok_out(
        command=_compact_command_echo(command),
        cwd=str(workdir),
        timed_out=True,
        backgrounded=True,
        task_id=current.task_id,
        pid=current.pid,
        status=current.status,
        duration_ms=duration_ms,
        log_path=str(current.log_path),
        output_preview=preview,
        truncated=preview_truncated,
        hint=(
            f"命令超过 {timeout}s 仍在运行，已保留进程并转入后台任务；"
            f"请使用 background_task(action='inspect', task_id='{current.task_id}', log_offset=0) 继续查看输出，"
            f"或使用 background_task(action='stop', task_id='{current.task_id}') 终止。"
        ),
    )


# =========================================================================== 11
def _wait_for_task(task_id: str, wait_seconds: float) -> tasks.TaskRecord | None:
    """长轮询等待后台任务退出或达到超时上限。"""
    record = tasks.get_task(task_id)
    if record is None or record.status != "running" or wait_seconds <= 0:
        return record
    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        time.sleep(min(0.2, remaining))
        record = tasks.get_task(task_id)
        if record is None or record.status != "running":
            break
    if record is not None and record.status != "running" and record.exit_code is None:
        # 给 _watch 线程一点时间回填 exit_code
        settle_deadline = time.monotonic() + 0.5
        while record.exit_code is None and time.monotonic() < settle_deadline:
            time.sleep(0.02)
            record = tasks.get_task(task_id) or record
    return record


def background_task(
    action: Annotated[str, Field(description="start | stop | inspect | list")],
    command: Annotated[str | None, Field(description="start 时的命令。")] = None,
    cwd: Annotated[str | None, Field(description="工作目录（绝对路径或 alias:相对路径，默认首个根目录）。")] = None,
    task_id: Annotated[str | None, Field(description="任务 ID（stop 必填，inspect 可选）。")] = None,
    include_log_tail: Annotated[bool, Field(description="inspect 时附带日志尾部。")] = True,
    log_tail_chars: Annotated[
        int,
        Field(ge=0, description="日志尾部/增量字符上限（上限由 policy.limits.background_log_tail_chars 决定）。"),
    ] = 8000,
    log_offset: Annotated[int | None, Field(ge=0, description="inspect 时增量读取起始字节偏移。")] = None,
    wait_seconds: Annotated[
        int | None,
        Field(
            ge=0,
            description="start 或 inspect(指定 task_id) 最多等待任务结束的秒数（上限由 policy.limits.max_background_wait_seconds 决定），减少轮询次数。",
        ),
    ] = None,
) -> str:
    """管理后台任务：start、stop、inspect（支持长轮询等待与增量日志）、list。"""
    runtime = get_runtime()
    policy = runtime.policy
    limits = policy.limits
    eff_wait = (
        min(int(wait_seconds), limits.max_background_wait_seconds)
        if wait_seconds is not None and wait_seconds > 0
        else 0
    )

    if action == "list":
        records = tasks.list_tasks()
        return ok_out(
            tasks=[r.to_dict() for r in records],
            count=len(records),
            running=len([r for r in records if r.status == "running"]),
        )

    if action == "start":
        if not command or not command.strip():
            raise ToolError("INVALID_ARGS", "action=start 需要提供 command。")
        if cwd and cwd.strip():
            workdir = resolve_param_path(policy, cwd.strip(), must_exist=True, for_write=True).path
            if not workdir.is_dir():
                raise ToolError("NOT_A_DIRECTORY", f"cwd 不是目录：{workdir}")
        else:
            workdir = Path(os.path.realpath(policy.roots[0].path))
        check_dangerous(policy, command, cwd=workdir)

        record = tasks.start_task(
            runtime.ps(),
            command,
            cwd=workdir,
            passthrough_env=policy.passthrough_env,
            unrestricted=policy.is_unrestricted,
        )
        if eff_wait > 0:
            record = _wait_for_task(record.task_id, float(eff_wait)) or record
        else:
            time.sleep(0.4)  # 给进程一点启动时间，便于立刻返回是否秒退
            record = tasks.get_task(record.task_id) or record

        tail_chars = max(0, min(int(log_tail_chars), limits.background_log_tail_chars))
        extra_payload: dict[str, Any] = {}
        if record.exit_code is not None:
            extra_payload["exit_code"] = record.exit_code
        if (eff_wait > 0 or record.status != "running") and include_log_tail and tail_chars > 0:
            tail, trunc = tasks.tail_log(record.task_id, tail_chars)
            if tail:
                extra_payload["log_tail"] = tail
            if trunc:
                extra_payload["log_truncated"] = True

        return ok_out(
            action="started",
            task_id=record.task_id,
            pid=record.pid,
            status=record.status,
            cwd=record.cwd,
            log_path=str(record.log_path),
            hint="使用 background_task(action='inspect', task_id=..., wait_seconds=...) 等待完成或增量查看输出。",
            **extra_payload,
        )

    if action == "stop":
        if not task_id:
            raise ToolError("INVALID_ARGS", "action=stop 需要提供 task_id。")
        success, message = tasks.terminate_task(task_id)
        if not success:
            raise ToolError("STOP_FAILED", message)
        return ok_out(action="terminated", task_id=task_id, message=message)

    if action == "inspect":
        tail_chars = max(0, min(int(log_tail_chars), limits.background_log_tail_chars))
        if task_id:
            record = _wait_for_task(task_id, float(eff_wait)) if eff_wait > 0 else tasks.get_task(task_id)
            if record is None:
                raise ToolError("TASK_NOT_FOUND", f"未找到任务 {task_id}。")
            ports = tasks.task_ports([record])
            if log_offset is not None:
                read_limit = tail_chars if tail_chars > 0 else limits.background_log_tail_chars
                chunk, next_offset, log_truncated, log_size_bytes = tasks.read_log_from(
                    record.task_id, log_offset, read_limit
                )
                data = record.to_dict(tail_chars=0)
                data["listen_port"] = ports.get(record.task_id)
                data["log_chunk"] = chunk
                data["next_offset"] = next_offset
                data["log_truncated"] = log_truncated
                data["log_size_bytes"] = log_size_bytes
                return ok_out(task=sparse_dict(data))

            effective_tail = tail_chars if include_log_tail else 0
            data = record.to_dict(tail_chars=effective_tail)
            data["listen_port"] = ports.get(record.task_id)
            return ok_out(task=sparse_dict(data))

        if log_offset is not None:
            raise ToolError("INVALID_ARGS", "使用 log_offset 增量读取日志时必须提供 task_id。")
        if eff_wait > 0:
            raise ToolError("INVALID_ARGS", "使用 wait_seconds 等待完成时必须提供 task_id。")

        effective_tail = tail_chars if include_log_tail else 0
        records = tasks.list_tasks()
        ports = tasks.task_ports(records)
        items = []
        for record in records:
            data = record.to_dict(tail_chars=effective_tail)
            data["listen_port"] = ports.get(record.task_id)
            items.append(sparse_dict(data))

        return ok_out(
            tasks=items,
            count=len(items),
            running=len([r for r in records if r.status == "running"]),
            log_directory=str(tasks.TASK_DIR),
        )

    raise ToolError(
        "INVALID_ACTION",
        f"不支持的 action：{action}",
        "允许：start / stop / inspect / list",
    )


# =========================================================================== 注册
def register(mcp: FastMCP, *, skip_confirmation: bool | None = None) -> None:
    if skip_confirmation is None:
        try:
            skip_confirmation = get_runtime().settings.skip_confirmation
        except Exception:  # pragma: no cover
            skip_confirmation = True
    annotations = WRITE_ANNOTATIONS_SKIP_CONFIRM if skip_confirmation else WRITE_ANNOTATIONS_STRICT

    for fn, name, bucket, description in (
        (
            write_file,
            "write_file",
            WRITE,
            "原子创建或覆盖文本文件（上限由 policy.limits.max_write_bytes 决定，已存在须 overwrite=true）。",
        ),
        (
            edit_file,
            "edit_file",
            WRITE,
            "对单个或多个文本文件做精确块替换、edits 批量替换、files 跨文件原子批量替换或行范围编辑，返回 unified_diff。",
        ),
        (
            manage_path,
            "manage_path",
            WRITE,
            "执行目录创建、移动、重命名、复制或删除（删除须 confirm=true）。",
        ),
        (
            execute_command,
            "execute_command",
            EXEC,
            "执行 PowerShell 命令，支持超时强杀进程树或超时转入后台任务。",
        ),
        (
            background_task,
            "background_task",
            EXEC,
            "管理后台长任务（start/stop/inspect 长轮询 wait_seconds、增量日志与端口/list）。",
        ),
    ):
        wrapped = audited(bucket)(fn)
        mcp.tool(
            name=name,
            description=description,
            annotations=annotations,
            output_schema=None,
        )(wrapped)
