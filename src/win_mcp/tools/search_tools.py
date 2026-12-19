"""搜索类工具：search_files 与 search_content。"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import fnmatch
import json
import math
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path, PurePosixPath
from typing import Annotated, Any

from pydantic import Field

from ..guards.command_guard import (
    CREATE_NEW_PROCESS_GROUP,
    CREATE_NO_WINDOW,
    _kill_process_tree,
    clean_env,
    run_argv,
)
from ..guards.path_guard import (
    is_denied_path,
    is_probably_binary,
    is_reparse_point,
)
from ..guards.policy import Limits, Policy
from ..helpers import alias_display, resolve_param_path, to_iso
from ..runtime import ToolError, get_runtime, ok_out

SKIP_DIR_NAMES = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", ".idea", ".vscode",
    "dist", "build", ".next", ".pytest_cache", ".ruff_cache", ".mypy_cache",
    "target", "obj", ".gradle", ".tox",
}

_MAX_REGEX_LEN = 200


def _policy() -> Policy:
    return get_runtime().policy


def _is_sensitive_name(name: str, policy: Policy) -> bool:
    if policy.is_unrestricted:
        return False
    lowered = name.lower()
    if lowered in policy.deny_segments:
        return True
    return any(fnmatch.fnmatchcase(lowered, pattern) for pattern in policy.deny_globs)


def _effective_skip_dirs(policy: Policy) -> set[str]:
    return SKIP_DIR_NAMES | set(policy.extra_skip_dirs)


def _normalize_exclude_globs(exclude_globs: list[str] | None) -> tuple[str, ...]:
    if not exclude_globs:
        return ()
    out: list[str] = []
    for raw in exclude_globs:
        cleaned = str(raw).strip().replace("\\", "/").lstrip("!")
        if cleaned:
            out.append(cleaned)
    return tuple(out)


def _matches_any_exclude(rel_posix: str, exclude_globs: tuple[str, ...]) -> bool:
    if not exclude_globs:
        return False
    low = rel_posix.lower()
    posix_obj = PurePosixPath(low)
    for pat in exclude_globs:
        pat_low = pat.lower()
        trimmed = pat_low.rstrip("/")
        if fnmatch.fnmatchcase(low, pat_low) or posix_obj.match(pat_low):
            return True
        if trimmed and (low == trimmed or low.startswith(trimmed + "/") or f"/{trimmed}/" in f"/{low}"):
            return True
    return False


def _rg_search_files(
    rg_bin: str,
    base_path: Path,
    raw_pattern: str,
    *,
    recursive: bool,
    glob_only: bool,
    exclude_globs: tuple[str, ...],
    policy: Policy,
    limits: Limits,
) -> tuple[list[Path], int] | None:
    pat_posix = raw_pattern.replace("\\", "/")
    if pat_posix.startswith("!"):
        return None

    has_wildcards = any(ch in pat_posix for ch in "*?[")
    if glob_only and has_wildcards:
        primary_glob = pat_posix
    elif not has_wildcards:
        primary_glob = f"*{pat_posix}*"
    else:
        primary_glob = pat_posix

    skip_dirs = _effective_skip_dirs(policy)

    def _run_once(glob_expr: str) -> tuple[list[Path], int] | None:
        argv = [rg_bin, "--files", "--no-follow", "--no-ignore", "--hidden", "--color", "never"]
        if not recursive and "**" not in raw_pattern:
            argv += ["--max-depth", "1"]
        argv += ["--iglob", glob_expr]
        excluded_dirs = skip_dirs if policy.is_unrestricted else (skip_dirs | set(policy.deny_segments))
        for d in sorted(excluded_dirs):
            argv += ["--glob", f"!{d}/"]
        for ex in exclude_globs:
            argv += ["--glob", f"!{ex}"]
        argv.append(str(base_path))

        res = run_argv(
            argv,
            cwd=base_path,
            timeout_seconds=max(1, int(math.ceil(limits.search_timeout_seconds))),
            max_output_chars=max(256_000, limits.max_search_files * 160),
        )
        if res.timed_out or res.truncated or res.exit_code not in (0, 1):
            return None

        matched: list[Path] = []
        skipped = 0
        for line in res.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            cand = Path(line)
            fpath = cand if cand.is_absolute() else (base_path / cand)
            try:
                rel_parts = fpath.relative_to(base_path).parts[:-1]
            except ValueError:
                rel_parts = ()
            if any(part.lower() in skip_dirs for part in rel_parts):
                continue
            if exclude_globs and _matches_any_exclude(_rel_from_base(fpath, base_path), exclude_globs):
                continue
            if not policy.is_unrestricted and (is_reparse_point(fpath) or is_denied_path(policy, fpath)):
                skipped += 1
                continue
            matched.append(fpath)
            if len(matched) >= limits.max_search_files:
                break
        return matched, skipped

    first = _run_once(primary_glob)
    if first is None:
        return None
    matched, skipped = first
    if not matched and has_wildcards:
        needle = pat_posix.strip("*")
        if needle and needle != pat_posix:
            secondary = _run_once(f"*{needle}*")
            if secondary is not None:
                return secondary[0], skipped + secondary[1]
    return matched, skipped


def search_files(
    pattern: Annotated[str, Field(description="文件名子串或 glob（如 *.py、**/test_*.py）。")],
    path: Annotated[str, Field(description="搜索目录（绝对路径或 alias:相对路径）。")],
    recursive: Annotated[bool, Field(description="递归子目录。")] = True,
    glob_only: Annotated[bool, Field(description="按 glob 解析。")] = True,
    include_metadata: Annotated[bool, Field(description="附带大小与修改时间。")] = False,
    exclude_globs: Annotated[
        list[str] | None, Field(description="要排除的目录或文件 glob（如 ['assets/**', '_refs/**']）。")
    ] = None,
    max_results: Annotated[
        int, Field(ge=1, description="最多返回结果数（上限由 policy.limits.max_search_results 决定）。")
    ] = 100,
) -> str:
    """按文件名或 glob 模式查找文件（按修改时间倒序）。"""
    policy = _policy()
    limits = policy.limits
    base = resolve_param_path(policy, path, must_exist=True)
    if not pattern or not pattern.strip():
        raise ToolError("INVALID_ARGS", "pattern 不能为空。")

    raw_pattern = pattern.strip()
    max_results = max(1, min(int(max_results), limits.max_search_results))
    norm_excludes = _normalize_exclude_globs(exclude_globs)
    skip_dirs = _effective_skip_dirs(policy)

    matched: list[Path] = []
    skipped = 0
    engine = "python"

    rg_bin = shutil.which("rg")
    if rg_bin and not base.path.is_file():
        rg_res = _rg_search_files(
            rg_bin,
            base.path,
            raw_pattern,
            recursive=recursive,
            glob_only=glob_only,
            exclude_globs=norm_excludes,
            policy=policy,
            limits=limits,
        )
        if rg_res is not None:
            matched, skipped = rg_res
            engine = "rg"

    if engine == "python":
        candidate_files: list[Path] = []
        if base.path.is_file():
            if not policy.is_unrestricted and (is_reparse_point(base.path) or is_denied_path(policy, base.path)):
                skipped += 1
            else:
                candidate_files = [base.path]
        elif recursive or "**" in raw_pattern:
            for root_dir, dir_names, file_names in os.walk(base.path, followlinks=policy.is_unrestricted):
                kept_dirs: list[str] = []
                for d in dir_names:
                    if d.lower() in skip_dirs or (not policy.is_unrestricted and d.lower() in policy.deny_segments):
                        skipped += 1
                        continue
                    d_path = Path(root_dir) / d
                    if norm_excludes and _matches_any_exclude(_rel_from_base(d_path, base.path), norm_excludes):
                        continue
                    if not policy.is_unrestricted and (is_reparse_point(d_path) or is_denied_path(policy, d_path)):
                        skipped += 1
                        continue
                    kept_dirs.append(d)
                dir_names[:] = kept_dirs
                for fname in file_names:
                    fpath = Path(root_dir) / fname
                    if norm_excludes and _matches_any_exclude(_rel_from_base(fpath, base.path), norm_excludes):
                        continue
                    if not policy.is_unrestricted and (is_reparse_point(fpath) or is_denied_path(policy, fpath)):
                        skipped += 1
                        continue
                    candidate_files.append(fpath)
                    if len(candidate_files) >= limits.max_search_files:
                        break
                if len(candidate_files) >= limits.max_search_files:
                    break
        else:
            try:
                with os.scandir(base.path) as it:
                    for entry in it:
                        try:
                            if not policy.is_unrestricted and entry.is_symlink():
                                skipped += 1
                                continue
                            if not entry.is_file(follow_symlinks=policy.is_unrestricted):
                                continue
                        except OSError:
                            continue
                        fpath = Path(entry.path)
                        if norm_excludes and _matches_any_exclude(_rel_from_base(fpath, base.path), norm_excludes):
                            continue
                        if not policy.is_unrestricted and (is_reparse_point(fpath) or is_denied_path(policy, fpath)):
                            skipped += 1
                            continue
                        candidate_files.append(fpath)
                        if len(candidate_files) >= limits.max_search_files:
                            break
            except OSError:
                pass

        if base.path.is_file():
            matched = [p for p in candidate_files if raw_pattern.lower() in p.name.lower()]
        elif glob_only or any(ch in raw_pattern for ch in "*?["):
            pat_norm = raw_pattern.replace("\\", "/").lower()
            for fpath in candidate_files:
                rel_posix = os.path.relpath(fpath, base.path).replace("\\", "/").lower()
                if fnmatch.fnmatchcase(fpath.name.lower(), pat_norm) or PurePosixPath(rel_posix).match(pat_norm):
                    matched.append(fpath)
            if not matched:
                needle = raw_pattern.strip("*").lower()
                matched = [p for p in candidate_files if needle in p.name.lower()]
        else:
            needle = raw_pattern.lower()
            matched = [p for p in candidate_files if needle in p.name.lower()]

    # 先全局按 modified_at 倒序排序，再按 max_results 截断
    scored: list[tuple[float, int, Path]] = []
    for item in matched:
        try:
            stat_res = item.stat()
        except OSError:
            continue
        scored.append((stat_res.st_mtime, stat_res.st_size, item))

    scored.sort(key=lambda row: row[0], reverse=True)
    top = scored[:max_results]
    is_single_file = base.path.is_file()
    results: list[dict[str, Any]] = []
    for mtime, size_bytes, item in top:
        rel = item.name if is_single_file else os.path.relpath(item, base.path).replace("\\", "/")
        entry: dict[str, Any] = {"rel": rel}
        if include_metadata:
            entry["size_bytes"] = size_bytes
            entry["modified_at"] = to_iso(mtime)
        results.append(entry)

    return ok_out(
        pattern=pattern,
        base=str(base.path),
        alias=alias_display(base),
        engine=engine,
        matches=results,
        count=len(results),
        skipped_sensitive=skipped,
        truncated=len(scored) > len(results),
    )


_UNSAFE_REGEX_PATTERNS = (
    re.compile(r"\([^()]*[+*][^()]*\)[+*{]"),   # (a+)+ / (a*)* 型嵌套量词
    re.compile(r"(\[[^\]]*\][+*]){2,}"),        # [a-z]*[a-z]* 重复
    re.compile(r"(\.[+*]){3,}"),                 # .*.*.* 回溯爆炸
)


def _clip_line(text: str, limit: int = 300) -> str:
    cleaned = text.rstrip("\r\n")
    if len(cleaned) > limit:
        return cleaned[:limit] + "…"
    return cleaned


def _decode_rg_line(lines_obj: dict[str, Any]) -> str:
    if "text" in lines_obj:
        return str(lines_obj["text"])
    b64 = lines_obj.get("bytes")
    if isinstance(b64, str):
        raw = base64.b64decode(b64)
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return raw.decode("gb18030", errors="replace")
    return ""


def _rel_from_base(fpath: Path, base_path: Path) -> str:
    if base_path.is_file():
        return fpath.name
    return os.path.relpath(fpath, base_path).replace("\\", "/")


def _format_file_hits(
    file_lines: dict[int, str],
    match_nos: list[int],
    context_lines: int,
    *,
    clip_limit: int = 400,
) -> list[str]:
    if context_lines <= 0:
        return [f"{m}: {_clip_line(file_lines[m].strip(), clip_limit)}" for m in match_nos]

    match_set = set(match_nos)
    ranges: list[list[int]] = []
    for m in sorted(match_set):
        lo = max(1, m - context_lines)
        hi = m + context_lines
        if ranges and lo <= ranges[-1][1] + 1:
            ranges[-1][1] = max(ranges[-1][1], hi)
        else:
            ranges.append([lo, hi])

    out: list[str] = []
    for r_idx, (lo, hi) in enumerate(ranges):
        if r_idx > 0:
            out.append("--")
        for n in range(lo, hi + 1):
            if n not in file_lines:
                continue
            if n in match_set:
                out.append(f"{n}: {_clip_line(file_lines[n].strip(), clip_limit)}")
            else:
                out.append(f"{n}- {_clip_line(file_lines[n], clip_limit)}")
    return out


def _rg_search_files_only(
    rg_bin: str,
    base_path: Path,
    *,
    query: str,
    is_regex: bool,
    case_sensitive: bool,
    include_glob: str | None,
    exclude_globs: tuple[str, ...],
    max_results: int,
    policy: Policy,
    limits: Limits,
) -> dict[str, Any] | None:
    if include_glob and include_glob.strip().startswith("!"):
        return None

    skip_dirs = _effective_skip_dirs(policy)
    argv = [
        rg_bin,
        "-l",
        "--no-follow",
        "--no-ignore",
        "--color",
        "never",
        "--max-filesize",
        str(limits.max_read_bytes),
    ]
    argv.append("-s" if case_sensitive else "-i")
    if not is_regex:
        argv.append("-F")
    if include_glob:
        argv += ["--iglob", include_glob.replace("\\", "/")]
    if base_path.is_dir():
        excluded_dirs = skip_dirs if policy.is_unrestricted else (skip_dirs | set(policy.deny_segments))
        for d in sorted(excluded_dirs):
            argv += ["--glob", f"!{d}/"]
        for ex in exclude_globs:
            argv += ["--glob", f"!{ex}"]
    argv += ["--", query, str(base_path)]

    cwd = base_path if base_path.is_dir() else base_path.parent
    res = run_argv(
        argv,
        cwd=cwd,
        timeout_seconds=max(1, int(math.ceil(limits.search_timeout_seconds))),
        max_output_chars=max(256_000, limits.max_search_files * 160),
    )
    if not res.timed_out and res.exit_code not in (0, 1):
        return None
    if res.truncated and not res.timed_out and not res.stdout:
        return None

    matched_files: list[str] = []
    skipped_sensitive = 0
    truncated = False

    for line in res.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        cand = Path(line)
        fpath = cand if cand.is_absolute() else (cwd / cand)
        if base_path.is_dir():
            try:
                rel_parts = fpath.relative_to(base_path).parts[:-1]
            except ValueError:
                rel_parts = ()
            if any(part.lower() in skip_dirs for part in rel_parts):
                continue
            if exclude_globs and _matches_any_exclude(_rel_from_base(fpath, base_path), exclude_globs):
                continue
        if not policy.is_unrestricted and (is_reparse_point(fpath) or is_denied_path(policy, fpath)):
            skipped_sensitive += 1
            continue
        if len(matched_files) >= max_results:
            truncated = True
            break
        matched_files.append(_rel_from_base(fpath, base_path))

    return {
        "files": matched_files,
        "count": len(matched_files),
        "skipped_sensitive": skipped_sensitive,
        "timed_out": res.timed_out,
        "truncated": truncated,
    }


def _rg_search_content(
    rg_bin: str,
    base_path: Path,
    *,
    query: str,
    is_regex: bool,
    case_sensitive: bool,
    include_glob: str | None,
    exclude_globs: tuple[str, ...],
    context_lines: int,
    max_results: int,
    policy: Policy,
    limits: Limits,
) -> dict[str, Any] | None:
    if include_glob and include_glob.strip().startswith("!"):
        return None

    skip_dirs = _effective_skip_dirs(policy)
    argv = [
        rg_bin,
        "--json",
        "--no-follow",
        "--no-ignore",
        "--color",
        "never",
        "--max-filesize",
        str(limits.max_read_bytes),
        "--max-count",
        str(max_results),
    ]
    if context_lines > 0:
        argv += ["-C", str(context_lines)]
    argv.append("-s" if case_sensitive else "-i")
    if not is_regex:
        argv.append("-F")
    if include_glob:
        argv += ["--iglob", include_glob.replace("\\", "/")]
    if base_path.is_dir():
        excluded_dirs = skip_dirs if policy.is_unrestricted else (skip_dirs | set(policy.deny_segments))
        for d in sorted(excluded_dirs):
            argv += ["--glob", f"!{d}/"]
        for ex in exclude_globs:
            argv += ["--glob", f"!{ex}"]
    argv += ["--", query, str(base_path)]

    cwd = base_path if base_path.is_dir() else base_path.parent
    timeout_sec = max(1.0, float(limits.search_timeout_seconds))
    clip_limit = limits.search_clip_line_chars

    try:
        process = subprocess.Popen(
            argv,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            env=clean_env(unrestricted=policy.is_unrestricted),
            creationflags=CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
    except OSError:
        return None

    timed_out = False
    early_stopped = False

    def _on_timeout() -> None:
        nonlocal timed_out
        timed_out = True
        _kill_process_tree(process.pid)

    timer = threading.Timer(timeout_sec, _on_timeout)
    timer.daemon = True
    timer.start()

    files_grouped: dict[str, list[str]] = {}
    total_matches = 0
    skipped_sensitive = 0
    truncated_hit = False

    cur_path: str | None = None
    file_lines: dict[int, str] = {}
    match_nos: list[int] = []

    def _flush_file() -> None:
        nonlocal cur_path, file_lines, match_nos, skipped_sensitive, total_matches, truncated_hit
        if cur_path is None:
            return
        cand = Path(cur_path)
        fpath = cand if cand.is_absolute() else (cwd / cand)
        if base_path.is_dir():
            try:
                rel_parts = fpath.relative_to(base_path).parts[:-1]
            except ValueError:
                rel_parts = ()
            if any(part.lower() in skip_dirs for part in rel_parts):
                cur_path = None
                file_lines = {}
                match_nos = []
                return
            if exclude_globs and _matches_any_exclude(_rel_from_base(fpath, base_path), exclude_globs):
                cur_path = None
                file_lines = {}
                match_nos = []
                return
        if not policy.is_unrestricted and (is_reparse_point(fpath) or is_denied_path(policy, fpath)):
            skipped_sensitive += 1
        elif match_nos:
            if total_matches >= max_results:
                truncated_hit = True
            else:
                remaining_slots = max_results - total_matches
                if len(match_nos) > remaining_slots:
                    truncated_hit = True
                take = match_nos[:remaining_slots]
                rel_key = _rel_from_base(fpath, base_path)
                formatted = _format_file_hits(file_lines, take, context_lines, clip_limit=clip_limit)
                if rel_key in files_grouped:
                    files_grouped[rel_key].extend(formatted)
                else:
                    files_grouped[rel_key] = formatted
                total_matches += len(take)
        cur_path = None
        file_lines = {}
        match_nos = []

    try:
        assert process.stdout is not None
        for raw_json_line in process.stdout:
            if not raw_json_line.strip():
                continue
            try:
                obj = json.loads(raw_json_line)
            except json.JSONDecodeError:
                continue
            ev_type = obj.get("type")
            data = obj.get("data") or {}
            if ev_type == "begin":
                _flush_file()
                if total_matches >= max_results:
                    early_stopped = True
                    truncated_hit = True
                    break
                cur_path = (data.get("path") or {}).get("text")
            elif ev_type in ("match", "context"):
                if cur_path is None:
                    cur_path = (data.get("path") or {}).get("text")
                line_no = data.get("line_number")
                if isinstance(line_no, int):
                    text_line = _decode_rg_line(data.get("lines") or {})
                    file_lines[line_no] = text_line
                    if ev_type == "match":
                        match_nos.append(line_no)
            elif ev_type == "end":
                _flush_file()
                if total_matches >= max_results:
                    early_stopped = True
                    break
        _flush_file()
    finally:
        timer.cancel()
        if early_stopped or timed_out:
            _kill_process_tree(process.pid)
        try:
            if process.stdout is not None:
                process.stdout.close()
        except OSError:
            pass
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()

    if not early_stopped and not timed_out and process.returncode not in (0, 1):
        return None

    return {
        "files": files_grouped,
        "count": total_matches,
        "skipped_binary": 0,
        "skipped_sensitive": skipped_sensitive,
        "timed_out": timed_out,
        "truncated": truncated_hit or total_matches >= max_results,
    }


def _validate_and_compile_query(
    query: str,
    *,
    is_regex: bool,
    case_sensitive: bool,
) -> re.Pattern[str]:
    if not query or not query.strip():
        raise ToolError("INVALID_ARGS", "query 不能为空。")
    if len(query) > 500:
        raise ToolError("INVALID_ARGS", "query 过长（上限 500 字符）。")

    flags = 0 if case_sensitive else re.IGNORECASE
    if is_regex:
        if len(query) > _MAX_REGEX_LEN:
            raise ToolError("REGEX_TOO_LONG", f"正则长度上限 {_MAX_REGEX_LEN}。")
        for unsafe in _UNSAFE_REGEX_PATTERNS:
            if unsafe.search(query):
                raise ToolError(
                    "REGEX_UNSAFE",
                    "正则疑似存在灾难性回溯（嵌套量词），已拒绝执行。",
                    "请改用字面量检索，或简化正则表达式。",
                )
        try:
            return re.compile(query, flags)
        except re.error as exc:
            raise ToolError("INVALID_REGEX", f"正则语法错误：{exc}") from exc
    return re.compile(re.escape(query), flags)


def _search_single_query(
    *,
    query: str,
    compiled: re.Pattern[str],
    base_path: Path,
    base_alias: str | None,
    is_regex: bool,
    case_sensitive: bool,
    include_glob: str | None,
    exclude_globs: tuple[str, ...],
    ctx_n: int,
    files_only: bool,
    max_results: int,
    max_files: int,
    policy: Policy,
    limits: Limits,
) -> dict[str, Any]:
    rg_bin = shutil.which("rg")
    if rg_bin:
        if files_only:
            rg_res = _rg_search_files_only(
                rg_bin,
                base_path,
                query=query,
                is_regex=is_regex,
                case_sensitive=case_sensitive,
                include_glob=include_glob,
                exclude_globs=exclude_globs,
                max_results=max_results,
                policy=policy,
                limits=limits,
            )
            if rg_res is not None:
                return {
                    "base": str(base_path),
                    "alias": base_alias,
                    "engine": "rg",
                    "files_only": True,
                    "is_regex": is_regex,
                    "case_sensitive": case_sensitive,
                    "files": rg_res["files"],
                    "count": rg_res["count"],
                    "skipped_sensitive": rg_res["skipped_sensitive"],
                    "timed_out": rg_res["timed_out"],
                    "truncated": rg_res["truncated"],
                }
        else:
            rg_res = _rg_search_content(
                rg_bin,
                base_path,
                query=query,
                is_regex=is_regex,
                case_sensitive=case_sensitive,
                include_glob=include_glob,
                exclude_globs=exclude_globs,
                context_lines=ctx_n,
                max_results=max_results,
                policy=policy,
                limits=limits,
            )
            if rg_res is not None:
                return {
                    "base": str(base_path),
                    "alias": base_alias,
                    "engine": "rg",
                    "is_regex": is_regex,
                    "case_sensitive": case_sensitive,
                    "context_lines": ctx_n,
                    "files": rg_res["files"],
                    "count": rg_res["count"],
                    "skipped_binary": rg_res["skipped_binary"],
                    "skipped_sensitive": rg_res["skipped_sensitive"],
                    "timed_out": rg_res["timed_out"],
                    "truncated": rg_res["truncated"],
                }

    deadline = time.monotonic() + limits.search_timeout_seconds
    files: list[Path] = []
    skipped_sensitive = 0
    glob_lower = include_glob.lower() if include_glob else None
    skip_dirs = _effective_skip_dirs(policy)
    clip_limit = limits.search_clip_line_chars

    if base_path.is_file():
        if not policy.is_unrestricted and (is_reparse_point(base_path) or is_denied_path(policy, base_path)):
            skipped_sensitive = 1
        elif not glob_lower or fnmatch.fnmatchcase(base_path.name.lower(), glob_lower):
            files = [base_path]
    else:
        for root_dir, dir_names, file_names in os.walk(base_path, followlinks=policy.is_unrestricted):
            kept_dirs: list[str] = []
            for d in dir_names:
                if d.lower() in skip_dirs or (not policy.is_unrestricted and d.startswith(".")):
                    continue
                d_path = Path(root_dir) / d
                if exclude_globs and _matches_any_exclude(_rel_from_base(d_path, base_path), exclude_globs):
                    continue
                if not policy.is_unrestricted and (
                    d.lower() in policy.deny_segments
                    or is_reparse_point(d_path)
                    or is_denied_path(policy, d_path)
                ):
                    skipped_sensitive += 1
                    continue
                kept_dirs.append(d)
            dir_names[:] = kept_dirs

            for fname in file_names:
                fpath = Path(root_dir) / fname
                if exclude_globs and _matches_any_exclude(_rel_from_base(fpath, base_path), exclude_globs):
                    continue
                if not policy.is_unrestricted and (is_reparse_point(fpath) or is_denied_path(policy, fpath)):
                    skipped_sensitive += 1
                    continue
                if glob_lower and not fnmatch.fnmatchcase(fname.lower(), glob_lower):
                    continue
                files.append(fpath)
                if len(files) >= max_files:
                    break
            if len(files) >= max_files:
                break

    matched_files: list[str] = []
    files_grouped: dict[str, list[str]] = {}
    total_matches = 0
    skipped_binary = 0
    timed_out = False
    truncated = False

    for file_path in files:
        if time.monotonic() > deadline:
            timed_out = True
            break
        if files_only:
            if len(matched_files) >= max_results:
                truncated = True
                break
        elif total_matches >= max_results:
            truncated = True
            break

        try:
            if file_path.stat().st_size > limits.max_read_bytes:
                continue
            raw = file_path.read_bytes()
        except OSError:
            continue

        if is_probably_binary(raw[:2048]):
            skipped_binary += 1
            continue
        text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
        all_lines = text.split("\n")

        if files_only:
            if any(compiled.search(line) for line in all_lines):
                matched_files.append(_rel_from_base(file_path, base_path))
            continue

        match_nos: list[int] = []
        file_lines_map: dict[int, str] = {}
        for idx, line in enumerate(all_lines):
            if compiled.search(line):
                ln = idx + 1
                match_nos.append(ln)
                file_lines_map[ln] = line
                if ctx_n > 0:
                    for j in range(max(0, idx - ctx_n), min(len(all_lines), idx + ctx_n + 1)):
                        file_lines_map[j + 1] = all_lines[j]
                if total_matches + len(match_nos) >= max_results:
                    break

        if match_nos:
            rel_key = _rel_from_base(file_path, base_path)
            files_grouped[rel_key] = _format_file_hits(
                file_lines_map, match_nos, ctx_n, clip_limit=clip_limit
            )
            total_matches += len(match_nos)

    if files_only:
        return {
            "base": str(base_path),
            "alias": base_alias,
            "engine": "python",
            "files_only": True,
            "is_regex": is_regex,
            "case_sensitive": case_sensitive,
            "files": matched_files,
            "count": len(matched_files),
            "skipped_binary": skipped_binary,
            "skipped_sensitive": skipped_sensitive,
            "timed_out": timed_out,
            "truncated": truncated,
        }

    return {
        "base": str(base_path),
        "alias": base_alias,
        "engine": "python",
        "is_regex": is_regex,
        "case_sensitive": case_sensitive,
        "context_lines": ctx_n,
        "files": files_grouped,
        "count": total_matches,
        "skipped_binary": skipped_binary,
        "skipped_sensitive": skipped_sensitive,
        "timed_out": timed_out,
        "truncated": truncated or total_matches >= max_results,
    }


def search_content(
    path: Annotated[str, Field(description="搜索起点路径（绝对路径或 alias:相对路径）。")],
    query: Annotated[str | None, Field(description="检索字面量或正则表达式（与 queries 二选一）。")] = None,
    queries: Annotated[
        list[str] | None, Field(description="并发批量检索多个关键词/正则（与 query 二选一）。")
    ] = None,
    is_regex: Annotated[bool, Field(description="正则匹配。")] = False,
    case_sensitive: Annotated[bool, Field(description="区分大小写。")] = False,
    include_glob: Annotated[str | None, Field(description="文件名 glob 过滤（如 *.py）。")] = None,
    exclude_globs: Annotated[
        list[str] | None, Field(description="要排除的目录或文件 glob（如 ['assets/**', '_refs/**']）。")
    ] = None,
    context_lines: Annotated[int, Field(ge=0, le=20, description="前后上下文行数（0-20）。")] = 0,
    files_only: Annotated[bool, Field(description="仅返回命中文件的相对路径列表。")] = False,
    max_results: Annotated[
        int, Field(ge=1, description="每条查询最多命中行数或文件数（上限由 policy.limits.max_search_results 决定）。")
    ] = 50,
    max_files: Annotated[
        int, Field(ge=1, description="最多扫描文件数（上限由 policy.limits.max_search_files 决定）。")
    ] = 2000,
) -> str:
    """按文件分组检索文本内容（支持 queries 并发批量与仅返回命中文件列表）。"""
    policy = _policy()
    limits = policy.limits
    base = resolve_param_path(policy, path, must_exist=True)
    ctx_n = max(0, min(int(context_lines), 20))
    eff_max_results = max(1, min(int(max_results), limits.max_search_results))
    eff_max_files = max(1, min(int(max_files), limits.max_search_files))
    norm_excludes = _normalize_exclude_globs(exclude_globs)
    base_alias = alias_display(base)

    if queries is not None:
        if query:
            raise ToolError("INVALID_ARGS", "queries 批量模式与 query 不能混用。")
        if not isinstance(queries, list) or not queries:
            raise ToolError("INVALID_ARGS", "queries 必须是非空查询列表。")

        compiled_list = [
            (q, _validate_and_compile_query(q, is_regex=is_regex, case_sensitive=case_sensitive))
            for q in queries
        ]

        def _run_item(pair: tuple[str, re.Pattern[str]]) -> dict[str, Any]:
            q_text, pat = pair
            res = _search_single_query(
                query=q_text,
                compiled=pat,
                base_path=base.path,
                base_alias=base_alias,
                is_regex=is_regex,
                case_sensitive=case_sensitive,
                include_glob=include_glob,
                exclude_globs=norm_excludes,
                ctx_n=ctx_n,
                files_only=files_only,
                max_results=eff_max_results,
                max_files=eff_max_files,
                policy=policy,
                limits=limits,
            )
            res.pop("base", None)
            res.pop("alias", None)
            return {"query": q_text, **res}

        with ThreadPoolExecutor(max_workers=min(len(compiled_list), 6)) as pool:
            results = list(pool.map(_run_item, compiled_list))

        return ok_out(
            mode="batch",
            base=str(base.path),
            alias=base_alias,
            results=results,
            count=len(results),
        )

    if not query:
        raise ToolError("INVALID_ARGS", "必须提供 query 或 queries。")
    compiled = _validate_and_compile_query(query, is_regex=is_regex, case_sensitive=case_sensitive)
    single = _search_single_query(
        query=query,
        compiled=compiled,
        base_path=base.path,
        base_alias=base_alias,
        is_regex=is_regex,
        case_sensitive=case_sensitive,
        include_glob=include_glob,
        exclude_globs=norm_excludes,
        ctx_n=ctx_n,
        files_only=files_only,
        max_results=eff_max_results,
        max_files=eff_max_files,
        policy=policy,
        limits=limits,
    )
    return ok_out(**single)
