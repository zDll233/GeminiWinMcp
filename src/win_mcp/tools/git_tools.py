"""Git 只读检查工具：git_inspect。"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import fnmatch
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field

from ..guards.command_guard import run_argv
from ..guards.path_guard import PathGuardError, is_denied_path, sanitize_relative
from ..guards.policy import Policy
from ..helpers import resolve_param_path
from ..runtime import ToolError, get_runtime, ok_out, sparse_dict


def _policy() -> Policy:
    return get_runtime().policy


def _is_sensitive_name(name: str, policy: Policy) -> bool:
    if policy.is_unrestricted:
        return False
    lowered = name.lower()
    if lowered in policy.deny_segments:
        return True
    return any(fnmatch.fnmatchcase(lowered, pattern) for pattern in policy.deny_globs)


_GIT_ALLOWED_ACTIONS = (
    "status",
    "diff",
    "log",
    "branch",
    "show",
    "remote",
    "rev_parse",
    "overview",
)


def _validate_git_ref(ref: str) -> str:
    if ref.startswith("-") or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in ref):
        raise ToolError(
            "INVALID_REF",
            f"非法 git ref：{ref!r}",
            "ref 不能以 '-' 开头，也不能包含空白或控制字符。",
        )
    return ref


def _validate_git_file_path(policy: Policy, workdir: Path, file_path: str) -> str:
    segments = sanitize_relative(file_path)
    if not segments:
        raise ToolError("INVALID_ARGS", "file_path 不能为空。")
    for seg in segments:
        if _is_sensitive_name(seg, policy):
            raise PathGuardError("SENSITIVE_FILE", f"file_path 包含敏感路径段或敏感文件名：{seg}")
    candidate = workdir.joinpath(*segments)
    if is_denied_path(policy, candidate):
        raise PathGuardError("SENSITIVE_FILE", f"file_path 命中敏感路径黑名单：{file_path}")
    return "/".join(segments)


def git_inspect(
    action: Annotated[
        str, Field(description="status | diff | log | branch | show | remote | rev_parse | overview")
    ],
    path: Annotated[str, Field(description="仓库内路径（绝对路径或 alias:相对路径）。")],
    ref: Annotated[str | None, Field(description="提交或分支引用（log/show）。")] = None,
    file_path: Annotated[str | None, Field(description="限定单文件的 diff/log。")] = None,
    max_lines: Annotated[int, Field(ge=1, le=2000, description="log 提交条数上限。")] = 200,
    staged: Annotated[bool, Field(description="仅看暂存区 diff。")] = False,
    include_diff: Annotated[bool, Field(description="overview 模式下同时附带工作区 diff（可选 staged）。")] = False,
) -> str:
    """查看 git 仓库状态、diff、log 或概览。"""
    policy = _policy()
    limits = policy.limits
    if action not in _GIT_ALLOWED_ACTIONS:
        raise ToolError(
            "INVALID_ACTION",
            f"不支持的 action：{action}",
            f"允许：{', '.join(_GIT_ALLOWED_ACTIONS)}",
        )

    base = resolve_param_path(policy, path, must_exist=True)
    workdir = base.path if base.path.is_dir() else base.path.parent

    safe_ref = _validate_git_ref(ref) if (ref is not None and ref != "") else None
    safe_file_path = (
        _validate_git_file_path(policy, workdir, file_path)
        if (file_path is not None and file_path != "")
        else None
    )

    if action == "overview":
        specs: dict[str, list[str]] = {
            "status": ["git", "-c", "core.quotepath=false", "status", "--short", "--branch"],
            "log": [
                "git",
                "-c",
                "core.quotepath=false",
                "log",
                "-n",
                "10",
                "--date=iso",
                "--pretty=format:%h|%ad|%an|%s",
            ],
            "diff_stat": ["git", "-c", "core.quotepath=false", "diff", "--stat", "--no-color"],
        }
        if include_diff:
            diff_argv = ["git", "-c", "core.quotepath=false", "diff", "--no-color"]
            if staged:
                diff_argv.append("--staged")
            if safe_ref:
                diff_argv.append(safe_ref)
            if safe_file_path:
                diff_argv += ["--", safe_file_path]
            specs["diff"] = diff_argv

        def _exec_spec(cmd_argv: list[str]):
            return run_argv(
                cmd_argv,
                cwd=workdir,
                timeout_seconds=limits.git_timeout_seconds,
                max_output_chars=limits.max_command_output_chars,
                unrestricted=policy.is_unrestricted,
            )

        with ThreadPoolExecutor(max_workers=len(specs)) as pool:
            futures = {key: pool.submit(_exec_spec, cmd_argv) for key, cmd_argv in specs.items()}
            results_map = {key: fut.result() for key, fut in futures.items()}

        status_res = results_map["status"]
        if status_res.exit_code != 0 and "not a git repository" in (status_res.stderr or "").lower():
            raise ToolError(
                "NOT_A_GIT_REPO",
                f"{workdir} 不是 git 仓库。",
                "请把 path 指向包含 .git 目录的仓库内路径。",
            )

        sections: dict[str, Any] = {}
        total_duration = 0
        any_timeout = False
        any_truncated = False

        for key, res in results_map.items():
            total_duration += res.duration_ms
            any_timeout = any_timeout or res.timed_out
            any_truncated = any_truncated or res.truncated
            sections[key] = sparse_dict(
                {
                    "exit_code": res.exit_code,
                    "stdout": res.stdout,
                    "stderr": res.stderr,
                    "timed_out": res.timed_out,
                    "truncated": res.truncated,
                }
            )

        return ok_out(
            action="overview",
            cwd=str(workdir),
            duration_ms=total_duration,
            timed_out=any_timeout,
            truncated=any_truncated,
            **sections,
        )

    argv: list[str] = ["git", "-c", "core.quotepath=false"]
    if action == "status":
        argv += ["status", "--short", "--branch"]
    elif action == "diff":
        argv += ["diff", "--no-color"]
        if staged:
            argv.append("--staged")
        if safe_ref:
            argv.append(safe_ref)
        if safe_file_path:
            argv += ["--", safe_file_path]
    elif action == "log":
        count = max(1, min(int(max_lines), 2000))
        argv += ["log", f"-n{count}", "--date=iso", "--pretty=format:%h|%ad|%an|%s"]
        if safe_ref:
            argv.append(safe_ref)
        if safe_file_path:
            argv += ["--", safe_file_path]
    elif action == "branch":
        argv += ["branch", "--all", "--verbose", "--no-abbrev"]
    elif action == "show":
        if not safe_ref:
            raise ToolError("INVALID_ARGS", "action=show 需要提供 ref。")
        argv += ["show", "--no-color", "--stat", safe_ref]
    elif action == "remote":
        argv += ["remote", "-v"]
    else:  # rev_parse
        argv += ["rev-parse", "--show-toplevel", "--abbrev-ref", "HEAD"]

    result = run_argv(
        argv,
        cwd=workdir,
        timeout_seconds=limits.git_timeout_seconds,
        max_output_chars=limits.max_command_output_chars,
        unrestricted=policy.is_unrestricted,
    )

    if result.exit_code != 0 and "not a git repository" in (result.stderr or "").lower():
        raise ToolError(
            "NOT_A_GIT_REPO",
            f"{workdir} 不是 git 仓库。",
            "请把 path 指向包含 .git 目录的仓库内路径。",
        )

    return ok_out(
        action=action,
        cwd=str(workdir),
        exit_code=result.exit_code,
        duration_ms=result.duration_ms,
        stdout=result.stdout,
        stderr=result.stderr,
        timed_out=result.timed_out,
        truncated=result.truncated,
    )
