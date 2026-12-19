"""进程内共享运行时：策略、限流器、PowerShell 路径、请求上下文。

工具统一经过 `audited()` 装饰器，完成：
1. 限流（超限 -> isError + -32300）
2. 审计写入（脱敏）
3. 错误分层：
   - PathGuardError / CommandBlockedError -> isError + -32302（终止性安全错误）
   - ToolError（本模块，可恢复业务错误）-> ok:false JSON（模型可自我纠正）
   - 其他异常 -> isError + -32400
"""

from __future__ import annotations

import contextvars
import functools
import logging
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from fastmcp.exceptions import FastMCPError

from .ops import audit
from .guards.command_guard import CommandBlockedError, resolve_powershell
from .errors import permission_denied, rate_limited, runtime_error
from .guards.path_guard import PathGuardError
from .guards.policy import Policy, PolicyError, load_policy
from .guards.rate_limit import READ, RateLimiter, RateLimitedError
from .settings import POLICY_LOCAL_PATH, POLICY_PATH, Settings, load_settings

logger = logging.getLogger("win_mcp.tools")

# ---------------------------------------------------------------- 请求上下文
_request_ctx: contextvars.ContextVar[dict[str, Any]] = contextvars.ContextVar(
    "win_mcp_request_ctx", default={}
)


def bind_request_context(**kwargs: Any) -> contextvars.Token[dict[str, Any]]:
    data = {k: v for k, v in kwargs.items() if v is not None}
    return _request_ctx.set(data)


def reset_request_context(token: contextvars.Token[dict[str, Any]]) -> None:
    _request_ctx.reset(token)


def current_request_context() -> dict[str, Any]:
    return _request_ctx.get() or {}


# ---------------------------------------------------------------- 可恢复错误
class ToolError(Exception):
    """工具层可恢复错误（转成 ok:false JSON 返回，便于模型自我纠正）。"""

    def __init__(self, code: str, message: str, hint: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint


_SEMANTIC_KEEP_KEYS = frozenset(
    {
        "ok",
        "exit_code",
        "count",
        "running",
        "total",
        "succeeded",
        "entries",
        "matches",
        "files",
        "tasks",
        "content",
        "bytes_written",
        "replaced_count",
        "next_offset",
        "log_size_bytes",
        "log_chunk",
        "line_delta",
        "old_bytes",
        "new_bytes",
        "total_lines",
        "is_dir",
        "created",
        "deleted",
        "recent_audit",
    }
)


def sparse_dict(
    data: dict[str, Any], *, keep_keys: frozenset[str] = _SEMANTIC_KEEP_KEYS
) -> dict[str, Any]:
    """省略值为 None / False / 0 / '' / [] / {} 的默认噪声字段，保留语义字段。"""
    out: dict[str, Any] = {}
    for key, val in data.items():
        if key in keep_keys:
            out[key] = val
            continue
        if val is None or val is False:
            continue
        if isinstance(val, (int, float)) and not isinstance(val, bool) and val == 0:
            continue
        if isinstance(val, (str, list, dict)) and len(val) == 0:
            continue
        out[key] = val
    return out


def json_out(payload: dict[str, Any]) -> str:
    """统一出口：紧凑 json.dumps(..., ensure_ascii=False)，绝不返回 dict 的 str()。"""
    import json

    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)


def ok_out(**payload: Any) -> str:
    return json_out(sparse_dict({"ok": True, **payload}))


def err_out(code: str, message: str, hint: str | None = None) -> str:
    payload: dict[str, Any] = {"ok": False, "error_code": code, "message": message}
    if hint:
        payload["hint"] = hint
    return json_out(payload)


def _stat_sig(path: Path | None) -> tuple[int, int] | None:
    if path is None:
        return None
    try:
        st = path.stat()
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size)


def _policy_files_sig(
    source: tuple[Path, Path | None] | None,
) -> tuple[tuple[int, int] | None, tuple[int, int] | None] | None:
    if source is None:
        return None
    return (_stat_sig(source[0]), _stat_sig(source[1]))


# ---------------------------------------------------------------- 运行时
@dataclass
class Runtime:
    settings: Settings
    policy: Policy
    limiter: RateLimiter
    powershell: str | None = None
    policy_source: tuple[Path, Path | None] | None = None
    _policy_sig: tuple[tuple[int, int] | None, tuple[int, int] | None] | None = field(
        default=None, repr=False
    )
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        if self.policy_source is not None and self._policy_sig is None:
            self._policy_sig = _policy_files_sig(self.policy_source)

    def reload_policy_if_changed(self) -> bool:
        """检测 policy.yaml / policy.local.yaml 变更并热更新策略与限流器（失败则保留旧策略）。"""
        source = self.policy_source
        if source is None:
            return False
        sig = _policy_files_sig(source)
        if sig == self._policy_sig:
            return False
        with self._lock:
            sig = _policy_files_sig(source)
            if sig == self._policy_sig:
                return False
            try:
                new_policy = load_policy(source[0], local_path=source[1])
            except (PolicyError, OSError, Exception) as exc:  # noqa: BLE001
                logger.warning("POLICY HOT-RELOAD FAILED (保留旧策略): %s", exc)
                # 记录失败时的文件签名，避免坏文件每次调用反复刷警告
                self._policy_sig = sig
                return False
            self.policy = new_policy
            self.limiter.update_limits(new_policy.rate_limits)
            self._policy_sig = sig
            logger.info(
                "POLICY HOT-RELOADED: access=%s max_read_chars=%d max_cmd_chars=%d",
                new_policy.self_directory_access,
                new_policy.limits.max_read_chars,
                new_policy.limits.max_command_output_chars,
            )
            return True

    def ps(self) -> str:
        if self.powershell is None:
            with self._lock:
                if self.powershell is None:
                    self.powershell = resolve_powershell(self.settings.powershell)
        return self.powershell


_RUNTIME: Runtime | None = None
_RUNTIME_LOCK = threading.Lock()


def get_runtime() -> Runtime:
    global _RUNTIME
    if _RUNTIME is not None:
        return _RUNTIME
    with _RUNTIME_LOCK:
        if _RUNTIME is None:
            policy = load_policy()
            _RUNTIME = Runtime(
                settings=load_settings(),
                policy=policy,
                limiter=RateLimiter(policy.rate_limits),
                policy_source=(POLICY_PATH, POLICY_LOCAL_PATH),
            )
        return _RUNTIME


def set_runtime(runtime: Runtime | None) -> None:
    """测试可注入自定义 runtime。"""
    global _RUNTIME
    with _RUNTIME_LOCK:
        _RUNTIME = runtime


# ---------------------------------------------------------------- 工具装饰器
def audited(bucket: str = READ) -> Callable[[Callable[..., str]], Callable[..., str]]:
    """统一处理：限流 -> 执行 -> 审计 -> 错误分层。"""

    def decorator(fn: Callable[..., str]) -> Callable[..., str]:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> str:
            runtime = get_runtime()
            runtime.reload_policy_if_changed()
            tool_name = fn.__name__
            ctx = current_request_context()
            started = time.monotonic()
            safe_args = _safe_args(args, kwargs)
            args_summary = _summarize_tool_args(tool_name, safe_args)
            args_suffix = f' args="{args_summary}"' if args_summary else ""

            try:
                runtime.limiter.acquire(bucket)
            except RateLimitedError as exc:
                logger.warning(
                    "TOOL DENY: tool=%s req=%s code=-32300 reason=rate_limited:%s%s",
                    tool_name,
                    ctx.get("request_id") or "-",
                    exc.bucket,
                    args_suffix,
                )
                audit.write_audit(
                    "tool_call",
                    tool=tool_name,
                    decision="deny",
                    error_code="-32300",
                    request_id=ctx.get("request_id"),
                    user_agent=ctx.get("user_agent"),
                    args=safe_args,
                    extra={"reason": f"rate_limited:{exc.bucket}"},
                )
                raise rate_limited(str(exc)) from exc

            try:
                result = fn(*args, **kwargs)
            except PathGuardError as exc:
                duration = (time.monotonic() - started) * 1000
                logger.warning(
                    "TOOL DENY: tool=%s req=%s code=-32302 guard=%s duration_ms=%.1f%s",
                    tool_name,
                    ctx.get("request_id") or "-",
                    exc.code,
                    duration,
                    args_suffix,
                )
                audit.write_audit(
                    "tool_call",
                    tool=tool_name,
                    decision="deny",
                    error_code="-32302",
                    duration_ms=duration,
                    request_id=ctx.get("request_id"),
                    user_agent=ctx.get("user_agent"),
                    args=safe_args,
                    extra={"guard": exc.code, "reason": exc.message},
                )
                raise permission_denied(exc.code, exc.message, exc.hint) from exc
            except CommandBlockedError as exc:
                duration = (time.monotonic() - started) * 1000
                logger.warning(
                    "TOOL DENY: tool=%s req=%s code=-32302 guard=DANGEROUS_COMMAND duration_ms=%.1f%s",
                    tool_name,
                    ctx.get("request_id") or "-",
                    duration,
                    args_suffix,
                )
                audit.write_audit(
                    "tool_call",
                    tool=tool_name,
                    decision="deny",
                    error_code="-32302",
                    duration_ms=duration,
                    request_id=ctx.get("request_id"),
                    user_agent=ctx.get("user_agent"),
                    args=safe_args,
                    extra={"guard": "DANGEROUS_COMMAND", "matched": exc.pattern},
                )
                raise permission_denied(
                    "DANGEROUS_COMMAND",
                    str(exc),
                    "该命令命中高危黑名单，已被硬编码拦截；请改用更精确、非破坏性的命令。",
                ) from exc
            except ToolError as exc:
                duration = (time.monotonic() - started) * 1000
                logger.info(
                    "TOOL RECOVERABLE: tool=%s req=%s code=%s duration_ms=%.1f msg=%s%s",
                    tool_name,
                    ctx.get("request_id") or "-",
                    exc.code,
                    duration,
                    exc.message[:200],
                    args_suffix,
                )
                audit.write_audit(
                    "tool_call",
                    tool=tool_name,
                    decision="allow",
                    error_code=exc.code,
                    duration_ms=duration,
                    request_id=ctx.get("request_id"),
                    user_agent=ctx.get("user_agent"),
                    args=safe_args,
                    extra={"recoverable": exc.message},
                )
                return err_out(exc.code, exc.message, exc.hint)
            except FastMCPError as exc:
                # 已是 fastmcp 的错误（例如超时 / 限流），错误文本已按需构造，直接透传
                duration = (time.monotonic() - started) * 1000
                logger.warning(
                    "TOOL FASTMCP_ERROR: tool=%s req=%s duration_ms=%.1f msg=%s%s",
                    tool_name,
                    ctx.get("request_id") or "-",
                    duration,
                    str(exc)[:200],
                    args_suffix,
                )
                audit.write_audit(
                    "tool_call",
                    tool=tool_name,
                    decision="deny",
                    error_code="FASTMCP_TOOL_ERROR",
                    duration_ms=duration,
                    request_id=ctx.get("request_id"),
                    user_agent=ctx.get("user_agent"),
                    args=safe_args,
                    extra={"message": str(exc)[:500]},
                )
                raise
            except Exception as exc:  # noqa: BLE001 - 统一兜底
                duration = (time.monotonic() - started) * 1000
                logger.exception(
                    "TOOL ERROR: tool=%s req=%s code=-32400 duration_ms=%.1f err=%s%s",
                    tool_name,
                    ctx.get("request_id") or "-",
                    duration,
                    f"{type(exc).__name__}: {exc}",
                    args_suffix,
                )
                audit.write_audit(
                    "tool_call",
                    tool=tool_name,
                    decision="error",
                    error_code="-32400",
                    duration_ms=duration,
                    request_id=ctx.get("request_id"),
                    user_agent=ctx.get("user_agent"),
                    args=safe_args,
                    extra={"traceback": traceback.format_exc(limit=4)[-800:]},
                )
                raise runtime_error(f"{type(exc).__name__}: {exc}") from exc

            duration = (time.monotonic() - started) * 1000
            logger.info(
                "TOOL OK: tool=%s req=%s duration_ms=%.1f%s",
                tool_name,
                ctx.get("request_id") or "-",
                duration,
                args_suffix,
            )
            audit.write_audit(
                "tool_call",
                tool=tool_name,
                decision="allow",
                duration_ms=duration,
                request_id=ctx.get("request_id"),
                user_agent=ctx.get("user_agent"),
                args=safe_args,
            )
            return result

        return wrapper

    return decorator


def _safe_args(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for value in args:
        if isinstance(value, dict):
            merged.update(value)
    merged.update(kwargs)
    return merged


_TOOL_SUMMARY_KEYS: dict[str, tuple[str, ...]] = {
    "read_file": ("path", "paths"),
    "write_file": ("path",),
    "edit_file": ("path", "files"),
    "list_directory": ("path", "paths", "pattern"),
    "manage_path": ("operation", "path", "destination"),
    "search_files": ("pattern", "path"),
    "search_content": ("query", "queries", "path"),
    "git_inspect": ("action", "path"),
    "execute_command": ("command", "cwd"),
    "background_task": ("action", "task_id", "command", "cwd"),
}


def _compact_str(value: Any, limit: int = 80) -> str:
    text = " ".join(str(value).split())
    text = text.replace('"', "'")
    if len(text) > limit:
        return text[: max(1, limit - 1)] + "…"
    return text


def _summarize_tool_args(
    tool_name: str,
    safe_args: dict[str, Any] | None,
    *,
    max_len: int = 120,
) -> str:
    """按工具类型提取 1~2 个高辨识度参数，经 audit.redact() 脱敏并单行截断。"""
    if not safe_args:
        return ""
    redacted = audit.redact(safe_args)
    if not isinstance(redacted, dict):
        return _compact_str(redacted, limit=max_len)

    parts: list[str] = []
    preferred = _TOOL_SUMMARY_KEYS.get(tool_name)
    keys_to_check = preferred if preferred is not None else tuple(redacted.keys())

    for key in keys_to_check:
        if key not in redacted:
            continue
        val = redacted[key]
        if val is None or val == "" or val == []:
            continue
        if key == "paths" and isinstance(val, (list, tuple)):
            first = _compact_str(val[0], limit=60) if val else ""
            rendered = f"[{len(val)}]{first}" if first else f"[{len(val)}]"
            parts.append(f"paths={rendered}")
        elif isinstance(val, (list, tuple)):
            first = _compact_str(val[0], limit=50) if val else ""
            parts.append(f"{key}=[{len(val)}]{first}")
        else:
            parts.append(f"{key}={_compact_str(val, limit=80)}")
        if preferred is None and len(parts) >= 2:
            break
        if tool_name == "background_task" and len(parts) >= 3:
            break

    if not parts and preferred is not None:
        for key, val in redacted.items():
            if val is None or val == "" or val == []:
                continue
            parts.append(f"{key}={_compact_str(val, limit=60)}")
            if len(parts) >= 2:
                break

    summary = " ".join(parts)
    if len(summary) > max_len:
        summary = summary[: max(1, max_len - 1)] + "…"
    return summary
