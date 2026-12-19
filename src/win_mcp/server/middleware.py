"""HTTP 中间件：请求体大小限制 + 请求上下文（request_id / client_id / UA）+ 连接观测日志。"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import uuid
from typing import Any

from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ..ops import audit
from ..runtime import bind_request_context, reset_request_context

logger = logging.getLogger("win_mcp.http")

PUBLIC_ASSET_PATHS: frozenset[str] = frozenset({"/icon.png", "/icon.svg", "/favicon.ico"})
QUIET_SUCCESS_PATHS: frozenset[str] = PUBLIC_ASSET_PATHS | {"/healthz"}
SLOW_REQUEST_WARN_MS: float = 15000.0
INBOUND_BODY_STALL_WARN_MS: float = 3000.0
FAST_SERVER_HANDLING_MS: float = 500.0
_RPC_PARSE_MAX_BYTES: int = 64 * 1024
_RPC_HEAD_PREVIEW_BYTES: int = 4096
_RPC_TAIL_PREVIEW_BYTES: int = 512
_JSONRPC_METHOD_RE = re.compile(r'"method"\s*:\s*"([^"\\]{1,64})"')
_JSONRPC_ID_RE = re.compile(r'"id"\s*:\s*(?:"([^"\\]{1,48})"|(-?\d{1,20}))')
_JSONRPC_TOOL_NAME_RE = re.compile(r'"name"\s*:\s*"([^"\\]{1,64})"')


def _sanitize_log_token(value: str, max_len: int) -> str | None:
    cleaned = re.sub(r"[\s\x00-\x1f\x7f]+", "", value)
    if not cleaned:
        return None
    return cleaned[:max_len]


def _extract_jsonrpc_from_obj(obj: Any) -> tuple[str | None, str | None]:
    if isinstance(obj, list):
        if len(obj) == 1 and isinstance(obj[0], dict):
            obj = obj[0]
        elif len(obj) > 1 and all(isinstance(item, dict) for item in obj):
            return f"batch({len(obj)})", None
        else:
            return None, None
    if not isinstance(obj, dict):
        return None, None
    raw_method = obj.get("method")
    if not isinstance(raw_method, str):
        return None, None
    rpc_method = _sanitize_log_token(raw_method, 64)
    if not rpc_method:
        return None, None
    if rpc_method == "tools/call":
        params = obj.get("params")
        if isinstance(params, dict) and isinstance(params.get("name"), str):
            tool_name = _sanitize_log_token(params["name"], 48)
            if tool_name:
                rpc_method = f"tools/call:{tool_name}"
    raw_id = obj.get("id")
    rpc_id: str | None = None
    if isinstance(raw_id, str):
        rpc_id = _sanitize_log_token(raw_id, 48)
    elif isinstance(raw_id, int) and not isinstance(raw_id, bool):
        rpc_id = _sanitize_log_token(str(raw_id), 48)
    return rpc_method, rpc_id


def _extract_jsonrpc_meta(
    head: bytes, tail: bytes, *, complete: bool
) -> tuple[str | None, str | None]:
    """从 JSON-RPC 请求体预览中轻量提取 method（tools/call 附带工具名）与 id。"""
    if not head:
        return None, None
    stripped = head.lstrip()
    if not stripped or stripped[:1] not in (b"{", b"["):
        return None, None
    if complete:
        try:
            obj = json.loads(head.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, None
        return _extract_jsonrpc_from_obj(obj)

    # 超长请求体（如大文件 write_file）仅在首尾小窗口中做正则兜底，避免缓存整包
    snippet = head.decode("utf-8", errors="ignore")
    if tail:
        snippet = f"{snippet}\n{tail.decode('utf-8', errors='ignore')}"
    m_method = _JSONRPC_METHOD_RE.search(snippet)
    if not m_method:
        return None, None
    rpc_method = _sanitize_log_token(m_method.group(1), 64)
    if not rpc_method:
        return None, None
    if rpc_method == "tools/call":
        m_tool = _JSONRPC_TOOL_NAME_RE.search(snippet)
        if m_tool:
            tool_name = _sanitize_log_token(m_tool.group(1), 48)
            if tool_name:
                rpc_method = f"tools/call:{tool_name}"
    m_id = _JSONRPC_ID_RE.search(snippet)
    rpc_id: str | None = None
    if m_id:
        raw_id = m_id.group(1) if m_id.group(1) is not None else m_id.group(2)
        if raw_id is not None:
            rpc_id = _sanitize_log_token(raw_id, 48)
    return rpc_method, rpc_id


def _format_rpc_suffix(rpc_method: str | None, rpc_id: str | None) -> str:
    parts: list[str] = []
    if rpc_method:
        parts.append(f"rpc={rpc_method}")
    if rpc_id:
        parts.append(f"id={rpc_id}")
    return (" " + " ".join(parts)) if parts else ""


def _classify_timing_phase(
    started: float,
    first_receive_wait_at: float | None,
    first_body_at: float | None,
    body_done_at: float | None,
    duration_ms: float,
) -> str:
    """区分慢请求的主要耗时阶段，便于快速定位公网入站卡顿、鉴权阻塞与本机处理耗时。

    - `first_receive_wait_at` 在内层首次调用 `receive()` 等待请求体前打点：
      * `started -> first_receive_wait_at` 为鉴权与前置中间件耗时；
      * `first_receive_wait_at -> body_done_at` 为纯入站读取请求体等待耗时
        （同时覆盖单 chunk 首包卡顿与多 chunk 传输卡顿）；
      * `body_done_at -> 结束` 为服务端业务/工具处理与响应输出耗时。
    """
    if body_done_at is not None:
        body_done_ms = max(0.0, (body_done_at - started) * 1000)
        server_ms = max(0.0, duration_ms - body_done_ms)
        wait_start = (
            first_receive_wait_at
            if first_receive_wait_at is not None
            else (first_body_at if first_body_at is not None else started)
        )
        pre_body_ms = max(0.0, (wait_start - started) * 1000)
        body_wait_ms = max(0.0, (body_done_at - wait_start) * 1000)
        if body_wait_ms >= INBOUND_BODY_STALL_WARN_MS and server_ms < FAST_SERVER_HANDLING_MS:
            return "inbound_body_stall"
        if pre_body_ms >= INBOUND_BODY_STALL_WARN_MS and server_ms < FAST_SERVER_HANDLING_MS:
            return "auth_or_headers"
        if server_ms >= INBOUND_BODY_STALL_WARN_MS:
            return "handler"
        return "normal"
    if first_receive_wait_at is not None:
        pre_body_ms = max(0.0, (first_receive_wait_at - started) * 1000)
        body_wait_ms = max(0.0, duration_ms - pre_body_ms)
        if body_wait_ms >= INBOUND_BODY_STALL_WARN_MS and pre_body_ms < FAST_SERVER_HANDLING_MS:
            return "inbound_body_stall"
        if pre_body_ms >= INBOUND_BODY_STALL_WARN_MS:
            return "auth_or_headers"
    elif first_body_at is not None:
        first_body_ms = max(0.0, (first_body_at - started) * 1000)
        if first_body_ms >= INBOUND_BODY_STALL_WARN_MS:
            return "auth_or_headers"
    if duration_ms >= INBOUND_BODY_STALL_WARN_MS:
        return "handler"
    return "normal"


def _fmt_stage_ms(started: float, mark: float | None) -> str:
    if mark is None:
        return "-"
    return f"{(mark - started) * 1000:.1f}"


def _client_desc(scope: Scope, headers: Any) -> str:
    forwarded = headers.get("x-forwarded-for")
    if forwarded:
        first = forwarded.split(",", 1)[0].strip()
        if first:
            return first
    client = scope.get("client")
    if isinstance(client, (tuple, list)) and client:
        return str(client[0])
    return "-"


def _session_preview(headers: Any) -> str:
    sid = headers.get("mcp-session-id")
    if not sid:
        return "-"
    return sid if len(sid) <= 12 else f"{sid[:12]}..."


def _format_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes}B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f}KB"
    return f"{num_bytes / (1024 * 1024):.1f}MB"


def _format_http_summary(
    *,
    method: str,
    path: str,
    status_code: int | None,
    duration_ms: float,
    response_bytes: int,
    client_addr: str,
    request_id: str,
    session_tag: str = "-",
    note: str | None = None,
    rpc_method: str | None = None,
    rpc_id: str | None = None,
) -> str:
    status_str = str(status_code) if status_code is not None else "-"
    parts = [
        f"{method:<4} {path} -> {status_str} ({duration_ms:.1f}ms, {_format_bytes(response_bytes)})",
    ]
    if note:
        parts.append(note)
    if rpc_method:
        parts.append(f"rpc={rpc_method}")
    if rpc_id:
        parts.append(f"id={rpc_id}")
    parts.append(f"client={client_addr}")
    parts.append(f"req={request_id}")
    if session_tag and session_tag != "-":
        parts.append(f"sess={session_tag}")
    return " ".join(parts)


class BodySizeLimitMiddleware:
    """在读取请求体前按 Content-Length 直接拒绝超大请求（防内存打爆）。"""

    def __init__(self, app: ASGIApp, max_body_bytes: int = 2 * 1024 * 1024) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        if scope.get("method") in {"GET", "HEAD"} and scope.get("path") in PUBLIC_ASSET_PATHS:
            await self.app(scope, receive, send)
            return

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        raw_length = headers.get("content-length")
        if raw_length:
            try:
                length = int(raw_length)
            except ValueError:
                length = 0
            if length > self.max_body_bytes:
                logger.warning(
                    "HTTP 413 请求体超限 (Content-Length): path=%s bytes=%d limit=%d",
                    scope.get("path"),
                    length,
                    self.max_body_bytes,
                )
                audit.write_audit(
                    "http_event",
                    decision="deny",
                    error_code="413",
                    extra={"reason": "request body too large", "content_length": length,
                           "limit": self.max_body_bytes, "path": scope.get("path")},
                )
                response = JSONResponse(
                    {"ok": False, "error_code": "PAYLOAD_TOO_LARGE",
                     "message": f"请求体 {length} 字节超过上限 {self.max_body_bytes} 字节。"},
                    status_code=413,
                )
                await response(scope, receive, send)
                return

        # 防御缺失/伪造 Content-Length 的流式上传
        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body_bytes:
                    raise PayloadTooLarge()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except PayloadTooLarge:
            logger.warning(
                "HTTP 413 请求体超限 (stream): path=%s received=%d limit=%d",
                scope.get("path"),
                received,
                self.max_body_bytes,
            )
            audit.write_audit(
                "http_event",
                decision="deny",
                error_code="413",
                extra={
                    "reason": "request body too large (stream)",
                    "received_bytes": received,
                    "limit": self.max_body_bytes,
                    "path": scope.get("path"),
                },
            )
            response = JSONResponse(
                {"ok": False, "error_code": "PAYLOAD_TOO_LARGE",
                 "message": f"请求体超过上限 {self.max_body_bytes} 字节。"},
                status_code=413,
            )
            await response(scope, receive, send)


class PayloadTooLarge(Exception):
    pass


class RequestContextMiddleware:
    """把 request_id / client_id / user_agent 绑定到 contextvar，供审计使用。"""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request = Request(scope)
        request_id = f"req_{uuid.uuid4().hex[:10]}"
        headers = request.headers
        user_agent = headers.get("user-agent")
        method = str(scope.get("method") or "UNKNOWN")
        req_path = str(scope.get("path") or "/")
        client_addr = _client_desc(scope, headers)
        session_tag = _session_preview(headers)
        started = time.monotonic()

        token = bind_request_context(
            request_id=request_id,
            user_agent=user_agent,
            client_id=headers.get("x-client-id"),
            path=request.url.path,
        )
        is_public_asset = method in {"GET", "HEAD"} and req_path in PUBLIC_ASSET_PATHS
        downstream_scope = scope
        if is_public_asset:
            # 公开图标/Favicon 允许 Gemini 网页端跨站拉取，剥离 Origin 以避免内层 HostOriginGuardMiddleware 误拒（Host 仍受校验）
            downstream_scope = {
                **scope,
                "headers": [(k, v) for k, v in scope.get("headers", []) if k.lower() != b"origin"],
            }

        status_code: int | None = None
        response_started = False
        response_finished = False
        response_bytes = 0
        client_disconnected = False
        first_receive_wait_at: float | None = None
        first_body_at: float | None = None
        body_done_at: float | None = None
        body_bytes = 0
        body_chunks = 0
        resp_start_at: float | None = None
        first_chunk_at: float | None = None
        content_type = (headers.get("content-type") or "").lower()
        sniff_jsonrpc = method == "POST" and (not content_type or "json" in content_type)
        rpc_head = bytearray()
        rpc_tail = b""
        rpc_overflow = False
        rpc_meta_cached: tuple[str | None, str | None] | None = None

        def _get_rpc_meta() -> tuple[str | None, str | None]:
            nonlocal rpc_meta_cached
            if rpc_meta_cached is None:
                if not sniff_jsonrpc or not rpc_head:
                    rpc_meta_cached = (None, None)
                else:
                    rpc_meta_cached = _extract_jsonrpc_meta(
                        bytes(rpc_head),
                        rpc_tail,
                        complete=(not rpc_overflow and body_done_at is not None),
                    )
            return rpc_meta_cached

        async def observed_receive() -> Message:
            nonlocal client_disconnected, first_receive_wait_at, first_body_at, body_done_at
            nonlocal body_bytes, body_chunks, rpc_tail, rpc_overflow, rpc_meta_cached
            if first_receive_wait_at is None:
                first_receive_wait_at = time.monotonic()
            message = await receive()
            msg_type = message.get("type")
            if msg_type == "http.disconnect":
                client_disconnected = True
            elif msg_type == "http.request":
                now = time.monotonic()
                if first_body_at is None:
                    first_body_at = now
                chunk = message.get("body", b"")
                if chunk:
                    body_bytes += len(chunk)
                    body_chunks += 1
                    if sniff_jsonrpc:
                        rpc_meta_cached = None
                        if not rpc_overflow:
                            if len(rpc_head) + len(chunk) <= _RPC_PARSE_MAX_BYTES:
                                rpc_head.extend(chunk)
                            else:
                                rpc_overflow = True
                                if len(rpc_head) < _RPC_HEAD_PREVIEW_BYTES:
                                    need = _RPC_HEAD_PREVIEW_BYTES - len(rpc_head)
                                    rpc_head.extend(chunk[:need])
                                else:
                                    del rpc_head[_RPC_HEAD_PREVIEW_BYTES:]
                                rpc_tail = chunk[-_RPC_TAIL_PREVIEW_BYTES:]
                        else:
                            rpc_tail = (rpc_tail + chunk)[-_RPC_TAIL_PREVIEW_BYTES:]
                if not message.get("more_body", False) and body_done_at is None:
                    body_done_at = now
                    if sniff_jsonrpc:
                        rpc_meta_cached = None
            return message

        async def observed_send(message: Message) -> None:
            nonlocal status_code, response_started, response_finished, response_bytes
            nonlocal resp_start_at, first_chunk_at
            msg_type = message.get("type")
            if msg_type == "http.response.start":
                response_started = True
                if resp_start_at is None:
                    resp_start_at = time.monotonic()
                raw_status = message.get("status")
                status_code = int(raw_status) if raw_status is not None else None
            elif msg_type == "http.response.body":
                body = message.get("body", b"")
                if body:
                    if first_chunk_at is None:
                        first_chunk_at = time.monotonic()
                    response_bytes += len(body)
                if not message.get("more_body", False):
                    response_finished = True
            await send(message)

        def _log_stage_timing(duration_ms: float) -> None:
            phase = _classify_timing_phase(
                started, first_receive_wait_at, first_body_at, body_done_at, duration_ms
            )
            is_slow = duration_ms >= SLOW_REQUEST_WARN_MS or phase == "inbound_body_stall"
            if req_path in QUIET_SUCCESS_PATHS and not is_slow:
                return
            rpc_method, rpc_id = _get_rpc_meta()
            rpc_suffix = _format_rpc_suffix(rpc_method, rpc_id)
            timing_msg = (
                "HTTP TIMING: req=%s %s %s status=%s phase=%s first_body_ms=%s body_done_ms=%s "
                "resp_start_ms=%s first_chunk_ms=%s total_ms=%.1f body_bytes=%d(%dchunks) "
                "resp_bytes=%d client=%s session=%s%s"
            )
            timing_args = (
                request_id,
                method,
                req_path,
                status_code if status_code is not None else "-",
                phase,
                _fmt_stage_ms(started, first_body_at),
                _fmt_stage_ms(started, body_done_at),
                _fmt_stage_ms(started, resp_start_at),
                _fmt_stage_ms(started, first_chunk_at),
                duration_ms,
                body_bytes,
                body_chunks,
                response_bytes,
                client_addr,
                session_tag,
                rpc_suffix,
            )
            if is_slow:
                logger.warning("SLOW " + timing_msg, *timing_args)
            else:
                logger.debug(timing_msg, *timing_args)

        try:
            await self.app(downstream_scope, observed_receive, observed_send)
        except ClientDisconnect:
            duration_ms = (time.monotonic() - started) * 1000
            stage = "mid-response" if response_started and not response_finished else "mid-request"
            rpc_method, rpc_id = _get_rpc_meta()
            logger.warning(
                "HTTP DISCONNECTED (%s, client_disconnect): req=%s %s %s status=%s bytes=%d duration_ms=%.1f client=%s session=%s%s",
                stage,
                request_id,
                method,
                req_path,
                status_code if status_code is not None else "-",
                response_bytes,
                duration_ms,
                client_addr,
                session_tag,
                _format_rpc_suffix(rpc_method, rpc_id),
            )
            _log_stage_timing(duration_ms)
            return
        except asyncio.CancelledError:
            duration_ms = (time.monotonic() - started) * 1000
            stage = "mid-response" if response_started and not response_finished else "mid-request"
            rpc_method, rpc_id = _get_rpc_meta()
            logger.warning(
                "HTTP DISCONNECTED (%s, cancelled): req=%s %s %s status=%s bytes=%d duration_ms=%.1f client=%s session=%s%s",
                stage,
                request_id,
                method,
                req_path,
                status_code if status_code is not None else "-",
                response_bytes,
                duration_ms,
                client_addr,
                session_tag,
                _format_rpc_suffix(rpc_method, rpc_id),
            )
            _log_stage_timing(duration_ms)
            raise
        except Exception:
            duration_ms = (time.monotonic() - started) * 1000
            rpc_method, rpc_id = _get_rpc_meta()
            logger.exception(
                "HTTP UNHANDLED ERROR: req=%s %s %s status=%s bytes=%d duration_ms=%.1f client=%s session=%s%s",
                request_id,
                method,
                req_path,
                status_code if status_code is not None else "-",
                response_bytes,
                duration_ms,
                client_addr,
                session_tag,
                _format_rpc_suffix(rpc_method, rpc_id),
            )
            _log_stage_timing(duration_ms)
            raise
        else:
            duration_ms = (time.monotonic() - started) * 1000
            rpc_method, rpc_id = _get_rpc_meta()
            if client_disconnected and not response_finished:
                logger.warning(
                    "HTTP DISCONNECTED (mid-response, http.disconnect): req=%s %s %s status=%s bytes=%d duration_ms=%.1f client=%s session=%s%s",
                    request_id,
                    method,
                    req_path,
                    status_code if status_code is not None else "-",
                    response_bytes,
                    duration_ms,
                    client_addr,
                    session_tag,
                    _format_rpc_suffix(rpc_method, rpc_id),
                )
            elif client_disconnected and status_code == 500 and body_done_at is None:
                logger.warning(
                    "HTTP DISCONNECTED (mid-request, client_disconnect): req=%s %s %s status=%s bytes=%d duration_ms=%.1f client=%s session=%s%s",
                    request_id,
                    method,
                    req_path,
                    status_code,
                    response_bytes,
                    duration_ms,
                    client_addr,
                    session_tag,
                    _format_rpc_suffix(rpc_method, rpc_id),
                )
            elif status_code is not None and status_code >= 500:
                logger.error(
                    "%s",
                    _format_http_summary(
                        method=method,
                        path=req_path,
                        status_code=status_code,
                        duration_ms=duration_ms,
                        response_bytes=response_bytes,
                        client_addr=client_addr,
                        request_id=request_id,
                        session_tag=session_tag,
                        rpc_method=rpc_method,
                        rpc_id=rpc_id,
                    ),
                )
            elif status_code == 405 and method == "GET":
                # 无状态 Streamable HTTP 对 GET /mcp/v1 规范返回 405（客户端建连探活的预期行为）
                logger.info(
                    "%s",
                    _format_http_summary(
                        method=method,
                        path=req_path,
                        status_code=status_code,
                        duration_ms=duration_ms,
                        response_bytes=response_bytes,
                        client_addr=client_addr,
                        request_id=request_id,
                        session_tag=session_tag,
                        note="probe",
                    ),
                )
            elif status_code is not None and status_code >= 400:
                logger.warning(
                    "%s",
                    _format_http_summary(
                        method=method,
                        path=req_path,
                        status_code=status_code,
                        duration_ms=duration_ms,
                        response_bytes=response_bytes,
                        client_addr=client_addr,
                        request_id=request_id,
                        session_tag=session_tag,
                        rpc_method=rpc_method,
                        rpc_id=rpc_id,
                    ),
                )
            elif req_path in QUIET_SUCCESS_PATHS and status_code == 200:
                logger.debug(
                    "%s",
                    _format_http_summary(
                        method=method,
                        path=req_path,
                        status_code=status_code,
                        duration_ms=duration_ms,
                        response_bytes=response_bytes,
                        client_addr=client_addr,
                        request_id=request_id,
                    ),
                )
            else:
                logger.info(
                    "%s",
                    _format_http_summary(
                        method=method,
                        path=req_path,
                        status_code=status_code,
                        duration_ms=duration_ms,
                        response_bytes=response_bytes,
                        client_addr=client_addr,
                        request_id=request_id,
                        session_tag=session_tag,
                        rpc_method=rpc_method,
                        rpc_id=rpc_id,
                    ),
                )
            _log_stage_timing(duration_ms)
        finally:
            reset_request_context(token)
