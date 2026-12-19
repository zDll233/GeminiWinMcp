"""MCP 工具错误封装（对齐 Google Connected Apps 文档的错误码语义）。

背景：MCP 的 `tools/call` 协议不允许通过 JSON-RPC error 返回工具执行错误 ——
官方 SDK（含 FastMCP）会把工具内抛出的任何异常收敛成
`CallToolResult(isError=true, content=[TextContent])`。
因此这里把 Google 定义的错误码写进 **错误文本的 JSON 体**：

    {"ok": false, "mcp_error_code": -32302, "code_name": "USER_PERMISSION_DENIED",
     "error_code": "PATH_TRAVERSAL", "message": "...", "hint": "..."}

这样 Gemini 既能看到 `isError=true`，也能读到精确错误码与可自我纠正的 hint。

使用的 FastMCP 异常是 `fastmcp.exceptions.ToolError`：它走 FastMCPError 分支，
错误文本会原样透传（不会被加上 "Error calling tool 'x':" 前缀）。
"""

from __future__ import annotations

import json
from typing import Any

from fastmcp.exceptions import ToolError as FastMCPToolError

USER_RATE_LIMITED = -32300
USER_PERMISSION_DENIED = -32302
RUNTIME_ERROR = -32400
DEADLINE_EXCEEDED = -32500

CODE_NAMES = {
    USER_RATE_LIMITED: "USER_RATE_LIMITED",
    USER_PERMISSION_DENIED: "USER_PERMISSION_DENIED",
    RUNTIME_ERROR: "RUNTIME_ERROR",
    DEADLINE_EXCEEDED: "DEADLINE_EXCEEDED",
}


def build_error_payload(
    mcp_code: int,
    error_code: str,
    message: str,
    hint: str | None = None,
    **extra: Any,
) -> str:
    payload: dict[str, Any] = {
        "ok": False,
        "mcp_error_code": mcp_code,
        "code_name": CODE_NAMES.get(mcp_code, "RUNTIME_ERROR"),
        "error_code": error_code,
        "message": message,
    }
    if hint:
        payload["hint"] = hint
    payload.update(extra)
    return json.dumps(payload, ensure_ascii=False)


def tool_failure(
    mcp_code: int,
    error_code: str,
    message: str,
    hint: str | None = None,
    **extra: Any,
) -> FastMCPToolError:
    """构造一个会被 Gemini 显示为 isError、且携带数字错误码的 ToolError。"""
    return FastMCPToolError(
        build_error_payload(mcp_code, error_code, message, hint, **extra)
    )


def permission_denied(error_code: str, message: str, hint: str | None = None) -> FastMCPToolError:
    return tool_failure(USER_PERMISSION_DENIED, error_code, message, hint)


def rate_limited(message: str) -> FastMCPToolError:
    return tool_failure(USER_RATE_LIMITED, "RATE_LIMITED", message, "请稍后重试，或降低调用频率。")


def deadline_exceeded(message: str) -> FastMCPToolError:
    return tool_failure(DEADLINE_EXCEEDED, "DEADLINE_EXCEEDED", message)


def runtime_error(message: str) -> FastMCPToolError:
    return tool_failure(RUNTIME_ERROR, "RUNTIME_ERROR", message)
