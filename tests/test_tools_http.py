"""端到端工具测试：HTTP 上的 tools/list、tools/call、错误码、审计落盘。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastmcp import FastMCP
from starlette.testclient import TestClient

from win_mcp.runtime import get_runtime
from win_mcp.tools import read_tools, write_tools

HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


def parse(text: str) -> dict:
    lines = [l[5:].strip() for l in text.splitlines() if l.startswith("data:")]
    return json.loads(lines[-1]) if lines else json.loads(text)


@pytest.fixture()
def client(workspace):
    from starlette.middleware import Middleware

    from win_mcp.server.middleware import BodySizeLimitMiddleware, RequestContextMiddleware

    mcp = FastMCP("test-server")
    read_tools.register(mcp)
    write_tools.register(mcp)
    app = mcp.http_app(path="/mcp/v1", stateless_http=True)
    # 与生产 AppBuilder 保持一致的中间件（验证 request_id / UA 能进入审计）
    app.user_middleware.insert(0, Middleware(RequestContextMiddleware))
    app.user_middleware.insert(
        0, Middleware(BodySizeLimitMiddleware, max_body_bytes=512 * 1024)
    )
    app.middleware_stack = app.build_middleware_stack()

    with TestClient(app) as c:
        r = c.post(
            "/mcp/v1",
            headers=HEADERS,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            },
        )
        assert r.status_code == 200
        yield c


def call(client, name, arguments, req_id=10):
    resp = client.post(
        "/mcp/v1",
        headers=HEADERS,
        json={
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )
    assert resp.status_code == 200
    body = parse(resp.text)
    result = body["result"]
    text = result["content"][0]["text"]
    return result, (json.loads(text) if text.startswith("{") else text)


# ------------------------------------------------------------------ 基础
def test_initialize_negotiates_2025_11_25(client):
    # 由于 fixture 已消费 initialize，这里再发一次验证版本协商
    resp = client.post(
        "/mcp/v1",
        headers=HEADERS,
        json={
            "jsonrpc": "2.0",
            "id": 99,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "1.0"},
            },
        },
    )
    body = parse(resp.text)
    assert body["result"]["protocolVersion"] == "2025-11-25"


def test_stateless_no_session_header(client):
    resp = client.post(
        "/mcp/v1",
        headers=HEADERS,
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    )
    assert "mcp-session-id" not in {k.lower() for k in resp.headers}


def test_tools_list_returns_11_without_output_schema(client):
    resp = client.post(
        "/mcp/v1",
        headers=HEADERS,
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
    )
    tools = parse(resp.text)["result"]["tools"]
    assert len(tools) == 11
    names = {tool["name"] for tool in tools}
    assert "background_task" in names
    assert "control_background_task" not in names
    assert "inspect_background_tasks" not in names
    for tool in tools:
        assert "outputSchema" not in tool, tool["name"]
        assert "annotations" in tool
        props = tool.get("inputSchema", {}).get("properties", {})
        assert "root_alias" not in props, tool["name"]
        assert "relative_path" not in props, tool["name"]


def test_get_stream_is_405(client):
    resp = client.get("/mcp/v1", headers={"Accept": "text/event-stream"})
    assert resp.status_code == 405


# ------------------------------------------------------------------ 只读工具
def test_get_workspace_info_ok(client):
    result, payload = call(client, "get_workspace_info", {})
    assert result["isError"] is False
    assert payload["ok"] is True
    assert payload["server"]["name"] == "gemini-win-mcp"
    assert payload["workspace_roots"][0]["alias"] == "ws"
    assert "recent_audit" in payload
    # 登录态持久化自检字段
    assert payload["auth_persistence"]["signing_key_fingerprint"]
    assert "state_dir" in payload["auth_persistence"]


def test_list_directory_ok(client):
    _, payload = call(client, "list_directory", {"path": "ws:"})
    assert payload["ok"] is True
    rels = {e["rel"] for e in payload["entries"]}
    assert {"notes.md", "sub"} <= rels


def test_read_file_pagination(client):
    _, text = call(client, "read_file", {"path": "ws:notes.md", "max_lines": 1})
    assert isinstance(text, str)
    header, body = text.split("\n", 1)
    assert header == "# ws:notes.md (L1-1/3, has_more next=2)"
    assert body == "hello world"


def test_search_files_and_content(client):
    _, files = call(client, "search_files", {"path": "ws:", "pattern": "*.py"})
    assert files["ok"] is True
    assert any(m["rel"].endswith("app.py") for m in files["matches"])

    _, content = call(client, "search_content", {"path": "ws:", "query": "hello"})
    assert content["ok"] is True
    assert content["count"] >= 1
    assert content["files"]["notes.md"][0].startswith("1: ")


def test_search_content_rejects_unsafe_regex(client):
    result, payload = call(
        client, "search_content", {"path": "ws:", "query": "(a+)+$", "is_regex": True}
    )
    # 属于可恢复错误：返回 ok:false JSON
    assert result["isError"] is False
    assert payload["ok"] is False
    assert payload["error_code"] == "REGEX_UNSAFE"


# ------------------------------------------------------------------ 安全拦截
def test_read_file_traversal_blocked_with_code(client):
    result, payload = call(
        client, "read_file", {"path": "ws:../../Windows/win.ini"}
    )
    assert result["isError"] is True
    assert payload["mcp_error_code"] == -32302
    assert payload["code_name"] == "USER_PERMISSION_DENIED"
    assert payload["error_code"] == "PATH_TRAVERSAL"


def test_sensitive_file_blocked(client):
    (Path(str(get_runtime().policy.roots[0].path)) / ".env").write_text("SECRET=1", encoding="utf-8")
    result, payload = call(client, "read_file", {"path": "ws:.env"})
    assert result["isError"] is True
    assert payload["error_code"] == "SENSITIVE_FILE"


def test_dangerous_command_blocked(client):
    result, payload = call(client, "execute_command", {"command": "format C: /y"})
    assert result["isError"] is True
    assert payload["mcp_error_code"] == -32302
    assert payload["error_code"] == "DANGEROUS_COMMAND"


def test_write_outside_workspace_blocked(client):
    result, payload = call(
        client,
        "write_file",
        {"path": "C:\\Windows\\Temp\\evil.txt", "content": "x"},
    )
    assert result["isError"] is True
    assert payload["mcp_error_code"] == -32302


# ------------------------------------------------------------------ 写与执行
def test_write_then_read_roundtrip(client):
    result, payload = call(client, "write_file", {"path": "ws:new.txt", "content": "写入测试\n"})
    assert result["isError"] is False
    assert payload["ok"] is True
    assert payload["action"] == "created"

    _, read_back = call(client, "read_file", {"path": "ws:new.txt"})
    assert isinstance(read_back, str)
    assert read_back.split("\n", 1)[1] == "写入测试\n"


def test_edit_file_via_tool(client):
    call(client, "write_file", {"path": "ws:edit.txt", "content": "alpha beta\n"})
    result, payload = call(
        client, "edit_file", {"path": "ws:edit.txt", "old_text": "beta", "new_text": "gamma"}
    )
    assert result["isError"] is False
    assert payload["replaced_count"] == 1
    assert (Path(str(get_runtime().policy.roots[0].path)) / "edit.txt").read_text(
        encoding="utf-8"
    ) == "alpha gamma\n"


def test_execute_command_success(client):
    result, payload = call(
        client,
        "execute_command",
        {"command": "Write-Output 'mcp-e2e-ok'", "cwd": str(get_runtime().policy.roots[0].path)},
    )
    assert result["isError"] is False
    assert payload["ok"] is True
    assert "mcp-e2e-ok" in payload["stdout"]
    assert payload["exit_code"] == 0


def test_execute_command_timeout_reports_deadline(client):
    result, payload = call(
        client,
        "execute_command",
        {
            "command": "Start-Sleep -Seconds 30",
            "cwd": str(get_runtime().policy.roots[0].path),
            "timeout_seconds": 2,
        },
        req_id=55,
    )
    assert result["isError"] is True
    assert payload["mcp_error_code"] == -32500
    assert payload["code_name"] == "DEADLINE_EXCEEDED"


def test_background_task_lifecycle(client, tmp_path, monkeypatch):
    import win_mcp.ops.tasks as tasks_mod

    monkeypatch.setattr(tasks_mod, "TASK_DIR", tmp_path)
    root = str(get_runtime().policy.roots[0].path)
    result, payload = call(
        client,
        "background_task",
        {"action": "start", "command": "Start-Sleep -Seconds 60", "cwd": root},
        req_id=61,
    )
    assert result["isError"] is False
    task_id = payload["task_id"]

    try:
        _, inspected = call(client, "background_task", {"action": "inspect"}, req_id=62)
        assert inspected["ok"] is True
        assert any(t["task_id"] == task_id for t in inspected["tasks"])

        _, listed = call(client, "background_task", {"action": "list"}, req_id=63)
        assert listed["ok"] is True
        assert any(t["task_id"] == task_id for t in listed["tasks"])
    finally:
        result, stopped = call(
            client, "background_task", {"action": "stop", "task_id": task_id}, req_id=64
        )
        assert result["isError"] is False
        assert stopped["ok"] is True


# ------------------------------------------------------------------ 审计
def test_audit_log_written_and_redacted(client, workspace, tmp_path, monkeypatch):
    import win_mcp.ops.audit as audit_mod

    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit_mod, "AUDIT_PATH", audit_path)

    call(client, "get_workspace_info", {})
    call(client, "write_file", {"path": "ws:audited.txt", "content": "secret-content"})

    assert audit_path.exists()
    lines = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert any(rec["tool"] == "get_workspace_info" and rec["decision"] == "allow" for rec in lines)

    # 中间件注入的 request_id / user_agent 必须落进审计
    allowed_recs = [rec for rec in lines if rec["tool"] == "get_workspace_info"]
    assert allowed_recs[-1]["request_id"], "审计缺少 request_id"

    write_recs = [rec for rec in lines if rec["tool"] == "write_file"]
    assert write_recs
    summary = write_recs[-1]["args_summary"]
    # 正文必须被脱敏，不能落进审计日志
    assert "secret-content" not in json.dumps(summary, ensure_ascii=False)
    assert "<redacted" in json.dumps(summary, ensure_ascii=False)


def test_http_batch_tools_and_wait_schema_roundtrip(client, tmp_path, monkeypatch):
    import win_mcp.ops.tasks as tasks_mod

    monkeypatch.setattr(tasks_mod, "TASK_DIR", tmp_path)

    # 1) list_directory(paths=[...])
    r1, ls_batch = call(client, "list_directory", {"paths": ["ws:", "ws:sub"]})
    assert r1["isError"] is False
    assert ls_batch["mode"] == "batch"
    assert ls_batch["succeeded"] == 2

    # 2) search_content(queries=[...])
    r2, sc_batch = call(client, "search_content", {"path": "ws:", "queries": ["hello", "print"]})
    assert r2["isError"] is False
    assert sc_batch["mode"] == "batch"
    assert sc_batch["count"] == 2

    # 3) edit_file(files=[...]) 跨文件原子批量编辑
    r3, ed_batch = call(
        client,
        "edit_file",
        {
            "files": [
                {"path": "ws:notes.md", "old_text": "hello world", "new_text": "hello batch"},
                {"path": "ws:sub/app.py", "old_text": "hi", "new_text": "batch"},
            ],
            "include_diff": False,
        },
    )
    assert r3["isError"] is False
    assert ed_batch["mode"] == "multi_file_batch"
    assert ed_batch["replaced_count"] == 2

    # 4) read_file(paths=[...]) 返回纯文本分界
    r4, rd_batch = call(client, "read_file", {"paths": ["ws:notes.md", "ws:sub/app.py"]})
    assert r4["isError"] is False
    assert isinstance(rd_batch, str)
    assert rd_batch.startswith("# batch (2/2 ok,")
    assert "hello batch" in rd_batch and "print('batch')" in rd_batch

    # 5) background_task(action="start", wait_seconds=5) 长轮询一次拿完结果
    r5, bg = call(
        client,
        "background_task",
        {
            "action": "start",
            "command": "Write-Output 'HTTP_WAIT_OK'",
            "cwd": "ws:",
            "wait_seconds": 5,
        },
    )
    assert r5["isError"] is False
    assert bg["status"] == "exited"
    assert bg["exit_code"] == 0
    assert "HTTP_WAIT_OK" in bg.get("log_tail", "")
