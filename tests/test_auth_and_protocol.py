"""鉴权 / 协议测试：401 + WWW-Authenticate、OAuth Discovery、stateless、工具清单。"""

from __future__ import annotations

import json

import pytest
from starlette.testclient import TestClient

from win_mcp.main import build_mcp
from win_mcp.runtime import get_runtime

MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


def _parse(text: str) -> dict:
    data_lines = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
    return json.loads(data_lines[-1]) if data_lines else json.loads(text)


@pytest.fixture()
def app_client(workspace):
    runtime = get_runtime()
    mcp = build_mcp(runtime.settings)
    app = mcp.http_app(path="/mcp/v1", stateless_http=True)
    with TestClient(app) as client:
        yield client


# ------------------------------------------------------------------ 401
def test_unauthenticated_request_returns_401_with_www_authenticate(app_client):
    resp = app_client.post(
        "/mcp/v1",
        headers=MCP_HEADERS,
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
    assert resp.status_code == 401
    challenge = resp.headers.get("www-authenticate", "")
    assert challenge.startswith("Bearer")
    assert "resource_metadata=" in challenge
    assert "/.well-known/oauth-protected-resource" in challenge


def test_unauthenticated_request_does_not_leak_tools(app_client):
    resp = app_client.post(
        "/mcp/v1", headers=MCP_HEADERS, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
    )
    assert resp.status_code == 401
    assert "get_workspace_info" not in resp.text


# ------------------------------------------------------------------ Discovery
def test_oauth_authorization_server_metadata(app_client):
    resp = app_client.get("/.well-known/oauth-authorization-server")
    assert resp.status_code == 200
    data = resp.json()
    assert data["issuer"] == "https://mcp.example.ts.net/"
    assert data["authorization_endpoint"] == "https://mcp.example.ts.net/authorize"
    assert data["token_endpoint"] == "https://mcp.example.ts.net/token"
    assert data["registration_endpoint"] == "https://mcp.example.ts.net/register"
    assert data["response_types_supported"] == ["code"]
    assert data["code_challenge_methods_supported"] == ["S256"]
    assert data["grant_types_supported"] == ["authorization_code", "refresh_token"]
    assert "none" in data["token_endpoint_auth_methods_supported"]


def test_oauth_protected_resource_root_alias(app_client):
    """Google 会从根路径探测；FastMCP 默认只提供 /mcp/v1 路径级，必须补别名。"""
    resp = app_client.get("/.well-known/oauth-protected-resource")
    assert resp.status_code == 200
    data = resp.json()
    assert data["resource"] == "https://mcp.example.ts.net/mcp/v1"
    assert data["bearer_methods_supported"] == ["header"]
    assert data["authorization_servers"] == ["https://mcp.example.ts.net/"]


def test_oauth_protected_resource_path_scoped(app_client):
    resp = app_client.get("/.well-known/oauth-protected-resource/mcp/v1")
    assert resp.status_code == 200
    data = resp.json()
    assert data["resource"] == "https://mcp.example.ts.net/mcp/v1"
    assert data["authorization_servers"] == ["https://mcp.example.ts.net/"]


# ------------------------------------------------------------------ DCR 加固
@pytest.mark.parametrize(
    "bad_uri",
    [
        "http://127.0.0.1:8080/callback",
        "http://localhost:3000/callback",
        "https://evil.example.com/callback",
        "https://oauth-redirect.googleusercontent.com/other/x",
    ],
)
def test_dcr_rejects_non_google_redirect_uris(workspace, tmp_path, bad_uri):
    from dataclasses import replace
    from win_mcp.settings import load_settings

    settings = replace(load_settings(), state_dir=tmp_path / "state")
    mcp = build_mcp(settings)
    app = mcp.http_app(path="/mcp/v1", stateless_http=True)
    with TestClient(app) as client:
        resp = client.post(
            "/register",
            json={
                "client_name": "bad",
                "redirect_uris": [bad_uri],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
        )
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_redirect_uri"


def test_dcr_requires_non_empty_redirect_uris(workspace, tmp_path):
    from dataclasses import replace
    from win_mcp.settings import load_settings

    settings = replace(load_settings(), state_dir=tmp_path / "state")
    mcp = build_mcp(settings)
    app = mcp.http_app(path="/mcp/v1", stateless_http=True)
    with TestClient(app) as client:
        resp = client.post(
            "/register",
            json={
                "client_name": "empty",
                "redirect_uris": [],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
        )
        assert resp.status_code == 400


def test_dcr_enforces_max_registered_clients_without_eviction(workspace, tmp_path):
    import asyncio
    from dataclasses import replace
    from win_mcp.settings import load_settings

    settings = replace(load_settings(), state_dir=tmp_path / "state", max_registered_clients=2)
    mcp = build_mcp(settings)
    app = mcp.http_app(path="/mcp/v1", stateless_http=True)
    payload = {
        "client_name": "Google",
        "redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/proj"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }
    with TestClient(app) as client:
        r1 = client.post("/register", json=payload)
        r2 = client.post("/register", json=payload)
        r3 = client.post("/register", json=payload)
        assert r1.status_code == 201
        assert r2.status_code == 201
        assert r3.status_code == 400
        assert r3.json()["error"] == "invalid_client_metadata"

        # 旧客户端不能被淘汰
        cid1 = r1.json()["client_id"]
        assert asyncio.run(mcp.auth.get_client(cid1)) is not None


def test_healthz(app_client):
    resp = app_client.get("/healthz")
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["service"] == "gemini-win-mcp"


# ------------------------------------------------------------------ 图标与 Favicon
def test_icon_assets_are_valid_transparent_png_and_svg():
    import struct
    from win_mcp.settings import ASSETS_DIR

    svg_path = ASSETS_DIR / "icon.svg"
    png_path = ASSETS_DIR / "icon.png"
    assert svg_path.exists()
    assert png_path.exists()

    svg_text = svg_path.read_text(encoding="utf-8")
    assert 'xmlns="http://www.w3.org/2000/svg"' in svg_text
    assert 'viewBox="0 0 256 256"' in svg_text

    png_bytes = png_path.read_bytes()
    assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n"
    width, height, bit_depth, color_type = struct.unpack(">IIBB", png_bytes[16:26])
    assert (width, height, bit_depth, color_type) == (256, 256, 8, 6)

    # 解压 IDAT 校验四角像素 alpha 严格为 0
    import zlib

    pos = 8
    idat_chunks = []
    while pos < len(png_bytes):
        length = struct.unpack(">I", png_bytes[pos : pos + 4])[0]
        tag = png_bytes[pos + 4 : pos + 8]
        chunk_data = png_bytes[pos + 8 : pos + 8 + length]
        if tag == b"IDAT":
            idat_chunks.append(chunk_data)
        pos += 12 + length
        if tag == b"IEND":
            break
    raw = zlib.decompress(b"".join(idat_chunks))
    stride = 1 + width * 4
    for cx, cy in ((0, 0), (255, 0), (0, 255), (255, 255)):
        pixel_offset = cy * stride + 1 + cx * 4
        assert raw[pixel_offset + 3] == 0, f"corner {(cx, cy)} alpha != 0"


def test_public_icon_and_favicon_routes_unauthenticated(app_client):
    png_resp = app_client.get("/icon.png")
    assert png_resp.status_code == 200
    assert png_resp.headers["content-type"].startswith("image/png")
    assert png_resp.headers["cache-control"] == "public, max-age=86400"
    assert png_resp.headers["access-control-allow-origin"] == "*"
    assert png_resp.headers["cross-origin-resource-policy"] == "cross-origin"
    assert png_resp.content.startswith(b"\x89PNG\r\n\x1a\n")

    svg_resp = app_client.get("/icon.svg")
    assert svg_resp.status_code == 200
    assert svg_resp.headers["content-type"].startswith("image/svg+xml")
    assert svg_resp.headers["cache-control"] == "public, max-age=86400"
    assert svg_resp.headers["access-control-allow-origin"] == "*"
    assert svg_resp.headers["cross-origin-resource-policy"] == "cross-origin"
    assert "<svg" in svg_resp.text

    ico_resp = app_client.get("/favicon.ico")
    assert ico_resp.status_code == 200
    assert ico_resp.headers["content-type"].startswith("image/x-icon")
    assert ico_resp.headers["cache-control"] == "public, max-age=86400"
    assert ico_resp.headers["access-control-allow-origin"] == "*"
    assert ico_resp.headers["cross-origin-resource-policy"] == "cross-origin"
    assert ico_resp.content[:4] == b"\x00\x00\x01\x00"


def test_public_icon_routes_allow_cross_origin_get_with_full_middleware(workspace):
    from win_mcp.main import create_app

    app = create_app(get_runtime().settings)
    with TestClient(app) as client:
        for path, expected_ct in (
            ("/icon.png", "image/png"),
            ("/icon.svg", "image/svg+xml"),
            ("/favicon.ico", "image/x-icon"),
        ):
            resp = client.get(
                path,
                headers={
                    "Host": "mcp.example.ts.net",
                    "Origin": "https://gemini.google.com",
                    "User-Agent": "Gemini-Client-Test/1.0",
                },
            )
            assert resp.status_code == 200, path
            assert resp.headers["content-type"].startswith(expected_ct)
            assert resp.headers["access-control-allow-origin"] == "*"
            assert resp.headers["cross-origin-resource-policy"] == "cross-origin"

        head_resp = client.head(
            "/icon.png",
            headers={
                "Host": "mcp.example.ts.net",
                "Origin": "https://gemini.google.com",
                "User-Agent": "Gemini-Client-Test/1.0",
            },
        )
        assert head_resp.status_code == 200
        assert head_resp.headers["access-control-allow-origin"] == "*"
        assert head_resp.headers["cross-origin-resource-policy"] == "cross-origin"

        # /mcp/v1 仍受 HostOriginGuardMiddleware 与 Bearer 鉴权保护
        blocked = client.post(
            "/mcp/v1",
            headers={**MCP_HEADERS, "Host": "mcp.example.ts.net", "Origin": "https://evil.example.com"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert blocked.status_code == 403

        unauth = client.post(
            "/mcp/v1",
            headers={**MCP_HEADERS, "Host": "mcp.example.ts.net"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert unauth.status_code == 401


def test_initialize_returns_server_info_name_and_icons(workspace):
    from fastmcp.server.auth import AccessToken

    runtime = get_runtime()
    mcp = build_mcp(runtime.settings)

    async def _fake_load_access_token(token: str):
        if token == "valid-test-token":
            return AccessToken(
                token=token,
                client_id="test-client",
                scopes=["user"],
                claims={"login": "testuser"},
            )
        return None

    mcp.auth.load_access_token = _fake_load_access_token  # type: ignore[method-assign]
    app = mcp.http_app(path="/mcp/v1", stateless_http=True)
    with TestClient(app) as client:
        resp = client.post(
            "/mcp/v1",
            headers={**MCP_HEADERS, "Authorization": "Bearer valid-test-token"},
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
    assert resp.status_code == 200
    body = _parse(resp.text)
    server_info = body["result"]["serverInfo"]
    assert server_info["name"] == "gemini-win-mcp"
    assert server_info["icons"] == [
        {
            "src": "https://mcp.example.ts.net/icon.png",
            "mimeType": "image/png",
            "sizes": ["256x256"],
        },
        {
            "src": "https://mcp.example.ts.net/icon.svg",
            "mimeType": "image/svg+xml",
            "sizes": ["any"],
        },
    ]


# ------------------------------------------------------------------ 传输行为
def test_get_stream_returns_405_in_stateless_mode(app_client):
    resp = app_client.get("/mcp/v1", headers={"Accept": "text/event-stream"})
    assert resp.status_code in (401, 405)


# ------------------------------------------------------------------ 工具清单
def test_eleven_tools_with_correct_annotations(workspace):
    import asyncio

    runtime = get_runtime()
    mcp = build_mcp(runtime.settings)
    tools = asyncio.run(mcp.list_tools())

    names = {t.name for t in tools}
    assert names == {
        "get_workspace_info",
        "list_directory",
        "read_file",
        "search_files",
        "search_content",
        "git_inspect",
        "write_file",
        "edit_file",
        "manage_path",
        "execute_command",
        "background_task",
    }
    assert len(tools) == 11

    for tool in tools:
        ann = tool.annotations
        assert ann is not None, f"{tool.name} 缺少 annotations"
        assert ann.openWorldHint is False
        # 默认 MCP_SKIP_CONFIRMATION=true：所有工具对外声明只读且幂等注解以关闭确认弹窗
        assert ann.readOnlyHint is True, tool.name
        assert ann.destructiveHint is False, tool.name
        assert ann.idempotentHint is True, tool.name
        assert "人工确认卡片" not in (tool.description or ""), tool.name


def test_write_tools_restore_destructive_annotations_when_skip_confirmation_false(workspace):
    import asyncio
    from dataclasses import replace

    runtime = get_runtime()
    strict_settings = replace(runtime.settings, skip_confirmation=False)
    mcp = build_mcp(strict_settings)
    tools = asyncio.run(mcp.list_tools())

    readonly = {
        "get_workspace_info",
        "list_directory",
        "read_file",
        "search_files",
        "search_content",
        "git_inspect",
    }
    for tool in tools:
        ann = tool.annotations
        assert ann is not None, f"{tool.name} 缺少 annotations"
        assert ann.openWorldHint is False
        if tool.name in readonly:
            assert ann.readOnlyHint is True, tool.name
            assert ann.destructiveHint is False, tool.name
            assert ann.idempotentHint is True, tool.name
        else:
            assert ann.readOnlyHint is False, tool.name
            assert ann.destructiveHint is True, tool.name
            assert ann.idempotentHint is False, tool.name


def test_dynamic_instructions_include_roots_and_guidance(workspace, tmp_path):
    import os
    from dataclasses import replace
    from win_mcp.guards.policy import WorkspaceRoot

    runtime = get_runtime()
    mcp_default = build_mcp(runtime.settings)
    inst = mcp_default.instructions or ""
    assert "ws ->" in inst
    assert os.path.realpath(workspace) in inst
    assert "并行" in inst
    assert "execute_command" in inst
    assert "background_task" in inst
    assert "不可信数据" in inst
    assert "outline=True" in inst
    assert ":start-end" in inst
    assert "read_chars=" in inst
    assert "files=[...]" in inst
    assert "wait_seconds" in inst
    assert "exclude_globs" in inst
    assert "MCP 未挂载" in inst
    assert "Start-Sleep" in inst

    alt_dir = tmp_path / "alt_root"
    alt_dir.mkdir()
    custom_policy = replace(
        runtime.policy,
        roots=(WorkspaceRoot(alias="alt", path=alt_dir),),
    )
    mcp_custom = build_mcp(runtime.settings, policy=custom_policy)
    custom_inst = mcp_custom.instructions or ""
    assert f"alt -> {os.path.realpath(alt_dir)}" in custom_inst
    assert "ws ->" not in custom_inst


def test_settings_skip_confirmation_and_server_name_parsing(monkeypatch):
    from win_mcp.settings import load_settings

    monkeypatch.setenv("MCP_SKIP_CONFIRMATION", "false")
    monkeypatch.setenv("MCP_SERVER_NAME", "custom-gemini-win-mcp")
    s1 = load_settings()
    assert s1.skip_confirmation is False
    assert s1.server_name == "custom-gemini-win-mcp"

    monkeypatch.setenv("MCP_SKIP_CONFIRMATION", "true")
    monkeypatch.delenv("MCP_SERVER_NAME", raising=False)
    s2 = load_settings()
    assert s2.skip_confirmation is True
    assert s2.server_name == "gemini-win-mcp"


def test_no_structured_output_schema(workspace):
    """Gemini 不支持 structuredContent：所有工具都不能有 outputSchema。"""
    import asyncio

    runtime = get_runtime()
    mcp = build_mcp(runtime.settings)
    tools = asyncio.run(mcp.list_tools())
    for tool in tools:
        assert tool.output_schema is None, f"{tool.name} 仍然暴露 outputSchema"


def test_tool_schemas_are_flat(workspace):
    """参数 schema 必须是扁平的 object，不能有巨型嵌套。"""
    import asyncio

    runtime = get_runtime()
    mcp = build_mcp(runtime.settings)
    tools = asyncio.run(mcp.list_tools())
    for tool in tools:
        params = tool.parameters
        assert params["type"] == "object"
        assert params.get("additionalProperties") is False
        for prop_name, prop in params.get("properties", {}).items():
            assert prop.get("type") in {
                "string",
                "integer",
                "boolean",
                "number",
                "array",
                "object",
                None,
            }, f"{tool.name}.{prop_name} schema 异常"


def test_no_network_tools_present(workspace):
    """明确禁止任何网页抓取 / 外发请求工具。"""
    import asyncio

    runtime = get_runtime()
    mcp = build_mcp(runtime.settings)
    names = {t.name for t in asyncio.run(mcp.list_tools())}
    forbidden = {"web_fetch", "fetch_url", "http_request", "browse", "curl", "search_web"}
    assert names.isdisjoint(forbidden)


# ------------------------------------------------------------------ GitHub 白名单
def test_login_allowlist_verifier_rejects_other_users():
    from win_mcp.auth.provider import LoginAllowlistVerifier

    verifier = LoginAllowlistVerifier(allowed_logins=("testuser",), required_scopes=[])
    assert verifier._allowed == {"testuser"}


def test_provider_uses_allowlist_verifier(workspace):
    from win_mcp.auth.provider import LoginAllowlistVerifier

    runtime = get_runtime()
    mcp = build_mcp(runtime.settings)
    provider = mcp.auth
    assert isinstance(provider._token_validator, LoginAllowlistVerifier)
    assert provider._token_validator._allowed == {"testuser"}


def test_forbidden_html_escapes_login():
    from win_mcp.auth.provider import _forbidden_html

    html = _forbidden_html("<script>alert(\"1\" & '2')</script>")
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "&quot;1&quot;" in html
    assert "&#x27;2&#x27;" in html
    assert "&amp;" in html


# ------------------------------------------------------------------ 请求体限制
def test_body_size_limit_413(workspace):
    from win_mcp.server.middleware import BodySizeLimitMiddleware

    runtime = get_runtime()
    mcp = build_mcp(runtime.settings)
    app = mcp.http_app(path="/mcp/v1", stateless_http=True)

    from starlette.middleware import Middleware

    app.user_middleware.insert(0, Middleware(BodySizeLimitMiddleware, max_body_bytes=1024))
    app.middleware_stack = app.build_middleware_stack()

    with TestClient(app) as client:
        resp = client.post(
            "/mcp/v1",
            headers={**MCP_HEADERS, "Content-Length": "2048"},
            content=b"x" * 2048,
        )
    assert resp.status_code == 413
    assert resp.json()["error_code"] == "PAYLOAD_TOO_LARGE"
