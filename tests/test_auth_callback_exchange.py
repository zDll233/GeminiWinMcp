"""OAuth 回调换票回归测试。

核心缺陷（已修复）：旧实现在 `_check_login()` 里先调用一次
`fetch_token(code)` 查询登录名，放行后父类 `_handle_idp_callback` 又用
**同一个 code** 换票。GitHub 授权码一次性，因此第二次必然
`bad_verification_code: The code passed is incorrect or expired` -> 500。

断言重点：一次回调流程中，上游 token 端点**必须且只能**被调用一次。
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import replace

import pytest
from fastmcp.server.auth.oauth_proxy.models import OAuthTransaction
from starlette.requests import Request

from win_mcp.auth.provider import LoginNotAllowed, LoginAllowlistVerifier
from win_mcp.main import build_provider
from win_mcp.runtime import get_runtime
from win_mcp.settings import load_settings


class _CountingOAuthClient:
    """记录每一次发往上游 token 端点的调用（模拟 GitHub 一次性 code）。"""

    def __init__(self, login: str | None, *, fail_second: bool = True) -> None:
        self.login = login
        self.calls: list[dict] = []
        self._consumed = False
        self._fail_second = fail_second

    async def fetch_token(self, **kwargs):
        self.calls.append(dict(kwargs))
        if self._consumed and self._fail_second:
            # 真实 GitHub 行为：同一个 code 第二次使用会失败
            raise RuntimeError(
                "bad_verification_code: The code passed is incorrect or expired."
            )
        self._consumed = True
        return {
            "access_token": "gho_test_token_abc",
            "token_type": "bearer",
            "scope": "user",
        }

    async def aclose(self) -> None:
        return None


def _transaction(txn_id: str = "txn-abc") -> OAuthTransaction:
    return OAuthTransaction(
        txn_id=txn_id,
        client_id="client-1",
        client_redirect_uri="https://oauth-redirect.googleusercontent.com/r/proj",
        client_state="state-xyz",
        code_challenge="challenge",
        code_challenge_method="S256",
        scopes=["user"],
        created_at=time.time(),
        proxy_code_verifier="verifier-forwarded-to-github",
        consent_token="consent-1",
    )


def _provider():
    return build_provider(get_runtime().settings)


def _wire(provider, oauth_client, *, txn: OAuthTransaction | None = None):
    """把父类依赖的存储与上游客户端替换成可观测替身。

    注意：必须走 provider 自己的 `_GuardedOAuthClient` 包装，
    否则 `_admit()`（身份裁决）不会被触发，测试就测不到真实链路。
    """
    from win_mcp.auth.provider import _GuardedOAuthClient

    txn = txn or _transaction()

    class _TxnStore:
        def __init__(self):
            self.deleted: list[str] = []

        async def get(self, key):
            return txn if key == txn.txn_id else None

        async def delete(self, key):
            self.deleted.append(key)

        async def put(self, **kwargs):  # pragma: no cover
            return None

    class _CodeStore:
        def __init__(self):
            self.puts: list[tuple[str, object]] = []
            self.deleted: list[str] = []

        async def put(self, *, key, value, ttl=None):
            self.puts.append((key, value))

        async def get(self, key):
            for stored_key, stored_value in self.puts:
                if stored_key == key:
                    return stored_value
            return None

        async def delete(self, key):
            self.deleted.append(key)

    provider._transaction_store = _TxnStore()
    provider._code_store = _CodeStore()
    # 绕过 consent 绑定 cookie 校验（该机制由 fastmcp 自身覆盖，另有专门测试）
    provider._require_authorization_consent = False
    provider._create_upstream_oauth_client = lambda: _GuardedOAuthClient(  # type: ignore[assignment]
        oauth_client, provider
    )

    async def fake_fetch_login(token: str):
        return oauth_client.login

    provider._fetch_login = fake_fetch_login  # type: ignore[assignment]
    return provider


def _request(code: str = "gho_code_once", txn_id: str = "txn-abc", **extra) -> Request:
    params = {"code": code, "state": txn_id, **extra}
    query = "&".join(f"{k}={v}" for k, v in params.items())
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/auth/callback",
        "query_string": query.encode(),
        "headers": [(b"host", b"mcp.example.ts.net")],
        "scheme": "https",
        "server": ("mcp.example.ts.net", 443),
        "client": ("127.0.0.1", 12345),
    }
    return Request(scope)


# ===================================================================== 核心回归
def test_callback_exchanges_code_exactly_once(workspace):
    """修复前：换票 2 次（第 2 次 bad_verification_code -> 500）。"""
    provider = _provider()
    client = _CountingOAuthClient(login="TestUser")
    _wire(provider, client)

    resp = asyncio.run(provider._handle_idp_callback(_request()))

    assert len(client.calls) == 1, (
        f"授权码只允许换票一次，实际 {len(client.calls)} 次：{client.calls}"
    )
    # 换票参数应带上透传的 PKCE verifier 与正确的 redirect_uri
    call = client.calls[0]
    assert call["code"] == "gho_code_once"
    assert call.get("code_verifier") == "verifier-forwarded-to-github"
    assert str(call["redirect_uri"]).endswith("/auth/callback")
    # 白名单放行：应 302 回 Gemini 的回调地址（带 FastMCP 自己的 code）
    assert resp.status_code == 302
    location = resp.headers["location"]
    assert location.startswith("https://oauth-redirect.googleusercontent.com/r/")
    assert "code=" in location and "state=state-xyz" in location


def test_callback_disallowed_login_returns_403_without_second_exchange(workspace):
    provider = _provider()
    client = _CountingOAuthClient(login="some-other-user")
    _wire(provider, client)

    resp = asyncio.run(provider._handle_idp_callback(_request()))

    assert len(client.calls) == 1, "拒绝路径同样只能换票一次"
    assert resp.status_code == 403
    body = resp.body.decode("utf-8")
    assert "some-other-user" in body
    assert "未被授权" in body
    # 父类可能先建了授权码，但拒绝后必须撤销，绝不能留给 Gemini
    issued = [k for k, _ in provider._code_store.puts]
    assert provider._code_store.deleted == issued, (
        f"未撤销授权码：issued={issued} deleted={provider._code_store.deleted}"
    )


def test_callback_403_case_insensitive_match(workspace):
    provider = _provider()
    client = _CountingOAuthClient(login="TESTUSER")
    _wire(provider, client)
    resp = asyncio.run(provider._handle_idp_callback(_request()))
    assert resp.status_code == 302


def test_callback_missing_login_denied(workspace):
    provider = _provider()
    client = _CountingOAuthClient(login=None)
    _wire(provider, client)
    resp = asyncio.run(provider._handle_idp_callback(_request()))
    assert resp.status_code == 403
    assert len(client.calls) == 1


def test_login_not_allowed_propagates_from_admit(workspace):
    provider = _provider()

    async def fake_login(token):
        return "intruder"

    provider._fetch_login = fake_login  # type: ignore[assignment]
    with pytest.raises(LoginNotAllowed) as exc:
        asyncio.run(provider._admit("gho_x"))
    assert exc.value.login == "intruder"


def test_admit_allows_listed_login(workspace):
    provider = _provider()

    async def fake_login(token):
        return "TestUser"

    provider._fetch_login = fake_login  # type: ignore[assignment]
    asyncio.run(provider._admit("gho_x"))  # 不抛异常即通过


def test_admit_no_token_is_denied(workspace):
    provider = _provider()
    with pytest.raises(LoginNotAllowed) as exc:
        asyncio.run(provider._admit(None))
    assert exc.value.login is None


# ===================================================================== 换票诊断
def test_exchange_diagnostics_are_redacted(workspace):
    provider = _provider()
    info = provider._exchange_diagnostics(
        {
            "code": "gho_secret_code_value",
            "code_verifier": "super-secret-verifier",
            "redirect_uri": "https://mcp.example.ts.net/auth/callback",
        }
    )
    dumped = str(info)
    assert "gho_secret_code_value" not in dumped, "code 明文不得出现在诊断信息里"
    assert "super-secret-verifier" not in dumped, "code_verifier 明文不得出现"
    assert "client-secret" not in dumped.lower()
    assert info["has_code"] is True
    assert info["has_code_verifier"] is True
    assert info["redirect_uri_matches_callback"] is True
    assert info["forward_pkce"] is True


def test_exchange_failure_is_logged_and_reraised(workspace):
    provider = _provider()

    class _Failing:
        def __init__(self):
            self.calls = 0

        async def fetch_token(self, **kwargs):
            self.calls += 1
            raise RuntimeError("bad_verification_code: the code is expired")

        async def aclose(self):
            return None

    client = _Failing()
    _wire(provider, client)

    resp = asyncio.run(provider._handle_idp_callback(_request()))
    # 父类换票失败 -> 500（保持 fastmcp 原有行为），但只尝试一次
    assert client.calls == 1
    assert resp.status_code == 500


def test_redirect_uri_mismatch_is_reported(workspace):
    provider = _provider()
    info = provider._exchange_diagnostics(
        {"code": "c", "redirect_uri": "https://evil.example.com/callback"}
    )
    assert info["redirect_uri_matches_callback"] is False


# ===================================================================== 纵深防御
def test_verifier_rejects_other_github_user(workspace):
    """非白名单账号即便拿到 token，后续请求也必须 401。"""
    from fastmcp.server.auth import AccessToken

    verifier = LoginAllowlistVerifier(allowed_logins=("testuser",), required_scopes=[])

    async def fake_super(token):
        import json as _json

        return AccessToken(
            token=token, client_id="gh", scopes=["user"], claims=_json.loads(token)
        )

    import fastmcp.server.auth.providers.github as gh_module

    original = gh_module.GitHubTokenVerifier.verify_token
    gh_module.GitHubTokenVerifier.verify_token = lambda self, tok: fake_super(tok)
    try:
        import json as _json

        ok = asyncio.run(verifier.verify_token(_json.dumps({"login": "TestUser"})))
        bad = asyncio.run(verifier.verify_token(_json.dumps({"login": "attacker"})))
        none = asyncio.run(verifier.verify_token(_json.dumps({})))
    finally:
        gh_module.GitHubTokenVerifier.verify_token = original

    assert ok is not None
    assert bad is None
    assert none is None


def test_provider_keeps_github_pkce_forwarding(workspace):
    """确认 fastmcp 3.4.13 默认 forward_pkce=True（透传给 GitHub 的 S256）。"""
    provider = _provider()
    assert provider._forward_pkce is True
    assert provider._redirect_path == "/auth/callback"
    assert provider._upstream_token_endpoint == "https://github.com/login/oauth/access_token"
    assert (
        provider._upstream_authorization_endpoint
        == "https://github.com/login/oauth/authorize"
    )


def test_upstream_authorize_url_contains_pkce_and_callback(workspace):
    provider = _provider()
    provider.set_mcp_path("/mcp/v1")
    txn = _transaction().model_dump()
    url = provider._build_upstream_authorize_url(txn["txn_id"], txn)

    assert url.startswith("https://github.com/login/oauth/authorize?")
    assert "code_challenge=" in url
    assert "code_challenge_method=S256" in url
    assert "redirect_uri=https%3A%2F%2Fmcp.example.ts.net%2Fauth%2Fcallback" in url
    assert f"state={txn['txn_id']}" in url
    assert "scope=user" in url


def test_extra_token_params_empty_by_default(workspace):
    """GitHub 不兼容 resource 参数，确认没有额外 param 被塞进换票请求。"""
    provider = _provider()
    assert provider._extra_token_params == {}


def test_require_consent_defaults_to_false_and_authorizes_directly(workspace, tmp_path, monkeypatch):
    """MCP_REQUIRE_CONSENT 默认 false，GET /authorize 直接 302 到 GitHub，跳过 /consent。"""
    import hashlib
    import base64
    from starlette.testclient import TestClient
    from win_mcp.main import AppBuilder

    monkeypatch.delenv("MCP_REQUIRE_CONSENT", raising=False)
    fresh = replace(load_settings(), state_dir=tmp_path / "state")
    assert fresh.require_consent is False

    builder = AppBuilder(fresh)
    with TestClient(builder.app) as client:
        reg = client.post(
            "/register",
            headers={"Host": "mcp.example.ts.net"},
            json={
                "client_name": "Google",
                "redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/proj-1"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
        )
        assert reg.status_code == 201
        cid = reg.json()["client_id"]

        verifier = "test-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        auth_resp = client.get(
            "/authorize",
            headers={"Host": "mcp.example.ts.net"},
            params={
                "client_id": cid,
                "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/proj-1",
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "google-state-1",
                "scope": "user",
            },
            follow_redirects=False,
        )
        assert auth_resp.status_code == 302
        assert auth_resp.headers["location"].startswith("https://github.com/login/oauth/authorize?")


def test_full_oauth_flow_with_redacted_diagnostics(workspace, tmp_path, monkeypatch):
    """DCR -> /authorize -> /auth/callback -> POST /token 全流程，并验证脱敏诊断日志。"""
    import base64
    import hashlib
    import json
    from urllib.parse import parse_qs, urlparse
    from starlette.testclient import TestClient
    import win_mcp.ops.audit as audit_mod
    from win_mcp.main import AppBuilder

    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit_mod, "AUDIT_PATH", audit_path)

    fresh = replace(load_settings(), state_dir=tmp_path / "state", require_consent=False)
    builder = AppBuilder(fresh)

    # 找到 AllowlistGitHubProvider 实例并替换为可控上游桩
    provider = builder.mcp.auth

    class _MockClient:
        def __init__(self):
            self.calls = 0

        async def fetch_token(self, **kwargs):
            self.calls += 1
            return {
                "access_token": "gho_super_secret_upstream_token",
                "token_type": "bearer",
                "scope": "user",
            }

        async def aclose(self):
            return None

    from win_mcp.auth.provider import _GuardedOAuthClient

    mock_client = _MockClient()
    provider._create_upstream_oauth_client = lambda: _GuardedOAuthClient(mock_client, provider)  # type: ignore[assignment]

    async def fake_login(token: str):
        return "TestUser"

    provider._fetch_login = fake_login  # type: ignore[assignment]

    with TestClient(builder.app) as client:
        reg = client.post(
            "/register",
            headers={"Host": "mcp.example.ts.net"},
            json={
                "client_name": "Google",
                "redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/proj-e2e"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
        )
        assert reg.status_code == 201
        cid = reg.json()["client_id"]

        verifier = "e2e-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        auth_resp = client.get(
            "/authorize",
            headers={"Host": "mcp.example.ts.net"},
            params={
                "client_id": cid,
                "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/proj-e2e",
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "google-state-e2e",
                "scope": "user",
            },
            follow_redirects=False,
        )
        assert auth_resp.status_code == 302
        txn_id = parse_qs(urlparse(auth_resp.headers["location"]).query)["state"][0]

        cb_resp = client.get(
            "/auth/callback",
            headers={"Host": "mcp.example.ts.net"},
            params={
                "code": "gh_code_once_secret",
                "iss": "https://github.com/login/oauth",
                "state": txn_id,
            },
            follow_redirects=False,
        )
        assert cb_resp.status_code == 302
        assert mock_client.calls == 1
        cb_loc = cb_resp.headers["location"]
        assert cb_loc.startswith("https://oauth-redirect.googleusercontent.com/r/proj-e2e?")
        cb_q = parse_qs(urlparse(cb_loc).query)
        assert "error" not in cb_q
        assert cb_q["state"] == ["google-state-e2e"]
        client_code = cb_q["code"][0]

        tok_resp = client.post(
            "/token",
            headers={"Host": "mcp.example.ts.net"},
            data={
                "grant_type": "authorization_code",
                "code": client_code,
                "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/proj-e2e",
                "client_id": cid,
                "code_verifier": verifier,
            },
        )
        assert tok_resp.status_code == 200
        tok_json = tok_resp.json()
        assert tok_json["token_type"] == "Bearer"
        assert tok_json["access_token"]

    audit_text = audit_path.read_text(encoding="utf-8")
    assert "gh_code_once_secret" not in audit_text
    assert verifier not in audit_text
    assert client_code not in audit_text
    assert "gho_super_secret_upstream_token" not in audit_text
    assert tok_json["access_token"] not in audit_text

    records = [json.loads(line) for line in audit_text.splitlines()]
    cb_exit = [r for r in records if r.get("stage") == "idp_callback_exit"]
    tok_ev = [r for r in records if r.get("stage") == "token_endpoint"]
    assert cb_exit and cb_exit[-1]["target_host"] == "oauth-redirect.googleusercontent.com"
    assert cb_exit[-1]["has_error"] is False
    assert set(cb_exit[-1]["query_param_names"]) == {"code", "state"}
    assert tok_ev and tok_ev[-1]["grant_type"] == "authorization_code"
    assert tok_ev[-1]["status_code"] == 200


def test_concurrent_callbacks_do_not_race_on_code_store(workspace):
    """并发回调不替换全局 _code_store，各自裁决并仅撤销被拒绝方的授权码。"""
    provider = _provider()

    class _ConcurrentClient:
        async def fetch_token(self, **kwargs):
            code = kwargs.get("code")
            await asyncio.sleep(0.02 if code == "code-allow" else 0.01)
            return {"access_token": f"tok-{code}", "token_type": "bearer", "scope": "user"}

        async def aclose(self):
            return None

    txn_allow = _transaction("txn-allow")
    txn_deny = _transaction("txn-deny")

    class _TxnStore:
        def __init__(self):
            self._data = {"txn-allow": txn_allow, "txn-deny": txn_deny}

        async def get(self, key):
            return self._data.get(key)

        async def delete(self, key):
            self._data.pop(key, None)

        async def put(self, **kwargs):
            return None

    class _CodeStore:
        def __init__(self):
            self.data = {}
            self.deleted = []

        async def put(self, *, key, value, ttl=None):
            self.data[key] = value

        async def get(self, key):
            return self.data.get(key)

        async def delete(self, key):
            self.deleted.append(key)
            self.data.pop(key, None)

    from win_mcp.auth.provider import _GuardedOAuthClient

    provider._transaction_store = _TxnStore()
    provider._code_store = _CodeStore()
    provider._require_authorization_consent = False
    provider._create_upstream_oauth_client = lambda: _GuardedOAuthClient(_ConcurrentClient(), provider)  # type: ignore[assignment]

    async def fake_fetch_login(token: str):
        return "TestUser" if token == "tok-code-allow" else "other-user"

    provider._fetch_login = fake_fetch_login  # type: ignore[assignment]

    async def run_both():
        return await asyncio.gather(
            provider._handle_idp_callback(_request("code-allow", "txn-allow")),
            provider._handle_idp_callback(_request("code-deny", "txn-deny")),
        )

    resp_allow, resp_deny = asyncio.run(run_both())
    assert resp_allow.status_code == 302
    assert resp_deny.status_code == 403
    assert len(provider._code_store.data) == 1
    assert len(provider._code_store.deleted) == 1


@pytest.mark.parametrize(
    ("exc_factory", "expected_status"),
    [
        ("timeout", 503),
        ("network", 502),
        ("http_500", 502),
        ("http_503", 503),
    ],
)
def test_callback_upstream_github_error_returns_502_or_503_not_403(
    workspace, monkeypatch, exc_factory, expected_status
):
    import httpx
    import win_mcp.auth.provider as ap_mod

    provider = _provider()
    client = _CountingOAuthClient(login="TestUser")
    _wire(provider, client)
    # 恢复真实 _fetch_login，并 stub AsyncClient.get
    provider._fetch_login = ap_mod.AllowlistGitHubProvider._fetch_login.__get__(provider)  # type: ignore[assignment]

    class _FakeAsyncClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, *args, **kwargs):
            if exc_factory == "timeout":
                raise httpx.ReadTimeout("timed out")
            if exc_factory == "network":
                raise httpx.ConnectError("connection reset")
            status = 500 if exc_factory == "http_500" else 503
            return httpx.Response(status_code=status, text="upstream error")

    monkeypatch.setattr(ap_mod.httpx, "AsyncClient", _FakeAsyncClient)

    resp = asyncio.run(provider._handle_idp_callback(_request()))
    assert resp.status_code == expected_status
    body = resp.body.decode("utf-8")
    assert "不在本 MCP Server 的白名单" not in body
    assert "上游 GitHub 验证暂时不可用" in body
    issued = [k for k, _ in provider._code_store.puts]
    assert provider._code_store.deleted == issued


# ===================================================================== Token 校验加固与 401 诊断
def test_verifier_single_user_request_reads_scopes_header(workspace):
    """缓存未命中时只发 1 次 GET /user 并直接读取 X-OAuth-Scopes，不额外请求 /user/repos。"""
    import httpx

    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(
            200,
            headers={"X-OAuth-Scopes": "user, read:user"},
            json={"id": 42, "login": "TestUser", "name": "Tester"},
        )

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            verifier = LoginAllowlistVerifier(
                allowed_logins=("testuser",),
                required_scopes=["user"],
                cache_ttl_seconds=300,
                http_client=client,
            )
            res = await verifier.verify_token("gho_single_req_token")
            assert res is not None
            assert res.claims["login"] == "TestUser"
            assert "user" in res.scopes
            # 第二次走内存缓存，不再回源
            res2 = await verifier.verify_token("gho_single_req_token")
            assert res2 is not None

    asyncio.run(run())
    assert seen_urls == ["https://api.github.com/user"]


def test_verifier_retries_once_on_transient_timeout(workspace):
    """上游 GitHub 首次超时时自动重试，第二次成功则正常放行。"""
    import httpx

    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise httpx.ReadTimeout("timed out")
        return httpx.Response(
            200,
            headers={"X-OAuth-Scopes": "user"},
            json={"id": 42, "login": "TestUser"},
        )

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            verifier = LoginAllowlistVerifier(
                allowed_logins=("testuser",),
                required_scopes=["user"],
                retry_delay_seconds=0.0,
                http_client=client,
            )
            return await verifier.verify_token("gho_retry_ok")

    res = asyncio.run(run())
    assert res is not None
    assert attempts == 2


def test_verifier_uses_stale_cache_on_transient_error_but_not_on_401(workspace, monkeypatch):
    """主缓存过期后：上游瞬时故障走 stale 兜底；上游明确 401 则立刻清除兜底并拒绝。"""
    import httpx
    import win_mcp.ops.audit as audit_mod

    recorded: list[dict] = []
    monkeypatch.setattr(audit_mod, "write_audit", lambda *a, **kw: recorded.append({"args": a, "kw": kw}))

    mode = "ok"

    def handler(request: httpx.Request) -> httpx.Response:
        if mode == "ok":
            return httpx.Response(
                200,
                headers={"X-OAuth-Scopes": "user"},
                json={"id": 42, "login": "TestUser"},
            )
        if mode == "timeout":
            raise httpx.ReadTimeout("github blip")
        if mode == "503":
            return httpx.Response(503, text="service unavailable")
        return httpx.Response(401, json={"message": "Bad credentials"})

    async def run():
        nonlocal mode
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            verifier = LoginAllowlistVerifier(
                allowed_logins=("testuser",),
                required_scopes=["user"],
                cache_ttl_seconds=None,  # 每次都回源，便于测试 stale 兜底
                stale_grace_seconds=3600,
                stale_backoff_seconds=0,  # 本用例只验证 stale/401 语义，显式关闭冷却
                background_refresh=False,
                retry_delay_seconds=0.0,
                http_client=client,
            )
            first = await verifier.verify_token("gho_stale_token")
            assert first is not None

            mode = "timeout"
            fallback_timeout = await verifier.verify_token("gho_stale_token")
            assert fallback_timeout is not None
            assert fallback_timeout.claims["login"] == "TestUser"

            mode = "503"
            fallback_503 = await verifier.verify_token("gho_stale_token")
            assert fallback_503 is not None

            # 上游明确 401：立即拒绝并清掉 stale 缓存
            mode = "401"
            rejected = await verifier.verify_token("gho_stale_token")
            assert rejected is None

            # 已被 401 清除后，即使再遇超时也不能再兜底
            mode = "timeout"
            after_evict = await verifier.verify_token("gho_stale_token")
            assert after_evict is None

    asyncio.run(run())
    codes = [entry["kw"].get("error_code") for entry in recorded]
    assert "GITHUB_VERIFY_STALE_FALLBACK" in codes
    assert "GITHUB_TOKEN_REJECTED" in codes
    assert "GITHUB_VERIFY_UPSTREAM_ERROR" in codes


def test_load_access_token_audits_redacted_failure_reasons(workspace, tmp_path, monkeypatch):
    """load_access_token 失败时必须写入脱敏阶段诊断，且绝不泄露明文 JWT。"""
    import time
    from dataclasses import replace
    from fastmcp.server.auth.oauth_proxy.models import JTIMapping, UpstreamTokenSet
    from win_mcp.settings import load_settings
    import win_mcp.ops.audit as audit_mod

    recorded: list[dict] = []
    monkeypatch.setattr(audit_mod, "write_audit", lambda *a, **kw: recorded.append({"args": a, "kw": kw}))

    isolated_settings = replace(load_settings(), state_dir=tmp_path / "oauth_state_diag")
    provider = build_provider(isolated_settings)
    provider.set_mcp_path("/mcp/v1")

    # 1. 非法 JWT
    bad_raw = "not-a-valid-jwt-secret-value-12345"
    assert asyncio.run(provider.load_access_token(bad_raw)) is None
    last = recorded[-1]["kw"]
    assert last["error_code"] == "JWT_VERIFY_FAILED"
    assert bad_raw not in str(last)

    # 2. 合法 JWT 但 JTI 不存在
    missing_jti_jwt = provider.jwt_issuer.issue_access_token(
        client_id="client-diag",
        scopes=["user"],
        jti="jti-missing-0001",
        expires_in=3600,
    )
    assert asyncio.run(provider.load_access_token(missing_jti_jwt)) is None
    last = recorded[-1]["kw"]
    assert last["error_code"] == "JTI_NOT_FOUND"
    assert last["client_id"] == "client-diag"
    assert last["extra"]["jti_prefix"] == "jti-miss"
    assert missing_jti_jwt not in str(last)

    # 3. JTI 与上游 Token 存在，但上游校验返回 None
    async def _seed_and_fail():
        await provider._upstream_token_store.put(
            key="up-diag",
            value=UpstreamTokenSet(
                upstream_token_id="up-diag",
                access_token="gho_upstream_secret_value",
                refresh_token=None,
                refresh_token_expires_at=None,
                expires_at=time.time() + 3600,
                token_type="Bearer",
                scope="user",
                client_id="client-diag",
                created_at=time.time(),
                raw_token_data={"access_token": "gho_upstream_secret_value"},
            ),
            ttl=3600,
        )
        await provider._jti_mapping_store.put(
            key="jti-present-0002",
            value=JTIMapping(jti="jti-present-0002", upstream_token_id="up-diag", created_at=time.time()),
            ttl=3600,
        )

        class _AlwaysNoneVerifier:
            required_scopes = ["user"]
            base_url = None

            async def verify_token(self, token: str):
                return None

        provider._token_validator = _AlwaysNoneVerifier()
        jwt_ok = provider.jwt_issuer.issue_access_token(
            client_id="client-diag",
            scopes=["user"],
            jti="jti-present-0002",
            expires_in=3600,
        )
        return await provider.load_access_token(jwt_ok)

    assert asyncio.run(_seed_and_fail()) is None
    last = recorded[-1]["kw"]
    assert last["error_code"] == "UPSTREAM_VERIFY_FAILED"
    assert last["extra"]["jti_prefix"] == "jti-pres"
    assert "gho_upstream_secret_value" not in str(last)


def test_verifier_proxy_and_fallback_to_direct_on_proxy_error(workspace, monkeypatch):
    """配置代理时优先走代理；代理连接失败时自动回退直连并放行。"""
    import httpx
    import win_mcp.auth.provider as ap_mod

    used_proxies: list[str | None] = []

    class _FakeAsyncClient:
        def __init__(self, *args, **kwargs) -> None:
            self.proxy = kwargs.get("proxy")
            used_proxies.append(self.proxy)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, *args, **kwargs):
            if self.proxy is not None:
                raise httpx.ProxyError("local proxy offline")
            return httpx.Response(
                200,
                headers={"X-OAuth-Scopes": "user"},
                json={"id": 42, "login": "TestUser"},
            )

    monkeypatch.setattr(ap_mod.httpx, "AsyncClient", _FakeAsyncClient)

    proxy_url = "http://" + "127.0.0.1:7897"
    verifier = LoginAllowlistVerifier(
        allowed_logins=("testuser",),
        required_scopes=["user"],
        proxy=proxy_url,
        retry_delay_seconds=0.0,
    )
    res, source, _ = asyncio.run(verifier.verify_token_with_diag("gho_proxy_fallback_token"))
    assert res is not None
    assert res.claims["login"] == "TestUser"
    assert source == "upstream_ok"
    assert used_proxies == [proxy_url, None]


def test_verifier_persistent_stale_cache_survives_restart_and_evicts_on_401(tmp_path):
    """模拟重启（新建 Verifier 实例共享加密存储）：遇上游超时命中持久化兜底；遇 401 立即清除。"""
    import httpx
    from win_mcp.auth.state import build_state_store
    from win_mcp.settings import load_settings

    settings = replace(
        load_settings(),
        state_dir=tmp_path / "state",
        jwt_signing_key="test-persistent-stale-key-0123456789abcdef",
    )
    store = build_state_store(settings)

    mode = "ok"

    def handler(request: httpx.Request) -> httpx.Response:
        if mode == "ok":
            return httpx.Response(
                200,
                headers={"X-OAuth-Scopes": "user"},
                json={"id": 42, "login": "TestUser"},
            )
        if mode == "timeout":
            raise httpx.ReadTimeout("upstream down after restart")
        return httpx.Response(401, json={"message": "Bad credentials"})

    async def run():
        nonlocal mode
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client_a:
            verifier_a = LoginAllowlistVerifier(
                allowed_logins=("testuser",),
                required_scopes=["user"],
                cache_ttl_seconds=300,
                stale_grace_seconds=86400,
                retry_delay_seconds=0.0,
                stale_store=store,
                http_client=client_a,
            )
            first, src1, _ = await verifier_a.verify_token_with_diag("gho_restart_stale_token")
            assert first is not None
            assert src1 == "upstream_ok"

        # 模拟重启：全新 Verifier 实例（内存缓存为空），且上游 GitHub 恰好超时
        mode = "timeout"
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client_b:
            verifier_b = LoginAllowlistVerifier(
                allowed_logins=("testuser",),
                required_scopes=["user"],
                cache_ttl_seconds=300,
                stale_grace_seconds=86400,
                stale_backoff_seconds=0,  # 本用例紧接着要验证 401 立即生效，故关闭冷却
                background_refresh=False,
                retry_delay_seconds=0.0,
                stale_store=store,
                http_client=client_b,
            )
            fallback, src2, _ = await verifier_b.verify_token_with_diag("gho_restart_stale_token")
            assert fallback is not None
            assert fallback.claims["login"] == "TestUser"
            assert src2 == "stale_cache"

            # 上游恢复并明确返回 401：必须拒绝并清除持久化兜底
            mode = "401"
            rejected, src3, _ = await verifier_b.verify_token_with_diag("gho_restart_stale_token")
            assert rejected is None
            assert src3 == "upstream_http_401"

        # 再模拟一次重启：已被 401 清除后遇超时不得再命中兜底
        mode = "timeout"
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client_c:
            verifier_c = LoginAllowlistVerifier(
                allowed_logins=("testuser",),
                required_scopes=["user"],
                cache_ttl_seconds=300,
                stale_grace_seconds=86400,
                retry_delay_seconds=0.0,
                stale_store=store,
                http_client=client_c,
            )
            after_evict, src4, _ = await verifier_c.verify_token_with_diag("gho_restart_stale_token")
            assert after_evict is None
            assert src4 == "upstream_error"

    asyncio.run(run())


def test_settings_validates_github_proxy_and_timeout(monkeypatch):
    from win_mcp.settings import SettingsError, load_settings

    proxy_url = "http://" + "127.0.0.1:7897"
    monkeypatch.setenv("MCP_GITHUB_PROXY", proxy_url)
    monkeypatch.setenv("MCP_GITHUB_VERIFY_TIMEOUT_SECONDS", "4.5")
    monkeypatch.setenv("MCP_GITHUB_VERIFY_STALE_SECONDS", "43200")
    s = load_settings()
    assert s.github_proxy == proxy_url
    assert s.github_verify_timeout_seconds == 4.5
    assert s.github_verify_stale_seconds == 43200

    monkeypatch.setenv("MCP_GITHUB_PROXY", "invalid-proxy-no-scheme")
    with pytest.raises(SettingsError):
        load_settings()

    monkeypatch.delenv("MCP_GITHUB_PROXY", raising=False)
    monkeypatch.setenv("MCP_GITHUB_VERIFY_TIMEOUT_SECONDS", "0")
    with pytest.raises(SettingsError):
        load_settings()


# ===================================================================== 退避冷却 / Singleflight / 代理降级
def test_verifier_stale_backoff_cooldown_skips_upstream(workspace):
    """stale 兜底后进入冷却：冷却期内直接毫秒级命中兜底，不再触发任何上游 HTTP。"""
    import httpx

    calls = 0
    mode = {"value": "ok"}

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if mode["value"] == "ok":
            return httpx.Response(
                200,
                headers={"X-OAuth-Scopes": "user"},
                json={"id": 42, "login": "TestUser"},
            )
        raise httpx.ConnectError("")

    token = "gho_cooldown_token"

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            verifier = LoginAllowlistVerifier(
                allowed_logins=("testuser",),
                required_scopes=["user"],
                cache_ttl_seconds=None,
                stale_grace_seconds=3600,
                stale_backoff_seconds=60,
                stale_backoff_max_seconds=300,
                max_attempts=1,  # 让“冷却期满只探测一次”对应 1 次 HTTP
                total_timeout_seconds=1.0,
                connect_timeout_seconds=0.2,
                background_refresh=False,
                retry_delay_seconds=0.0,
                http_client=client,
            )
            first, src0, _ = await verifier.verify_token_with_diag(token)
            assert first is not None and src0 == "upstream_ok"
            assert calls == 1

            mode["value"] = "fail"
            fallback, src1, _ = await verifier.verify_token_with_diag(token)
            assert fallback is not None and src1 == "stale_cache"
            calls_after_fallback = calls
            assert calls_after_fallback == 2  # 1 次成功 + 1 次失败探测

            fp = verifier._token_fingerprint(token)
            assert verifier._backoff[fp].failures == 1
            remaining = verifier._backoff[fp].cooldown_until - time.monotonic()
            assert 55 < remaining <= 60.5

            # 冷却期内：直接 stale_cache_cooldown，不再回源
            for _ in range(3):
                again, src2, elapsed2 = await verifier.verify_token_with_diag(token)
                assert again is not None
                assert src2 == "stale_cache_cooldown"
                assert elapsed2 < 200
            assert calls == calls_after_fallback

            # 冷却期满只放行一次探测：失败则进入下一轮（120s）冷却
            verifier._backoff[fp].cooldown_until = time.monotonic() - 0.01
            probe, src3, _ = await verifier.verify_token_with_diag(token)
            assert probe is not None and src3 == "stale_cache"
            assert calls == calls_after_fallback + 1
            assert verifier._backoff[fp].failures == 2
            remaining = verifier._backoff[fp].cooldown_until - time.monotonic()
            assert 115 < remaining <= 121

            # 新一轮冷却内仍然不回源
            probe2, src4, _ = await verifier.verify_token_with_diag(token)
            assert probe2 is not None and src4 == "stale_cache_cooldown"
            assert calls == calls_after_fallback + 1

    asyncio.run(run())


def test_verifier_singleflight_coalesces_concurrent_same_token(workspace):
    """同一 Token 的 6 个并发校验只触发 1 次上游 HTTP（避免握手阶段各自白等超时）。"""
    import httpx

    calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        await asyncio.sleep(0.15)
        return httpx.Response(
            200,
            headers={"X-OAuth-Scopes": "user"},
            json={"id": 42, "login": "TestUser"},
        )

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            verifier = LoginAllowlistVerifier(
                allowed_logins=("testuser",),
                required_scopes=["user"],
                cache_ttl_seconds=None,  # 关闭内存缓存，确认合并的是“回源”而不是缓存
                retry_delay_seconds=0.0,
                http_client=client,
            )
            tasks = [
                asyncio.create_task(verifier.verify_token_with_diag("gho_singleflight"))
                for _ in range(6)
            ]
            return await asyncio.gather(*tasks)

    results = asyncio.run(run())
    assert calls == 1
    assert all(result is not None for result, _, _ in results)
    assert {source for _, source, _ in results} == {"upstream_ok"}


def test_verifier_cooldown_expires_then_recovers_and_clears_backoff(workspace):
    """冷却期满后上游恢复：探测成功、退避清零并刷新正常缓存。"""
    import httpx

    calls = 0
    mode = {"value": "ok"}

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if mode["value"] == "ok":
            return httpx.Response(
                200,
                headers={"X-OAuth-Scopes": "user"},
                json={"id": 42, "login": "TestUser"},
            )
        raise httpx.ConnectError("")

    token = "gho_recovery_token"

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            verifier = LoginAllowlistVerifier(
                allowed_logins=("testuser",),
                required_scopes=["user"],
                cache_ttl_seconds=300,
                stale_grace_seconds=3600,
                stale_backoff_seconds=0.3,
                stale_backoff_max_seconds=0.3,
                total_timeout_seconds=1.0,
                connect_timeout_seconds=0.2,
                background_refresh=False,
                retry_delay_seconds=0.0,
                http_client=client,
            )
            first, src0, _ = await verifier.verify_token_with_diag(token)
            assert first is not None and src0 == "upstream_ok"

            # 让正常缓存过期，强制回源并触发 stale 兜底
            for entry in verifier._cache._entries.values():
                entry.expires_at = 0.0
            mode["value"] = "fail"
            fallback, src1, _ = await verifier.verify_token_with_diag(token)
            assert fallback is not None and src1 == "stale_cache"
            cooled, src2, _ = await verifier.verify_token_with_diag(token)
            assert cooled is not None and src2 == "stale_cache_cooldown"

            await asyncio.sleep(0.4)
            mode["value"] = "ok"
            recovered, src3, _ = await verifier.verify_token_with_diag(token)
            assert recovered is not None and src3 == "upstream_ok"
            fp = verifier._token_fingerprint(token)
            assert fp not in verifier._backoff

            # 正常缓存已刷新：下一次直接命中内存缓存
            cached, src4, _ = await verifier.verify_token_with_diag(token)
            assert cached is not None and src4 == "memory_cache"

    asyncio.run(run())


def test_verifier_cooldown_rejects_when_stale_grace_exceeded(workspace):
    """冷却期内但 stale 已超宽限期：fail-closed 拒绝且不再回源阻塞。"""
    import httpx

    calls = 0
    mode = {"value": "ok"}

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if mode["value"] == "ok":
            return httpx.Response(
                200,
                headers={"X-OAuth-Scopes": "user"},
                json={"id": 42, "login": "TestUser"},
            )
        raise httpx.ConnectError("")

    token = "gho_stale_grace_token"

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            verifier = LoginAllowlistVerifier(
                allowed_logins=("testuser",),
                required_scopes=["user"],
                cache_ttl_seconds=None,
                stale_grace_seconds=60,
                stale_backoff_seconds=60,
                total_timeout_seconds=1.0,
                connect_timeout_seconds=0.2,
                background_refresh=False,
                retry_delay_seconds=0.0,
                http_client=client,
            )
            first, src0, _ = await verifier.verify_token_with_diag(token)
            assert first is not None and src0 == "upstream_ok"
            mode["value"] = "fail"
            fallback, src1, _ = await verifier.verify_token_with_diag(token)
            assert fallback is not None and src1 == "stale_cache"

            # 把兜底缓存“变老”到超过 60s 宽限期
            fp = verifier._token_fingerprint(token)
            cached_token, _ = verifier._stale_cache[fp]
            verifier._stale_cache[fp] = (cached_token, time.time() - 3600)

            calls_before = calls
            denied, src2, elapsed2 = await verifier.verify_token_with_diag(token)
            assert denied is None
            assert src2 == "stale_expired_cooldown"
            assert calls == calls_before  # 冷却期内不再回源
            assert elapsed2 < 200

    asyncio.run(run())


def test_verifier_proxy_skip_window_after_connection_failure(workspace, monkeypatch):
    """代理连接失败后：短期跳过代理直连；冷却期满才重新探测代理。"""
    import httpx
    import win_mcp.auth.provider as ap_mod

    used_proxies: list[str | None] = []

    class _FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            self.proxy = kwargs.get("proxy")
            used_proxies.append(self.proxy)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, *args, **kwargs):
            if self.proxy is not None:
                raise httpx.ConnectError("proxy unreachable")
            return httpx.Response(
                200,
                headers={"X-OAuth-Scopes": "user"},
                json={"id": 42, "login": "TestUser"},
            )

    monkeypatch.setattr(ap_mod.httpx, "AsyncClient", _FakeAsyncClient)
    proxy_url = "http://" + "127.0.0.1:7897"
    token = "gho_proxy_skip_token"

    async def run():
        verifier = LoginAllowlistVerifier(
            allowed_logins=("testuser",),
            required_scopes=["user"],
            cache_ttl_seconds=None,
            proxy=proxy_url,
            proxy_cooldown_seconds=60,
            background_refresh=False,
            retry_delay_seconds=0.0,
        )
        first, src1, _ = await verifier.verify_token_with_diag(token)
        assert first is not None and src1 == "upstream_ok"
        assert used_proxies == [proxy_url, None]
        assert verifier._proxy_skip_until > time.monotonic()

        second, src2, _ = await verifier.verify_token_with_diag(token)
        assert second is not None and src2 == "upstream_ok"
        assert used_proxies == [proxy_url, None, None]  # 冷却期内不再尝试代理

        verifier._proxy_skip_until = 0.0  # 模拟冷却期满，允许一次代理探测
        third, src3, _ = await verifier.verify_token_with_diag(token)
        assert third is not None and src3 == "upstream_ok"
        assert used_proxies[-2:] == [proxy_url, None]

    asyncio.run(run())


def test_settings_github_verify_hardening_knobs(monkeypatch):
    from win_mcp.settings import SettingsError, load_settings

    for name in (
        "MCP_GITHUB_VERIFY_CACHE_SECONDS",
        "MCP_GITHUB_VERIFY_TIMEOUT_SECONDS",
        "MCP_GITHUB_VERIFY_STALE_SECONDS",
        "MCP_GITHUB_VERIFY_STALE_BACKOFF_SECONDS",
        "MCP_GITHUB_VERIFY_STALE_BACKOFF_MAX_SECONDS",
        "MCP_GITHUB_VERIFY_PROXY_COOLDOWN_SECONDS",
        "MCP_GITHUB_VERIFY_CONNECT_TIMEOUT_SECONDS",
        "MCP_GITHUB_VERIFY_TOTAL_TIMEOUT_SECONDS",
        "MCP_GITHUB_VERIFY_BG_CONNECT_TIMEOUT_SECONDS",
        "MCP_GITHUB_VERIFY_BG_TOTAL_TIMEOUT_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)

    s = load_settings()
    assert s.github_verify_cache_seconds == 14400
    assert s.github_verify_timeout_seconds == 5.0
    assert s.github_verify_stale_seconds == 604800
    assert s.github_verify_stale_backoff_seconds == 60
    assert s.github_verify_stale_backoff_max_seconds == 300
    assert s.github_verify_proxy_cooldown_seconds == 60
    assert s.github_verify_connect_timeout_seconds == 2.0
    assert s.github_verify_total_timeout_seconds == 6.0
    assert s.github_verify_bg_connect_timeout_seconds == 6.0
    assert s.github_verify_bg_total_timeout_seconds == 15.0

    monkeypatch.setenv("MCP_GITHUB_VERIFY_BG_CONNECT_TIMEOUT_SECONDS", "0")
    with pytest.raises(SettingsError):
        load_settings()
    monkeypatch.delenv("MCP_GITHUB_VERIFY_BG_CONNECT_TIMEOUT_SECONDS", raising=False)

    monkeypatch.setenv("MCP_GITHUB_VERIFY_BG_TOTAL_TIMEOUT_SECONDS", "0")
    with pytest.raises(SettingsError):
        load_settings()
    monkeypatch.delenv("MCP_GITHUB_VERIFY_BG_TOTAL_TIMEOUT_SECONDS", raising=False)

    monkeypatch.setenv("MCP_GITHUB_VERIFY_STALE_BACKOFF_SECONDS", "0")
    s2 = load_settings()
    assert s2.github_verify_stale_backoff_seconds == 0
    assert s2.github_verify_stale_backoff_max_seconds == 0

    monkeypatch.setenv("MCP_GITHUB_VERIFY_CONNECT_TIMEOUT_SECONDS", "0")
    with pytest.raises(SettingsError):
        load_settings()

    monkeypatch.setenv("MCP_GITHUB_VERIFY_CONNECT_TIMEOUT_SECONDS", "2")
    monkeypatch.setenv("MCP_GITHUB_VERIFY_BG_CONNECT_TIMEOUT_SECONDS", "7.5")
    monkeypatch.setenv("MCP_GITHUB_VERIFY_BG_TOTAL_TIMEOUT_SECONDS", "18")
    monkeypatch.setenv("MCP_GITHUB_VERIFY_BACKGROUND_REFRESH", "false")
    s3 = load_settings()
    assert s3.github_verify_background_refresh is False
    assert s3.github_verify_bg_connect_timeout_seconds == 7.5
    assert s3.github_verify_bg_total_timeout_seconds == 18.0
    prov = build_provider(s3)
    assert prov._token_validator._bg_connect_timeout_seconds == 7.5
    assert prov._token_validator._bg_total_timeout_seconds == 18.0


def test_verifier_rejects_insufficient_scopes_and_non_allowlist_without_unpack_error(workspace):
    """回归：scope 不足与白名单拒绝必须干净返回 2 元组并清除 stale，不得抛解包 ValueError。"""
    import httpx

    mode = {"value": "ok"}

    def handler(request: httpx.Request) -> httpx.Response:
        if mode["value"] == "ok":
            return httpx.Response(
                200,
                headers={"X-OAuth-Scopes": "user"},
                json={"id": 42, "login": "TestUser"},
            )
        if mode["value"] == "bad_scope":
            return httpx.Response(
                200,
                headers={"X-OAuth-Scopes": "gist"},
                json={"id": 42, "login": "TestUser"},
            )
        return httpx.Response(
            200,
            headers={"X-OAuth-Scopes": "user"},
            json={"id": 99, "login": "intruder"},
        )

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            verifier = LoginAllowlistVerifier(
                allowed_logins=("testuser",),
                required_scopes=["user"],
                cache_ttl_seconds=None,
                stale_grace_seconds=3600,
                background_refresh=False,
                retry_delay_seconds=0.0,
                http_client=client,
            )
            ok, src_ok, _ = await verifier.verify_token_with_diag("gho_scope_token")
            assert ok is not None and src_ok == "upstream_ok"

            mode["value"] = "bad_scope"
            res_scope, src_scope, _ = await verifier.verify_token_with_diag("gho_scope_token")
            assert res_scope is None
            assert src_scope == "insufficient_scopes"
            assert verifier._token_fingerprint("gho_scope_token") not in verifier._stale_cache

            mode["value"] = "ok"
            ok2, _, _ = await verifier.verify_token_with_diag("gho_allow_token")
            assert ok2 is not None
            mode["value"] = "bad_login"
            res_login, src_login, _ = await verifier.verify_token_with_diag("gho_allow_token")
            assert res_login is None
            assert src_login == "allowlist_denied"
            assert verifier._token_fingerprint("gho_allow_token") not in verifier._stale_cache

    asyncio.run(run())


@pytest.mark.parametrize(
    "exc_cls",
    [
        lambda: __import__("httpx").ReadTimeout("proxy node stalled"),
        lambda: __import__("httpx").RemoteProtocolError("proxy reset"),
    ],
)
def test_verifier_proxy_skip_triggers_on_read_timeout_and_protocol_error(
    workspace, monkeypatch, exc_cls
):
    """本地代理端口在线但节点假死（ReadTimeout / RemoteProtocolError）同样触发代理跳过冷却并直连。"""
    import httpx
    import win_mcp.auth.provider as ap_mod

    used_proxies: list[str | None] = []

    class _FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            self.proxy = kwargs.get("proxy")
            used_proxies.append(self.proxy)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, *args, **kwargs):
            if self.proxy is not None:
                raise exc_cls()
            return httpx.Response(
                200,
                headers={"X-OAuth-Scopes": "user"},
                json={"id": 42, "login": "TestUser"},
            )

    monkeypatch.setattr(ap_mod.httpx, "AsyncClient", _FakeAsyncClient)
    proxy_url = "http://" + "127.0.0.1:7897"

    async def run():
        verifier = LoginAllowlistVerifier(
            allowed_logins=("testuser",),
            required_scopes=["user"],
            cache_ttl_seconds=None,
            proxy=proxy_url,
            proxy_cooldown_seconds=60,
            background_refresh=False,
            retry_delay_seconds=0.0,
        )
        res, src, _ = await verifier.verify_token_with_diag("gho_proxy_rt")
        assert res is not None and src == "upstream_ok"
        assert used_proxies == [proxy_url, None]
        assert verifier._proxy_skip_until > time.monotonic()

    asyncio.run(run())


def test_verifier_background_swr_nonblocking_refresh_backoff_and_401_eviction(tmp_path):
    """非阻塞后台 SWR：主缓存过期或重启后毫秒放行，并发合并单次后台刷新，遇超时退避、遇 401 驱逐。"""
    import httpx
    from win_mcp.auth.state import build_state_store
    from win_mcp.settings import load_settings

    settings = replace(
        load_settings(),
        state_dir=tmp_path / "state_swr",
        jwt_signing_key="test-swr-key-0123456789abcdef0123456789",
    )
    store = build_state_store(settings)
    calls = 0
    mode = {"value": "ok"}

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        await asyncio.sleep(0.12)
        if mode["value"] == "ok":
            return httpx.Response(
                200,
                headers={"X-OAuth-Scopes": "user"},
                json={"id": 42, "login": "TestUser"},
            )
        if mode["value"] == "timeout":
            raise httpx.ReadTimeout("upstream slow")
        return httpx.Response(401, json={"message": "Bad credentials"})

    token = "gho_swr_token"

    async def run():
        # 1) 首次无缓存：同步回源并落盘 stale
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client_a:
            v1 = LoginAllowlistVerifier(
                allowed_logins=("testuser",),
                required_scopes=["user"],
                cache_ttl_seconds=300,
                stale_grace_seconds=86400,
                background_refresh=True,
                stale_store=store,
                http_client=client_a,
            )
            res1, src1, _ = await v1.verify_token_with_diag(token)
            assert res1 is not None and src1 == "upstream_ok"
            assert calls == 1

        # 2) 模拟重启（全新 Verifier，内存缓存为空但持久化 stale 有效）：
        #    4 个并发请求应立刻毫秒放行（stale_cache_swr），且后台只合并触发 1 次上游刷新
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client_b:
            v2 = LoginAllowlistVerifier(
                allowed_logins=("testuser",),
                required_scopes=["user"],
                cache_ttl_seconds=300,
                stale_grace_seconds=86400,
                stale_backoff_seconds=60,
                background_refresh=True,
                retry_delay_seconds=0.0,
                max_attempts=1,
                stale_store=store,
                http_client=client_b,
            )
            t0 = time.monotonic()
            results = await asyncio.gather(
                *(v2.verify_token_with_diag(token) for _ in range(4))
            )
            elapsed_ms = (time.monotonic() - t0) * 1000
            assert elapsed_ms < 80
            assert all(tok is not None and src == "stale_cache_swr" for tok, src, _ in results)
            await v2.wait_inflight()
            assert calls == 2

            # 后台刷新成功后主缓存已更新，下一次直接命中 memory_cache
            cached, src_c, _ = await v2.verify_token_with_diag(token)
            assert cached is not None and src_c == "memory_cache"
            assert calls == 2

            # 3) 过期后遇上游超时：立刻放行 stale_cache_swr，后台失败后进入退避冷却
            for entry in v2._cache._entries.values():
                entry.expires_at = 0.0
            mode["value"] = "timeout"
            swr_tok, swr_src, swr_ms = await v2.verify_token_with_diag(token)
            assert swr_tok is not None and swr_src == "stale_cache_swr" and swr_ms < 80
            await v2.wait_inflight()
            assert calls == 3
            cd_tok, cd_src, _ = await v2.verify_token_with_diag(token)
            assert cd_tok is not None and cd_src == "stale_cache_cooldown"
            assert calls == 3

            # 4) 冷却期满后上游明确 401：后台立刻驱逐 stale 缓存，随后请求 fail-closed 拒绝
            fp = v2._token_fingerprint(token)
            v2._backoff[fp].cooldown_until = time.monotonic() - 0.01
            mode["value"] = "401"
            _, swr_src2, _ = await v2.verify_token_with_diag(token)
            assert swr_src2 == "stale_cache_swr"
            await v2.wait_inflight()
            assert fp not in v2._stale_cache
            denied, denied_src, _ = await v2.verify_token_with_diag(token)
            assert denied is None and denied_src == "upstream_http_401"

    asyncio.run(run())


def test_verifier_background_swr_uses_relaxed_timeout_budget_and_clean_reason(
    workspace, monkeypatch
):
    """后台 SWR 刷新使用独立宽松超时预算，失败审计携带 mode=background_swr 且无空尾缀。"""
    import httpx
    import win_mcp.auth.provider as ap_mod
    import win_mcp.ops.audit as audit_mod

    observed_timeouts: list[httpx.Timeout] = []
    mode = {"value": "ok"}
    recorded_audits: list[dict] = []

    def fake_write_audit(event: str, **kw):
        recorded_audits.append({"event": event, **kw})

    monkeypatch.setattr(audit_mod, "write_audit", fake_write_audit)

    class _RecordingClient:
        def __init__(self, *args, **kwargs):
            observed_timeouts.append(kwargs["timeout"])

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, *args, **kwargs):
            if mode["value"] == "ok":
                return httpx.Response(
                    200,
                    headers={"X-OAuth-Scopes": "user"},
                    json={"id": 42, "login": "TestUser"},
                )
            raise httpx.ConnectTimeout("")

    monkeypatch.setattr(ap_mod.httpx, "AsyncClient", _RecordingClient)

    async def run():
        verifier = LoginAllowlistVerifier(
            allowed_logins=("testuser",),
            required_scopes=["user"],
            cache_ttl_seconds=300,
            timeout_seconds=3.0,
            connect_timeout_seconds=1.5,
            total_timeout_seconds=4.0,
            bg_connect_timeout_seconds=6.0,
            bg_total_timeout_seconds=15.0,
            max_attempts=1,
            background_refresh=True,
            retry_delay_seconds=0.0,
        )
        # 1) 首次同步前台校验：使用紧缩预算
        tok1, src1, _ = await verifier.verify_token_with_diag("gho_bg_budget_tok")
        assert tok1 is not None and src1 == "upstream_ok"
        assert len(observed_timeouts) == 1
        assert observed_timeouts[0].connect == pytest.approx(1.5)
        assert observed_timeouts[0].read == pytest.approx(3.0)

        # 2) 主缓存过期后触发后台 SWR：使用宽松预算，遇空消息 ConnectTimeout 干净落盘
        for entry in verifier._cache._entries.values():
            entry.expires_at = 0.0
        mode["value"] = "timeout"
        tok2, src2, _ = await verifier.verify_token_with_diag("gho_bg_budget_tok")
        assert tok2 is not None and src2 == "stale_cache_swr"
        await verifier.wait_inflight()

        assert len(observed_timeouts) == 2
        assert observed_timeouts[1].connect == pytest.approx(6.0)
        assert observed_timeouts[1].read >= 8.0

    asyncio.run(run())
    stale_audits = [
        a for a in recorded_audits if a.get("error_code") == "GITHUB_VERIFY_STALE_FALLBACK"
    ]
    assert stale_audits
    extra = stale_audits[-1]["extra"]
    assert extra["mode"] == "background_swr"
    assert extra["reason"] == "ConnectTimeout"


def test_guarded_oauth_client_retries_connect_error_only_never_read_timeout(workspace):
    """换票仅在建连前异常时安全重试 1 次（含代理切直连），绝不对 ReadTimeout 重发一次性 code。"""
    import httpx
    from win_mcp.auth.provider import _GuardedOAuthClient

    provider = _provider()

    # 1) 无代理 ConnectTimeout -> 重试 1 次成功
    class _FlakyConnectClient:
        def __init__(self):
            self.calls = 0

        async def fetch_token(self, **kwargs):
            self.calls += 1
            if self.calls == 1:
                raise httpx.ConnectTimeout("tcp connect stalled")
            return {"access_token": "gho_after_retry", "token_type": "bearer"}

    flaky = _FlakyConnectClient()
    guarded = _GuardedOAuthClient(flaky, provider, proxy_used=False, retry_delay_seconds=0.0)
    tokens = asyncio.run(guarded.fetch_token(code="once_1"))
    assert tokens["access_token"] == "gho_after_retry"
    assert flaky.calls == 2

    # 2) ReadTimeout -> 服务端可能已消费 code，严禁重试
    class _ReadTimeoutClient:
        def __init__(self):
            self.calls = 0

        async def fetch_token(self, **kwargs):
            self.calls += 1
            raise httpx.ReadTimeout("slow response after send")

    rt_client = _ReadTimeoutClient()
    guarded_rt = _GuardedOAuthClient(rt_client, provider, proxy_used=False, retry_delay_seconds=0.0)
    with pytest.raises(httpx.ReadTimeout):
        asyncio.run(guarded_rt.fetch_token(code="once_2"))
    assert rt_client.calls == 1

    # 3) 代理建连失败 -> 触发 proxy_skip 并切直连重试 1 次成功
    class _ProxyFailClient:
        async def fetch_token(self, **kwargs):
            raise httpx.ProxyError("proxy dead")

    class _DirectOkClient:
        def __init__(self):
            self.calls = 0

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def fetch_token(self, **kwargs):
            self.calls += 1
            return {"access_token": "gho_direct_ok", "token_type": "bearer"}

    direct_ok = _DirectOkClient()
    provider._create_direct_upstream_oauth_client = lambda: direct_ok  # type: ignore[assignment]
    guarded_proxy = _GuardedOAuthClient(
        _ProxyFailClient(), provider, proxy_used=True, retry_delay_seconds=0.0
    )
    tokens_p = asyncio.run(guarded_proxy.fetch_token(code="once_3"))
    assert tokens_p["access_token"] == "gho_direct_ok"
    assert direct_ok.calls == 1
    assert provider._token_validator._proxy_skip_until > time.monotonic()


def test_fetch_login_retries_transient_error_and_primes_verifier_cache(workspace, monkeypatch):
    """登录回调查询 /user 遇瞬时故障自动重试，白名单放行后直接预热主缓存与持久化 stale。"""
    import httpx
    import win_mcp.auth.provider as ap_mod

    provider = _provider()
    provider._login_retry_delay_seconds = 0.0  # type: ignore[attr-defined]
    calls = 0
    seen_timeouts: list[httpx.Timeout] = []

    class _FlakyUserClient:
        def __init__(self, *args, **kwargs):
            seen_timeouts.append(kwargs["timeout"])

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, *args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise httpx.ConnectTimeout("first handshake dropped")
            return httpx.Response(
                200,
                headers={"X-OAuth-Scopes": "user"},
                json={"id": 42, "login": "TestUser", "name": "Tester"},
            )

    monkeypatch.setattr(ap_mod.httpx, "AsyncClient", _FlakyUserClient)

    async def run():
        login = await provider._fetch_login("gho_primed_on_login")
        assert login == "TestUser"
        assert calls == 2
        assert seen_timeouts[0].connect >= 4.0
        assert seen_timeouts[0].read >= 8.0

        # 紧接着走 verifier：必须直接命中 memory_cache，不再产生第 3 次 HTTP
        tok, src, _ = await provider._token_validator.verify_token_with_diag("gho_primed_on_login")
        assert tok is not None
        assert src == "memory_cache"
        assert calls == 2
        fp = provider._token_validator._token_fingerprint("gho_primed_on_login")
        assert fp in provider._token_validator._stale_cache

    asyncio.run(run())


def test_fetch_login_retries_429_and_raises_503_when_exhausted(workspace, monkeypatch):
    """登录回调查询 /user 遇 HTTP 429 自动重试；连续 429 时报 503 上游不可用，而非误判 403。"""
    import httpx
    import win_mcp.auth.provider as ap_mod

    provider = _provider()
    provider._login_retry_delay_seconds = 0.0  # type: ignore[attr-defined]
    responses: list[httpx.Response] = []

    class _RateLimitClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, *args, **kwargs):
            return responses.pop(0)

    monkeypatch.setattr(ap_mod.httpx, "AsyncClient", _RateLimitClient)

    # 1) 首次 429、第二次 200 -> 重试恢复并放行
    responses[:] = [
        httpx.Response(429, json={"message": "rate limited"}),
        httpx.Response(200, headers={"X-OAuth-Scopes": "user"}, json={"id": 42, "login": "TestUser"}),
    ]
    assert asyncio.run(provider._fetch_login("gho_429_recover")) == "TestUser"
    assert responses == []

    # 2) 连续 429 耗尽重试 -> 抛 UpstreamAuthError(503)，回调页不会误报 403 白名单拒绝
    responses[:] = [
        httpx.Response(429, json={"message": "rate limited"}),
        httpx.Response(429, json={"message": "still rate limited"}),
    ]
    with pytest.raises(ap_mod.UpstreamAuthError) as exc_info:
        asyncio.run(provider._fetch_login("gho_429_exhausted"))
    assert exc_info.value.status_code == 503
    assert responses == []

    # 3) 非白名单账号返回 200 时绝不预热 memory_cache 或 stale_cache
    responses[:] = [
        httpx.Response(200, headers={"X-OAuth-Scopes": "user"}, json={"id": 99, "login": "intruder"}),
    ]
    assert asyncio.run(provider._fetch_login("gho_intruder_no_prime")) == "intruder"
    is_cached, _ = provider._token_validator._cache.get("gho_intruder_no_prime")
    assert is_cached is False
    fp_bad = provider._token_validator._token_fingerprint("gho_intruder_no_prime")
    assert fp_bad not in provider._token_validator._stale_cache

