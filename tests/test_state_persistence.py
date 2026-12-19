"""重启保活测试：签名密钥固定、OAuth 状态持久化、DCR 客户端与 Token 跨重启有效。

这里的「重启」用「重新构造一个 Provider 实例」来模拟：Provider 内部除
GitHub 校验缓存外没有其它进程内令牌状态，因此新建实例 == 新进程冷启动。
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import replace
from pathlib import Path

from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl

from win_mcp.main import build_provider
from win_mcp.settings import load_settings, resolve_signing_key
from win_mcp.auth.state import build_state_store, derive_storage_fernet_key, state_summary

TEST_KEY = "unit-test-signing-key-0123456789abcdefghijklmnop"


# ------------------------------------------------------------------ 密钥
def test_signing_key_file_is_generated_once(tmp_path: Path):
    key_file = tmp_path / "jwt_signing.key"

    first = resolve_signing_key(None, key_file)
    second = resolve_signing_key(None, key_file)

    assert first == second
    assert len(first) >= 32
    assert key_file.read_text(encoding="utf-8").strip() == first


def test_signing_key_env_wins_over_file(tmp_path: Path):
    key_file = tmp_path / "jwt_signing.key"
    key_file.write_text("file-key-file-key-file-key-file-key-000\n", encoding="utf-8")

    assert resolve_signing_key("env-key-env-key-env-key-env-key-000", key_file) == (
        "env-key-env-key-env-key-env-key-000"
    )


def test_settings_reuses_same_signing_key(tmp_path: Path):
    """两次 load_settings() 得到的密钥必须一致（等价于两次冷启动）。"""
    import win_mcp.settings as settings_mod

    key_file = tmp_path / "jwt_signing.key"
    original = settings_mod.JWT_KEY_FILE
    settings_mod.JWT_KEY_FILE = key_file
    try:
        import os

        saved = os.environ.pop("MCP_JWT_SIGNING_KEY", None)
        try:
            a = load_settings().jwt_signing_key
            b = load_settings().jwt_signing_key
        finally:
            if saved is not None:
                os.environ["MCP_JWT_SIGNING_KEY"] = saved
    finally:
        settings_mod.JWT_KEY_FILE = original

    assert a == b
    assert key_file.exists()


def test_storage_key_derivation_deterministic():
    a = derive_storage_fernet_key("same-key")
    b = derive_storage_fernet_key("same-key")
    c = derive_storage_fernet_key("other-key")
    assert a == b
    assert a != c


# ------------------------------------------------------------------ 存储
def _settings_for(tmp_path: Path):
    base = load_settings()
    return replace(base, state_dir=tmp_path / "state", jwt_signing_key=TEST_KEY)


def _provider(tmp_path: Path):
    provider = build_provider(_settings_for(tmp_path))
    provider.set_mcp_path("/mcp/v1")
    return provider


def _builtin_client(client_id: str) -> OAuthClientInformationFull:
    return OAuthClientInformationFull(
        client_id=client_id,
        client_secret=None,
        client_name="gemini-test",
        redirect_uris=[AnyUrl("https://oauth-redirect.googleusercontent.com/r/test-project")],
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
        token_endpoint_auth_method="none",
        scope="user",
    )


def test_state_store_is_on_disk_and_not_under_fastmcp_home(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FASTMCP_HOME", str(tmp_path / "fake-fastmcp-home"))
    settings = _settings_for(tmp_path)

    store = build_state_store(settings)
    assert store is not None

    expected = settings.state_dir / "oauth-proxy"
    assert expected.is_dir()

    fake_home = tmp_path / "fake-fastmcp-home"
    created = list(fake_home.rglob("*")) if fake_home.exists() else []
    assert created == [], "状态不应再落到 FASTMCP_HOME 下"


def test_dcr_client_survives_restart(tmp_path: Path):
    provider_a = _provider(tmp_path)
    asyncio.run(provider_a.register_client(_builtin_client("dcr-client-123")))

    stored = asyncio.run(provider_a._client_store.get(key="dcr-client-123"))
    assert stored is not None

    # —— 模拟重启：全新 Provider 实例，只共享磁盘状态 ——
    provider_b = _provider(tmp_path)
    reloaded = asyncio.run(provider_b.get_client("dcr-client-123"))

    assert reloaded is not None
    assert reloaded.client_id == "dcr-client-123"
    assert str(reloaded.redirect_uris[0]).startswith(
        "https://oauth-redirect.googleusercontent.com/r/"
    )


def test_access_token_survives_restart(tmp_path: Path):
    from fastmcp.server.auth import AccessToken
    from fastmcp.server.auth.oauth_proxy.models import JTIMapping, UpstreamTokenSet

    provider_a = _provider(tmp_path)

    async def _seed():
        await provider_a._upstream_token_store.put(
            key="upstream-1",
            value=UpstreamTokenSet(
                upstream_token_id="upstream-1",
                access_token="gho_persisted_access_token",
                refresh_token=None,
                refresh_token_expires_at=None,
                expires_at=time.time() + 3600,
                token_type="Bearer",
                scope="user",
                client_id="dcr-client-123",
                created_at=time.time(),
                raw_token_data={"access_token": "gho_persisted_access_token"},
            ),
            ttl=3600,
        )
        await provider_a._jti_mapping_store.put(
            key="jti-persist-1",
            value=JTIMapping(
                jti="jti-persist-1",
                upstream_token_id="upstream-1",
                created_at=time.time(),
            ),
            ttl=3600,
        )

    asyncio.run(_seed())
    token_before_restart = provider_a.jwt_issuer.issue_access_token(
        client_id="dcr-client-123",
        scopes=["user"],
        jti="jti-persist-1",
        expires_in=3600,
    )

    # —— 模拟重启 ——
    provider_b = _provider(tmp_path)

    class _StubVerifier:
        required_scopes = ["user"]
        base_url = None

        async def verify_token(self, token: str):  # noqa: ANN001
            return AccessToken(
                token=token,
                client_id="gh-user",
                scopes=["user"],
                claims={"login": "TestUser"},
            )

    provider_b._token_validator = _StubVerifier()

    validated = asyncio.run(provider_b.load_access_token(token_before_restart))

    assert validated is not None, "重启后旧 Access Token 应仍然有效"
    assert validated.claims["login"] == "TestUser"
    assert validated.token == "gho_persisted_access_token"


def test_state_summary_reports_persisted_files(tmp_path: Path):
    settings = _settings_for(tmp_path)
    provider = _provider(tmp_path)
    asyncio.run(provider.register_client(_builtin_client("dcr-summary")))

    summary = state_summary(settings)
    assert summary["state_exists"] is True
    assert summary["state_files"] >= 1
    assert summary["signing_key_fingerprint"] == __import__("hashlib").sha256(
        TEST_KEY.encode()
    ).hexdigest()[:12]


def test_provider_built_with_fixed_key_matches_storage(tmp_path: Path):
    """两个实例必须派生出同一把存储加密密钥，否则解密必然失败。"""
    settings_a = _settings_for(tmp_path)
    settings_b = _settings_for(tmp_path)

    assert settings_a.jwt_signing_key == settings_b.jwt_signing_key
    assert derive_storage_fernet_key(settings_a.jwt_signing_key) == derive_storage_fernet_key(
        settings_b.jwt_signing_key
    )

    provider_a = build_provider(settings_a)
    provider_b = build_provider(settings_b)
    provider_a.set_mcp_path("/mcp/v1")
    provider_b.set_mcp_path("/mcp/v1")

    asyncio.run(provider_a.register_client(_builtin_client("dcr-cross")))

    # B 能用同一磁盘状态解密出 A 写入的记录
    assert asyncio.run(provider_b.get_client("dcr-cross")) is not None


def test_secret_rotation_preserves_registered_client_and_tokens(tmp_path: Path):
    """更换 GITHUB_CLIENT_SECRET 后重启，DCR 客户端与已签发令牌仍必须有效。"""
    from fastmcp.server.auth import AccessToken
    from fastmcp.server.auth.oauth_proxy.models import JTIMapping, UpstreamTokenSet

    settings_old = replace(_settings_for(tmp_path), github_client_secret="old-github-secret")
    settings_new = replace(_settings_for(tmp_path), github_client_secret="new-rotated-secret")

    provider_a = build_provider(settings_old)
    provider_a.set_mcp_path("/mcp/v1")

    async def _seed():
        await provider_a.register_client(_builtin_client("dcr-rotate"))
        await provider_a._upstream_token_store.put(
            key="upstream-rot",
            value=UpstreamTokenSet(
                upstream_token_id="upstream-rot",
                access_token="gho_rotate_ok",
                refresh_token=None,
                refresh_token_expires_at=None,
                expires_at=time.time() + 3600,
                token_type="Bearer",
                scope="user",
                client_id="dcr-rotate",
                created_at=time.time(),
                raw_token_data={"access_token": "gho_rotate_ok"},
            ),
            ttl=3600,
        )
        await provider_a._jti_mapping_store.put(
            key="jti-rot",
            value=JTIMapping(jti="jti-rot", upstream_token_id="upstream-rot", created_at=time.time()),
            ttl=3600,
        )

    asyncio.run(_seed())
    issued_jwt = provider_a.jwt_issuer.issue_access_token(
        client_id="dcr-rotate",
        scopes=["user"],
        jti="jti-rot",
        expires_in=3600,
    )

    provider_b = build_provider(settings_new)
    provider_b.set_mcp_path("/mcp/v1")

    class _StubVerifier:
        required_scopes = ["user"]
        base_url = None

        async def verify_token(self, token: str):  # noqa: ANN001
            return AccessToken(
                token=token, client_id="gh", scopes=["user"], claims={"login": "TestUser"}
            )

    provider_b._token_validator = _StubVerifier()

    assert asyncio.run(provider_b.get_client("dcr-rotate")) is not None
    validated = asyncio.run(provider_b.load_access_token(issued_jwt))
    assert validated is not None
    assert validated.token == "gho_rotate_ok"
