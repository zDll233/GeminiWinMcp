"""GitHub 用户名白名单鉴权、DCR 加固与脱敏 OAuth 诊断。

fastmcp 3.4.13 的 `GitHubProvider` 只有 `required_scopes`，没有内置 `allowed_logins`，
因此这里做两层拦截：

1. `AllowlistGitHubProvider`
   - `_GuardedOAuthClient` 包装上游 OAuth client 的 `fetch_token`，仅记录换票诊断。
   - `_handle_idp_callback` 先让父类完成「单次换票 → 签发 FastMCP 授权码 → 302 构造」，
     然后直接从 302 Location 的 `code` 参数反查 `_code_store` 取出上游 `access_token`
     验证 GitHub 登录名（并发安全，不再临时替换 `_code_store`）：
     非白名单或缺失登录名 -> 立即删除该 FastMCP 授权码并返回 **403 HTML**。
   - `register_client` 强制要求至少一个 `redirect_uri`，并限制 DCR 最大注册客户端数量。
   - `/auth/callback` 出口与 `/token` 入口均记录脱敏诊断日志。

2. `LoginAllowlistVerifier`
   包装 `GitHubTokenVerifier`，把 `claims["login"]` 与 `ALLOWED_GITHUB_LOGINS`
   比对；不匹配返回 None，使 `load_access_token` 失败 -> 后续请求一律 401。
   这是纵深防御，覆盖"绑定后白名单被改小"的情况。
"""

from __future__ import annotations

import asyncio
import contextlib
from contextvars import ContextVar
from dataclasses import dataclass
import hashlib
import html
import json
import logging
import time
from typing import Any
from urllib.parse import ParseResult, parse_qs, urlparse

import anyio
import httpx
from fastmcp.server.auth import AccessToken
from fastmcp.server.auth.providers.github import GitHubProvider, GitHubTokenVerifier
from mcp.server.auth.provider import RegistrationError
from mcp.shared.auth import OAuthClientInformationFull
from starlette.requests import Request
from starlette.responses import HTMLResponse
from starlette.routing import Route

from ..ops import audit

logger = logging.getLogger("win_mcp.auth")

_DCR_REGISTRY_COLLECTION = "gemini-win-mcp-dcr-registry"
_DCR_REGISTRY_KEY = "client_ids"
_VERIFY_STALE_COLLECTION = "gemini-win-mcp-github-verify-stale-v1"
_ORIG_GITHUB_VERIFY_TOKEN = GitHubTokenVerifier.verify_token
_DEFAULT_STALE_GRACE_SECONDS = 604800
_MAX_STALE_CACHE_ENTRIES = 64
_MAX_VERIFY_BACKOFF_ENTRIES = 256
_DEFAULT_STALE_BACKOFF_SECONDS = 60.0
_DEFAULT_STALE_BACKOFF_MAX_SECONDS = 300.0
_DEFAULT_PROXY_COOLDOWN_SECONDS = 60.0
_DEFAULT_CONNECT_TIMEOUT_SECONDS = 2.0
_MIN_TOTAL_TIMEOUT_SECONDS = 6.0
# 非阻塞后台 SWR 刷新不阻塞当前请求，给予更宽松的超时期限以应对跨境弱网冷 TLS 握手
_BG_VERIFY_MIN_CONNECT_TIMEOUT_SECONDS = 6.0
_BG_VERIFY_MIN_TIMEOUT_SECONDS = 8.0
_BG_VERIFY_MIN_TOTAL_TIMEOUT_SECONDS = 15.0
# OAuth 登录回调查询 /user 的宽松超时（交互式一次性流程，优先成功率）
_LOGIN_MIN_CONNECT_TIMEOUT_SECONDS = 4.0
_LOGIN_MIN_TIMEOUT_SECONDS = 8.0
_LAST_VERIFY_DIAG: ContextVar[tuple[str, float] | None] = ContextVar("_LAST_VERIFY_DIAG", default=None)


def _format_exc_reason(exc: BaseException) -> str:
    """格式化异常摘要，避免空消息时出现形如 'ConnectTimeout: ' 的尾随冒号。"""
    detail = str(exc).strip()
    return f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__


@dataclass
class _VerifyBackoff:
    """单个 Token 的上游校验退避状态（stale 兜底后的冷却窗口）。"""

    failures: int = 0
    cooldown_until: float = 0.0
    last_error: str | None = None
    warned: bool = False


class LoginNotAllowed(Exception):
    """非白名单 GitHub 账号（内部控制流，不是对外错误）。"""

    def __init__(self, login: str | None) -> None:
        super().__init__(login or "unknown")
        self.login = login


class UpstreamAuthError(Exception):
    """上游 GitHub API 网络超时、连接失败或 5xx 异常。"""

    def __init__(self, message: str, *, status_code: int = 502) -> None:
        super().__init__(message)
        self.status_code = status_code


class LoginAllowlistVerifier(GitHubTokenVerifier):
    """在 GitHub 校验之后追加 GitHub 用户名白名单，并加固上游抖动容错与脱敏诊断。

    相对 FastMCP 默认 `GitHubTokenVerifier` 的加固项：
    1. 单次请求 `GET /user` 直接读取 `X-OAuth-Scopes`，省去多余的 `GET /user/repos` 往返；
    2. 上游网络异常 / 超时 / 5xx / 429 自动短重试（默认最多 2 次）；
    3. 对已通过白名单校验的 Token 维护有界 stale-while-revalidate 兜底缓存：
       - 仅在瞬时上游故障（超时 / 网络错误 / 5xx / 429）时于宽限期内兜底，避免触发假 401；
       - 一旦 GitHub 明确返回 401/403 或白名单/scope 不通过，立即清除兜底并拒绝；
    4. 回退到 `stale_cache` 后为该 Token 记录**退避冷却**（默认 60s → 120s → … → 300s 封顶）：
       冷却期内直接毫秒级放行兜底缓存，不再每个请求都阻塞一轮上游超时；冷却期满只放行
       一次探测，成功即清零退避，失败则进入下一轮冷却；
    5. 同一 Token 的并发回源用 **singleflight** 合并（按 token hash 共享 asyncio Task），
       避免 MCP 握手阶段并发到达的多个请求各自白等一轮超时；
    6. 代理 `ConnectError` / `ConnectTimeout` 后开启短期**代理跳过冷却**（默认 60s），
       并为单轮校验设置整轮总预算与建连超时，避免「代理 5s + 直连 5s」累计 10s+；
    7. 所有拒绝与上游故障均写脱敏 `WARNING` 日志与 `audit.jsonl`（绝不记录明文 Token），
       冷却命中与并发合并只用 `DEBUG`/节流 `WARNING`，不刷屏。
    """

    def __init__(
        self,
        *,
        allowed_logins: tuple[str, ...],
        stale_grace_seconds: int = _DEFAULT_STALE_GRACE_SECONDS,
        max_attempts: int = 2,
        retry_delay_seconds: float = 0.3,
        stale_backoff_seconds: float = _DEFAULT_STALE_BACKOFF_SECONDS,
        stale_backoff_max_seconds: float = _DEFAULT_STALE_BACKOFF_MAX_SECONDS,
        proxy_cooldown_seconds: float = _DEFAULT_PROXY_COOLDOWN_SECONDS,
        connect_timeout_seconds: float | None = None,
        total_timeout_seconds: float | None = None,
        bg_connect_timeout_seconds: float | None = None,
        bg_total_timeout_seconds: float | None = None,
        background_refresh: bool = True,
        proxy: str | None = None,
        stale_store: Any | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._allowed = {login.lower() for login in allowed_logins}
        self._stale_grace_seconds = max(0, int(stale_grace_seconds))
        self._max_attempts = max(1, int(max_attempts))
        self._retry_delay_seconds = max(0.0, float(retry_delay_seconds))
        self._stale_backoff_seconds = max(0.0, float(stale_backoff_seconds))
        self._stale_backoff_max_seconds = (
            max(self._stale_backoff_seconds, float(stale_backoff_max_seconds))
            if self._stale_backoff_seconds > 0
            else 0.0
        )
        self._proxy_cooldown_seconds = max(0.0, float(proxy_cooldown_seconds))
        effective_connect_timeout = (
            float(connect_timeout_seconds)
            if connect_timeout_seconds is not None
            else min(_DEFAULT_CONNECT_TIMEOUT_SECONDS, float(self.timeout_seconds))
        )
        self._connect_timeout_seconds = max(0.05, effective_connect_timeout)
        effective_total_timeout = (
            float(total_timeout_seconds)
            if total_timeout_seconds is not None
            else max(_MIN_TOTAL_TIMEOUT_SECONDS, float(self.timeout_seconds) * 1.2)
        )
        self._total_timeout_seconds = max(0.1, effective_total_timeout)
        effective_bg_connect = (
            float(bg_connect_timeout_seconds)
            if bg_connect_timeout_seconds is not None
            else max(_BG_VERIFY_MIN_CONNECT_TIMEOUT_SECONDS, self._connect_timeout_seconds * 2.5)
        )
        self._bg_connect_timeout_seconds = max(0.05, effective_bg_connect)
        effective_bg_total = (
            float(bg_total_timeout_seconds)
            if bg_total_timeout_seconds is not None
            else max(_BG_VERIFY_MIN_TOTAL_TIMEOUT_SECONDS, self._total_timeout_seconds * 2.5)
        )
        self._bg_total_timeout_seconds = max(0.1, effective_bg_total)
        self._background_refresh = bool(background_refresh)
        self._proxy = proxy.strip() if isinstance(proxy, str) and proxy.strip() else None
        self._stale_store = stale_store
        # key = sha256(token), value = (AccessToken, verified_epoch_ts)
        self._stale_cache: dict[str, tuple[AccessToken, float]] = {}
        # key = sha256(token), value = 上游校验失败后的退避冷却状态
        self._backoff: dict[str, _VerifyBackoff] = {}
        # key = (event_loop_id, sha256(token)), value = 共享中的上游校验 Task
        self._inflight: dict[tuple[int, str], asyncio.Task[tuple[AccessToken | None, str]]] = {}
        # 代理失败后的短期跳过窗口（上游校验通道级别，而非单 Token）
        self._proxy_skip_until = 0.0
        self._proxy_skip_warned = False

    @staticmethod
    def _token_fingerprint(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8", errors="ignore")).hexdigest()

    # ------------------------------------------------------------------ 退避 / 代理跳过
    def _backoff_delay_seconds(self, failures: int) -> float:
        """指数退避：base * 2^(n-1)，封顶 max（默认 60 → 120 → 240 → 300）。"""
        if self._stale_backoff_seconds <= 0:
            return 0.0
        exponent = min(max(0, failures - 1), 16)
        return min(
            self._stale_backoff_seconds * (2**exponent),
            self._stale_backoff_max_seconds,
        )

    def _arm_stale_backoff(self, token_fp: str, error: str | None) -> _VerifyBackoff | None:
        """上游瞬时故障且已用 stale 兜底后，为该 Token 开启/延长冷却窗口。"""
        if self._stale_backoff_seconds <= 0:
            return None
        state = self._backoff.get(token_fp)
        if state is None:
            if len(self._backoff) >= _MAX_VERIFY_BACKOFF_ENTRIES:
                oldest_key = min(
                    self._backoff.items(), key=lambda item: item[1].cooldown_until
                )[0]
                self._backoff.pop(oldest_key, None)
            state = _VerifyBackoff()
            self._backoff[token_fp] = state
        state.failures += 1
        state.cooldown_until = time.monotonic() + self._backoff_delay_seconds(state.failures)
        state.last_error = (error or "unknown")[:200]
        state.warned = False
        return state

    def _cooldown(self, token_fp: str) -> tuple[_VerifyBackoff, float] | None:
        """返回尚未过期的冷却状态与剩余秒数；已过期返回 None（允许放行一次探测）。"""
        state = self._backoff.get(token_fp)
        if state is None:
            return None
        remaining = state.cooldown_until - time.monotonic()
        if remaining <= 0:
            return None
        return state, remaining

    def _clear_stale_backoff(self, token_fp: str) -> None:
        state = self._backoff.pop(token_fp, None)
        if state is not None and state.failures:
            logger.debug(
                "GitHub Token 校验已退出降级冷却：fp=%s failures=%d",
                token_fp[:8],
                state.failures,
            )

    def _stale_snapshot(self, token_fp: str) -> tuple[AccessToken, float] | None:
        """同步读取内存 stale 缓存（冷却期中无需等待持久化存储，毫秒级放行）。"""
        if self._stale_grace_seconds <= 0:
            return None
        entry = self._stale_cache.get(token_fp)
        if entry is None:
            return None
        cached_token, verified_at = entry
        age = max(0.0, time.time() - verified_at)
        if age > self._stale_grace_seconds:
            return None
        login = str((cached_token.claims or {}).get("login") or "").lower()
        if not login or login not in self._allowed:
            return None
        return cached_token, age

    def _stale_age_hint(self, token_fp: str) -> float:
        entry = self._stale_cache.get(token_fp)
        if entry is None:
            return -1.0
        return max(0.0, time.time() - entry[1])

    def _active_proxy(self) -> str | None:
        """代理失败后的短期跳过：冷却期内直接走直连，避免每次先白等代理超时。"""
        if not self._proxy:
            return None
        remaining = self._proxy_skip_until - time.monotonic()
        if remaining > 0:
            logger.debug(
                "GitHub Token 校验代理处于失败跳过冷却（剩余 %.0fs），本次直接走直连",
                remaining,
            )
            return None
        if self._proxy_skip_until:
            self._proxy_skip_until = 0.0
            self._proxy_skip_warned = False
        return self._proxy

    def _arm_proxy_skip(self) -> None:
        if self._proxy_cooldown_seconds <= 0:
            return
        self._proxy_skip_until = time.monotonic() + self._proxy_cooldown_seconds
        self._proxy_skip_warned = False

    def _effective_budgets(self, *, background: bool) -> tuple[float, float, float]:
        """返回 `(connect_timeout, attempt_timeout, total_timeout)`。

        前台同步校验维持低预算避免阻塞请求；非阻塞后台 SWR 自动放宽，
        防止弱网冷握手 2.5–6s 频繁误判超时而反复进入退避冷却。
        """
        connect = self._connect_timeout_seconds
        attempt = float(self.timeout_seconds)
        total = self._total_timeout_seconds
        if background:
            connect = self._bg_connect_timeout_seconds
            total = self._bg_total_timeout_seconds
            attempt = max(attempt, min(total, max(_BG_VERIFY_MIN_TIMEOUT_SECONDS, connect)))
        return connect, attempt, total

    def _attempt_timeout(self, remaining: float, *, background: bool = False) -> httpx.Timeout:
        """单次尝试超时：总预算与单次超时取小，建连超时再单独收紧。"""
        connect_budget, attempt_budget, _ = self._effective_budgets(background=background)
        per_attempt = max(0.2, min(attempt_budget, remaining))
        connect = max(0.05, min(connect_budget, per_attempt))
        return httpx.Timeout(per_attempt, connect=connect)

    def _log_stale_cooldown(
        self,
        state: _VerifyBackoff,
        remaining: float,
        age: float,
        token_fp: str,
    ) -> None:
        if not state.warned:
            state.warned = True
            logger.warning(
                "GitHub Token 校验处于退避冷却（剩余 %.0fs，连续失败 %d 次，最近错误=%s），"
                "直接使用 %.0fs 前的已校验缓存兜底（source=stale_cache）",
                remaining,
                state.failures,
                (state.last_error or "unknown")[:120],
                age,
            )
        else:
            logger.debug(
                "GitHub Token 校验冷却命中（source=stale_cache，剩余 %.0fs，fp=%s）",
                remaining,
                token_fp[:8],
            )

    def _log_stale_expired(
        self, state: _VerifyBackoff, remaining: float, age: float
    ) -> None:
        if not state.warned:
            state.warned = True
            logger.warning(
                "GitHub Token 校验仍在退避冷却（剩余 %.0fs），但兜底缓存已超过宽限期"
                "（age=%.0fs grace=%ds），拒绝本次请求（source=stale_expired_cooldown）",
                remaining,
                age,
                self._stale_grace_seconds,
            )
        else:
            logger.debug(
                "GitHub Token 校验冷却命中但兜底缓存不可用"
                "（source=stale_expired_cooldown，age=%.0fs）",
                age,
            )

    async def _put_stale(self, token_fp: str, access_token: AccessToken) -> None:
        if self._stale_grace_seconds <= 0:
            return
        now_epoch = time.time()
        if len(self._stale_cache) >= _MAX_STALE_CACHE_ENTRIES and token_fp not in self._stale_cache:
            oldest_key = min(self._stale_cache.items(), key=lambda item: item[1][1])[0]
            self._stale_cache.pop(oldest_key, None)
        self._stale_cache[token_fp] = (access_token, now_epoch)
        if self._stale_store is not None:
            payload = {
                "verified_at": now_epoch,
                "client_id": access_token.client_id,
                "scopes": list(access_token.scopes),
                "expires_at": access_token.expires_at,
                "claims": dict(access_token.claims or {}),
            }
            try:
                await self._stale_store.put(
                    collection=_VERIFY_STALE_COLLECTION,
                    key=token_fp,
                    value=payload,
                    ttl=self._stale_grace_seconds,
                )
            except Exception as exc:  # noqa: BLE001
                logger.debug("写入 GitHub 校验持久化兜底缓存失败：%s", exc)

    def _evict_memory_cache(self, token: str) -> None:
        entries = getattr(self._cache, "_entries", None)
        if isinstance(entries, dict):
            entries.pop(token, None)

    async def wait_inflight(self) -> None:
        """等待当前事件循环中全部后台/共享回源任务完成。"""
        loop_id = id(asyncio.get_running_loop())
        pending = [
            task
            for (lid, _), task in list(self._inflight.items())
            if lid == loop_id and not task.done()
        ]
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

    async def _evict_stale(self, token_fp: str) -> None:
        self._stale_cache.pop(token_fp, None)
        if self._stale_store is not None:
            try:
                await self._stale_store.delete(
                    collection=_VERIFY_STALE_COLLECTION,
                    key=token_fp,
                )
            except Exception as exc:  # noqa: BLE001
                logger.debug("清理 GitHub 校验持久化兜底缓存失败：%s", exc)

    async def _get_stale(self, token_fp: str, raw_token: str) -> tuple[AccessToken, float] | None:
        if self._stale_grace_seconds <= 0:
            return None
        now_epoch = time.time()
        entry = self._stale_cache.get(token_fp)
        if entry is not None:
            cached_token, verified_at = entry
            age = max(0.0, now_epoch - verified_at)
            if age > self._stale_grace_seconds:
                await self._evict_stale(token_fp)
                return None
            login = str((cached_token.claims or {}).get("login") or "").lower()
            if not login or login not in self._allowed:
                await self._evict_stale(token_fp)
                return None
            return cached_token, age

        if self._stale_store is None:
            return None

        try:
            record = await self._stale_store.get(
                collection=_VERIFY_STALE_COLLECTION,
                key=token_fp,
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("读取 GitHub 校验持久化兜底缓存失败：%s", exc)
            return None

        if not isinstance(record, dict):
            return None

        try:
            verified_at = float(record.get("verified_at") or 0.0)
        except (TypeError, ValueError):
            await self._evict_stale(token_fp)
            return None

        age = max(0.0, now_epoch - verified_at)
        if verified_at <= 0 or age > self._stale_grace_seconds:
            await self._evict_stale(token_fp)
            return None

        raw_claims = record.get("claims")
        claims = dict(raw_claims) if isinstance(raw_claims, dict) else {}
        login = str(claims.get("login") or "").lower()
        if not login or login not in self._allowed:
            await self._evict_stale(token_fp)
            return None

        raw_scopes = record.get("scopes")
        scopes = [str(s) for s in raw_scopes if s] if isinstance(raw_scopes, list) else ["user"]
        if not scopes:
            scopes = ["user"]

        restored = AccessToken(
            token=raw_token,
            client_id=str(record.get("client_id") or "unknown"),
            scopes=scopes,
            expires_at=record.get("expires_at"),
            claims=claims,
        )
        self._stale_cache[token_fp] = (restored, verified_at)
        return restored, age

    def _check_allowlist(self, result: AccessToken) -> AccessToken | None:
        claims = result.claims or {}
        login = str(claims.get("login") or "").lower()
        if not login:
            logger.warning("GitHub Token 校验拒绝：未携带 login claim")
            audit.write_audit(
                "auth_event",
                decision="deny",
                error_code="NO_LOGIN_CLAIM",
                extra={"stage": "verify_token", "reason": "GitHub token 未携带 login claim"},
            )
            return None
        if login not in self._allowed:
            logger.warning("GitHub Token 校验拒绝：账号 %s 不在白名单", login)
            audit.write_audit(
                "auth_event",
                decision="deny",
                error_code="LOGIN_NOT_ALLOWED",
                extra={"stage": "verify_token", "github_login": login, "allowed": sorted(self._allowed)},
            )
            return None
        return result

    def _build_token_from_user_data(
        self,
        token: str,
        user_data: dict[str, Any],
        oauth_scopes_header: str = "",
    ) -> tuple[AccessToken | None, str]:
        """根据 GitHub /user 响应校验 scope 与白名单并构造 AccessToken。"""
        if not isinstance(user_data, dict) or "id" not in user_data:
            return None, "malformed_payload"

        token_scopes = [
            scope.strip()
            for scope in oauth_scopes_header.split(",")
            if scope.strip()
        ]
        if not token_scopes:
            token_scopes = ["user"]

        if self.required_scopes:
            token_scopes_set = set(token_scopes)
            required_scopes_set = set(self.required_scopes)
            if not required_scopes_set.issubset(token_scopes_set):
                logger.warning(
                    "GitHub Token 缺少必需 scope：has=%s required=%s",
                    sorted(token_scopes_set),
                    sorted(required_scopes_set),
                )
                audit.write_audit(
                    "auth_event",
                    decision="deny",
                    error_code="GITHUB_INSUFFICIENT_SCOPES",
                    extra={
                        "stage": "verify_token",
                        "has_scopes": sorted(token_scopes_set),
                        "required_scopes": sorted(required_scopes_set),
                    },
                )
                return None, "insufficient_scopes"

        result = AccessToken(
            token=token,
            client_id=str(user_data.get("id", "unknown")),
            scopes=token_scopes,
            expires_at=None,
            claims={
                "sub": str(user_data["id"]),
                "login": user_data.get("login"),
                "name": user_data.get("name"),
                "email": user_data.get("email"),
                "avatar_url": user_data.get("avatar_url"),
                "github_user_data": user_data,
            },
        )
        admitted = self._check_allowlist(result)
        if admitted is None:
            return None, "allowlist_denied"
        return admitted, "ok"

    async def prime_verified_token(
        self,
        token: str,
        *,
        user_data: dict[str, Any],
        oauth_scopes_header: str = "",
    ) -> AccessToken | None:
        """OAuth 回调已成功向 GitHub 拉取 /user 时预热主缓存与持久化 stale 缓存。

        让登录后的首批 MCP 握手请求直接命中 memory_cache，省去紧接着的重复回源。
        """
        admitted, status = self._build_token_from_user_data(
            token, user_data, oauth_scopes_header=oauth_scopes_header
        )
        if admitted is None or status != "ok":
            return None
        token_fp = self._token_fingerprint(token)
        self._clear_stale_backoff(token_fp)
        self._cache.set(token, admitted)
        await self._put_stale(token_fp, admitted)
        logger.debug(
            "GitHub Token 校验缓存已通过登录回调预热：login=%s fp=%s",
            (admitted.claims or {}).get("login"),
            token_fp[:8],
        )
        return admitted

    async def verify_token(self, token: str) -> AccessToken | None:
        result, source, elapsed_ms = await self.verify_token_with_diag(token)
        _LAST_VERIFY_DIAG.set((source, elapsed_ms))
        return result

    async def verify_token_with_diag(self, token: str) -> tuple[AccessToken | None, str, float]:
        """校验上游 GitHub Token，并返回 `(AccessToken | None, source, duration_ms)`。"""
        started = time.monotonic()
        # 兼容外部测试直接 monkeypatch GitHubTokenVerifier.verify_token 的场景
        if GitHubTokenVerifier.verify_token is not _ORIG_GITHUB_VERIFY_TOKEN:
            result = await super().verify_token(token)
            elapsed_ms = (time.monotonic() - started) * 1000
            if result is None:
                return None, "super_failed", elapsed_ms
            admitted = self._check_allowlist(result)
            return admitted, "super_ok" if admitted is not None else "allowlist_denied", elapsed_ms

        is_cached, cached_result = self._cache.get(token)
        if is_cached:
            elapsed_ms = (time.monotonic() - started) * 1000
            if cached_result is None:
                return None, "memory_cache_negative", elapsed_ms
            admitted = self._check_allowlist(cached_result)
            return admitted, "memory_cache" if admitted is not None else "allowlist_denied", elapsed_ms

        token_fp = self._token_fingerprint(token)
        result, source = await self._verify_coalesced(token, token_fp, started)
        elapsed_ms = (time.monotonic() - started) * 1000
        return result, source, elapsed_ms

    async def _verify_coalesced(
        self, token: str, token_fp: str, started: float
    ) -> tuple[AccessToken | None, str]:
        """同 Token 并发回源合并（singleflight）+ 非阻塞后台 SWR + 冷却期毫秒级兜底。

        MCP 客户端握手阶段会并发到达多个请求（initialize / GET / POST / ListTools），
        它们携带同一个上游 GitHub Token。这里按 `(event_loop, token_hash)` 共享一个
        asyncio Task，保证真正发往 api.github.com 的校验最多只有一次；若开启了非阻塞
        后台刷新且存在宽限期内的合法 stale 缓存，则立即毫秒级放行当前请求并在后台静默
        复核上游，彻底避免 GitHub 网络抖动阻塞当前 MCP 调用。
        """
        cooldown = self._cooldown(token_fp)
        if cooldown is not None:
            snapshot = self._stale_snapshot(token_fp)
            if snapshot is None:
                snapshot = await self._get_stale(token_fp, token)
            if snapshot is not None:
                cached_token, age = snapshot
                self._log_stale_cooldown(cooldown[0], cooldown[1], age, token_fp)
                return cached_token, "stale_cache_cooldown"
            self._log_stale_expired(cooldown[0], cooldown[1], self._stale_age_hint(token_fp))
            return None, "stale_expired_cooldown"

        loop = asyncio.get_running_loop()
        key = (id(loop), token_fp)

        if self._background_refresh and self._stale_grace_seconds > 0:
            stale_entry = self._stale_snapshot(token_fp)
            if stale_entry is None:
                stale_entry = await self._get_stale(token_fp, token)
            if stale_entry is not None:
                cached_token, age = stale_entry
                task = self._inflight.get(key)
                if task is None or task.done():
                    task = loop.create_task(
                        self._verify_upstream_safe(token, token_fp, started, background=True)
                    )
                    self._inflight[key] = task
                    task.add_done_callback(
                        lambda finished, inflight_key=key: self._finish_inflight(inflight_key, finished)
                    )
                    logger.debug(
                        "GitHub Token 校验命中非阻塞 SWR（age=%.0fs，已触发后台静默回源）：fp=%s",
                        age,
                        token_fp[:8],
                    )
                else:
                    logger.debug(
                        "GitHub Token 校验命中非阻塞 SWR（复用后台回源 singleflight）：fp=%s",
                        token_fp[:8],
                    )
                return cached_token, "stale_cache_swr"

        task = self._inflight.get(key)
        if task is not None and not task.done():
            logger.debug("GitHub Token 校验并发合并（singleflight）：fp=%s", token_fp[:8])
            return await asyncio.shield(task)

        task = loop.create_task(
            self._verify_upstream_safe(token, token_fp, started, background=False)
        )
        self._inflight[key] = task
        task.add_done_callback(
            lambda finished, inflight_key=key: self._finish_inflight(inflight_key, finished)
        )
        return await asyncio.shield(task)

    def _finish_inflight(
        self,
        key: tuple[int, str],
        task: "asyncio.Task[tuple[AccessToken | None, str]]",
    ) -> None:
        if self._inflight.get(key) is task:
            self._inflight.pop(key, None)
        if not task.cancelled():
            # 主动消费异常，避免没有等待者的 Task 在回收时打印 "never retrieved"
            task.exception()

    async def _verify_upstream_safe(
        self,
        token: str,
        token_fp: str,
        started: float,
        *,
        background: bool = False,
    ) -> tuple[AccessToken | None, str]:
        try:
            return await self._verify_upstream(token, token_fp, started, background=background)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.exception("GitHub Token 校验出现未预期异常：%s", type(exc).__name__)
            return None, "verify_exception"

    async def _verify_upstream(
        self,
        token: str,
        token_fp: str,
        started: float,
        *,
        background: bool = False,
    ) -> tuple[AccessToken | None, str]:
        # 冷却期：共享 Task 的领导者也先检查一次（含持久化 stale 缓存场景）
        cooldown = self._cooldown(token_fp)
        if cooldown is not None:
            entry = await self._get_stale(token_fp, token)
            if entry is not None:
                cached_token, age = entry
                self._log_stale_cooldown(cooldown[0], cooldown[1], age, token_fp)
                return cached_token, "stale_cache_cooldown"
            # 没有可用兜底（或已超宽限期）：fail-closed 快速拒绝，不阻塞下一轮超时
            self._log_stale_expired(cooldown[0], cooldown[1], self._stale_age_hint(token_fp))
            return None, "stale_expired_cooldown"

        transient_error: str | None = None
        attempts_used = 0
        active_proxy = self._active_proxy()
        used_direct_fallback = False
        total_attempts = self._max_attempts + (1 if active_proxy and self._max_attempts == 1 else 0)
        _, _, total_budget = self._effective_budgets(background=background)
        deadline = started + total_budget
        mode_tag = "background_swr" if background else "foreground"
        attempt = 0

        while attempt < total_attempts:
            remaining = deadline - time.monotonic()
            if remaining <= 0.1:
                transient_error = transient_error or "VerifyDeadlineExceeded"
                break
            attempt += 1
            attempts_used = attempt
            try:
                async with (
                    contextlib.nullcontext(self._http_client)
                    if self._http_client is not None
                    else httpx.AsyncClient(
                        timeout=self._attempt_timeout(remaining, background=background),
                        proxy=active_proxy,
                    )
                ) as client:
                    response = await client.get(
                        "https://api.github.com/user",
                        headers={
                            "Authorization": f"Bearer {token}",
                            "Accept": "application/vnd.github.v3+json",
                            "User-Agent": "FastMCP-GitHub-OAuth",
                        },
                    )
            except httpx.RequestError as exc:
                transient_error = _format_exc_reason(exc)
                if (
                    self._http_client is None
                    and active_proxy is not None
                    and isinstance(
                        exc,
                        (
                            httpx.ProxyError,
                            httpx.ConnectError,
                            httpx.ConnectTimeout,
                            httpx.ReadTimeout,
                            httpx.RemoteProtocolError,
                        ),
                    )
                ):
                    # 代理连接失败/建连超时/出站节点黑洞读超时：短期跳过代理，后续请求直接直连
                    self._arm_proxy_skip()
                    if not self._proxy_skip_warned:
                        self._proxy_skip_warned = True
                        logger.warning(
                            "GitHub Token 校验代理连接失败（%s），切换直连重试；%.0fs 内优先直连",
                            type(exc).__name__,
                            self._proxy_cooldown_seconds,
                        )
                    else:
                        logger.debug(
                            "GitHub Token 校验代理连接失败（%s），代理仍在跳过冷却中",
                            type(exc).__name__,
                        )
                    active_proxy = None
                    used_direct_fallback = True
                if attempt < total_attempts:
                    if self._retry_delay_seconds > 0 and not used_direct_fallback:
                        pause = min(
                            self._retry_delay_seconds,
                            max(0.0, deadline - time.monotonic()),
                        )
                        if pause > 0:
                            await anyio.sleep(pause)
                    continue
                break
            except Exception as exc:  # noqa: BLE001
                transient_error = _format_exc_reason(exc)
                break

            if response.status_code >= 500 or response.status_code == 429:
                transient_error = f"HTTP {response.status_code}"
                if attempt < total_attempts:
                    if self._retry_delay_seconds > 0:
                        pause = min(
                            self._retry_delay_seconds,
                            max(0.0, deadline - time.monotonic()),
                        )
                        if pause > 0:
                            await anyio.sleep(pause)
                    continue
                break

            if response.status_code != 200:
                # 明确拒绝（如 401/403）：绝不走 stale 兜底，立刻清除旧缓存与冷却
                self._clear_stale_backoff(token_fp)
                self._evict_memory_cache(token)
                await self._evict_stale(token_fp)
                elapsed_ms = (time.monotonic() - started) * 1000
                logger.warning(
                    "GitHub Token 校验被上游拒绝：status=%d duration_ms=%d",
                    response.status_code,
                    int(elapsed_ms),
                )
                audit.write_audit(
                    "auth_event",
                    decision="deny",
                    error_code="GITHUB_TOKEN_REJECTED",
                    duration_ms=int(elapsed_ms),
                    extra={
                        "stage": "verify_token",
                        "upstream_status": response.status_code,
                    },
                )
                return None, f"upstream_http_{response.status_code}"

            try:
                user_data = response.json()
            except ValueError as exc:
                transient_error = f"InvalidJSON: {exc}"
                break

            admitted, build_status = self._build_token_from_user_data(
                token,
                user_data,
                oauth_scopes_header=response.headers.get("x-oauth-scopes", ""),
            )
            if build_status == "malformed_payload":
                transient_error = "MalformedUserPayload"
                break
            elapsed_ms = (time.monotonic() - started) * 1000
            if admitted is None:
                self._clear_stale_backoff(token_fp)
                self._evict_memory_cache(token)
                await self._evict_stale(token_fp)
                return None, build_status

            if active_proxy is not None:
                # 代理链路已恢复：解除代理跳过冷却
                self._proxy_skip_until = 0.0
                self._proxy_skip_warned = False
            self._clear_stale_backoff(token_fp)
            self._cache.set(token, admitted)
            await self._put_stale(token_fp, admitted)
            via = "proxy" if active_proxy else ("direct_fallback" if used_direct_fallback else "direct")
            if elapsed_ms >= 3000:
                logger.warning(
                    "GitHub Token 上游校验较慢：login=%s mode=%s via=%s attempts=%d duration_ms=%.1f",
                    user_data.get("login"),
                    mode_tag,
                    via,
                    attempts_used,
                    elapsed_ms,
                )
            else:
                logger.debug(
                    "GitHub Token 上游校验通过：login=%s mode=%s via=%s attempts=%d duration_ms=%.1f",
                    user_data.get("login"),
                    mode_tag,
                    via,
                    attempts_used,
                    elapsed_ms,
                )
            return admitted, "upstream_ok"

        elapsed_ms = (time.monotonic() - started) * 1000
        stale_entry = await self._get_stale(token_fp, token)
        if stale_entry is not None:
            stale_token, age = stale_entry
            state = self._arm_stale_backoff(token_fp, transient_error)
            if state is None:
                logger.warning(
                    "GitHub Token 校验遇上游瞬时故障（mode=%s error=%s），使用 %.0fs 前的已校验缓存兜底",
                    mode_tag,
                    (transient_error or "unknown")[:160],
                    age,
                )
            else:
                logger.warning(
                    "GitHub Token 校验遇上游瞬时故障（mode=%s error=%s），使用 %.0fs 前的已校验缓存兜底，"
                    "并在 %.0fs 内进入退避冷却（连续失败 %d 次）",
                    mode_tag,
                    (transient_error or "unknown")[:160],
                    age,
                    self._backoff_delay_seconds(state.failures),
                    state.failures,
                )
            audit_extra: dict[str, Any] = {
                "stage": "verify_token",
                "mode": mode_tag,
                "reason": (transient_error or "unknown")[:200],
                "stale_age_seconds": round(age, 1),
                "attempts": attempts_used,
            }
            if state is not None:
                audit_extra["backoff_seconds"] = round(
                    self._backoff_delay_seconds(state.failures), 1
                )
                audit_extra["backoff_failures"] = state.failures
            audit.write_audit(
                "auth_event",
                decision="allow",
                error_code="GITHUB_VERIFY_STALE_FALLBACK",
                duration_ms=int(elapsed_ms),
                extra=audit_extra,
            )
            return stale_token, "stale_cache"

        # 无可用兜底：若该 Token 曾进入过冷却（说明正处故障探测期），继续下一轮退避，
        # 避免冷却期满后每个请求都重新阻塞一整轮上游超时。
        state = self._backoff.get(token_fp)
        if state is not None:
            self._arm_stale_backoff(token_fp, transient_error)

        logger.warning(
            "GitHub Token 校验遇上游故障且无可用兜底缓存：mode=%s error=%s attempts=%d duration_ms=%d",
            mode_tag,
            (transient_error or "unknown")[:160],
            attempts_used,
            int(elapsed_ms),
        )
        audit.write_audit(
            "auth_event",
            decision="error",
            error_code="GITHUB_VERIFY_UPSTREAM_ERROR",
            duration_ms=int(elapsed_ms),
            extra={
                "stage": "verify_token",
                "mode": mode_tag,
                "reason": (transient_error or "unknown")[:200],
                "attempts": attempts_used,
            },
        )
        return None, "upstream_error"


class _GuardedOAuthClient:
    """包装 AsyncOAuth2Client：做换票诊断/记账，并对建连前瞬时失败安全重试一次。

    身份裁决**不能**放在这里：父类 `_handle_idp_callback` 用
    `try/except Exception` 包住了 `fetch_token`，在此抛出的业务异常会被
    当成换票失败转成 500。裁决改在父类返回之后进行。
    """

    def __init__(
        self,
        inner: Any,
        provider: "AllowlistGitHubProvider",
        *,
        proxy_used: bool = False,
        retry_delay_seconds: float = 0.25,
    ) -> None:
        self._inner = inner
        self._provider = provider
        self._proxy_used = proxy_used
        self._retry_delay_seconds = max(0.0, float(retry_delay_seconds))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def fetch_token(self, **kwargs: Any) -> dict[str, Any]:
        started = time.monotonic()
        is_code_exchange = bool(kwargs.get("code")) and not kwargs.get("grant_type")
        try:
            tokens = await self._fetch_token_with_connect_retry(kwargs)
        except Exception as exc:
            self._provider._log_exchange_failure(kwargs, exc, time.monotonic() - started)
            raise
        if is_code_exchange:
            self._provider._log_exchange_success(kwargs, time.monotonic() - started)
        return tokens

    async def _fetch_token_with_connect_retry(self, kwargs: dict[str, Any]) -> dict[str, Any]:
        """仅在请求尚未发出（建连失败 / 代理连接失败）时重试一次，绝不对 ReadTimeout 重发一次性 code。"""
        try:
            return await self._inner.fetch_token(**kwargs)
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ProxyError) as exc:
            if self._proxy_used:
                verifier = self._provider._token_validator
                if isinstance(verifier, LoginAllowlistVerifier):
                    verifier._arm_proxy_skip()
                logger.warning(
                    "GitHub 授权码换票代理建连失败（%s），切换直连重试一次",
                    _format_exc_reason(exc),
                )
                direct_client = self._provider._create_direct_upstream_oauth_client()
                async with direct_client:
                    return await direct_client.fetch_token(**kwargs)
            logger.warning(
                "GitHub 授权码换票建连失败（%s），短暂停顿后重试一次",
                _format_exc_reason(exc),
            )
            if self._retry_delay_seconds > 0:
                await anyio.sleep(self._retry_delay_seconds)
            return await self._inner.fetch_token(**kwargs)

    async def __aenter__(self) -> "_GuardedOAuthClient":
        await self._inner.__aenter__()
        return self

    async def __aexit__(self, *exc: Any) -> Any:
        return await self._inner.__aexit__(*exc)


class _TokenEndpointLoggerASGI:
    """ASGI 包装器：记录 /token 入口参数名与出口状态（脱敏，绝不记录 code/token/secret）。"""

    def __init__(self, inner: Any, provider: "AllowlistGitHubProvider") -> None:
        self._inner = inner
        self._provider = provider

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or scope.get("method") != "POST":
            await self._inner(scope, receive, send)
            return

        started = time.monotonic()
        body_chunks: list[bytes] = []
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                if chunk:
                    body_chunks.append(chunk)
                more_body = bool(message.get("more_body", False))
            else:
                more_body = False

        raw_body = b"".join(body_chunks)
        sent_body = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return {"type": "http.disconnect"}

        status_code = 500
        resp_chunks: list[bytes] = []

        async def capture_send(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 500))
            elif message["type"] == "http.response.body" and status_code >= 400:
                chunk = message.get("body", b"")
                if chunk and sum(len(c) for c in resp_chunks) < 4096:
                    resp_chunks.append(chunk)
            await send(message)

        try:
            await self._inner(scope, replay_receive, capture_send)
        finally:
            self._provider._log_token_endpoint(
                scope=scope,
                raw_body=raw_body,
                status_code=status_code,
                resp_body=b"".join(resp_chunks),
                duration_ms=int((time.monotonic() - started) * 1000),
            )


class AllowlistGitHubProvider(GitHubProvider):
    """GitHubProvider + GitHub 用户名白名单（单次换票后裁决）+ DCR 数量上限。"""

    def __init__(
        self,
        *,
        allowed_logins: tuple[str, ...],
        verify_cache_ttl_seconds: int | None = None,
        verify_timeout_seconds: float = 5.0,
        verify_stale_grace_seconds: int = _DEFAULT_STALE_GRACE_SECONDS,
        verify_stale_backoff_seconds: float = _DEFAULT_STALE_BACKOFF_SECONDS,
        verify_stale_backoff_max_seconds: float = _DEFAULT_STALE_BACKOFF_MAX_SECONDS,
        verify_proxy_cooldown_seconds: float = _DEFAULT_PROXY_COOLDOWN_SECONDS,
        verify_connect_timeout_seconds: float | None = None,
        verify_total_timeout_seconds: float | None = None,
        verify_bg_connect_timeout_seconds: float | None = None,
        verify_bg_total_timeout_seconds: float | None = None,
        verify_background_refresh: bool = True,
        proxy: str | None = None,
        max_registered_clients: int = 20,
        **kwargs: Any,
    ) -> None:
        self._allowlist = tuple(login.lower() for login in allowed_logins)
        self._verify_cache_ttl_seconds = verify_cache_ttl_seconds
        self._verify_timeout_seconds = max(0.5, float(verify_timeout_seconds))
        self._verify_stale_grace_seconds = max(0, int(verify_stale_grace_seconds))
        self._proxy = proxy.strip() if isinstance(proxy, str) and proxy.strip() else None
        self._max_registered_clients = max(1, int(max_registered_clients))
        self._dcr_lock = anyio.Lock()
        super().__init__(**kwargs)
        base = self._token_validator
        self._token_validator = LoginAllowlistVerifier(
            allowed_logins=self._allowlist,
            required_scopes=getattr(base, "required_scopes", None),
            timeout_seconds=self._verify_timeout_seconds,
            cache_ttl_seconds=self._verify_cache_ttl_seconds,
            stale_grace_seconds=self._verify_stale_grace_seconds,
            stale_backoff_seconds=verify_stale_backoff_seconds,
            stale_backoff_max_seconds=verify_stale_backoff_max_seconds,
            proxy_cooldown_seconds=verify_proxy_cooldown_seconds,
            connect_timeout_seconds=verify_connect_timeout_seconds,
            total_timeout_seconds=verify_total_timeout_seconds,
            bg_connect_timeout_seconds=verify_bg_connect_timeout_seconds,
            bg_total_timeout_seconds=verify_bg_total_timeout_seconds,
            background_refresh=verify_background_refresh,
            proxy=self._proxy,
            stale_store=self._client_storage,
        )

    # ------------------------------------------------------------------ 令牌校验诊断
    async def load_access_token(self, token: str) -> AccessToken | None:  # type: ignore[override]
        """校验 Bearer JWT；失败时输出脱敏阶段诊断，成功时记录校验来源与耗时。"""
        started = time.monotonic()
        diag_token = _LAST_VERIFY_DIAG.set(None)
        try:
            validated = await super().load_access_token(token)
            verify_diag = _LAST_VERIFY_DIAG.get()
        finally:
            _LAST_VERIFY_DIAG.reset(diag_token)

        elapsed_ms = (time.monotonic() - started) * 1000
        if validated is not None:
            source, verify_ms = verify_diag if verify_diag is not None else ("unknown", -1.0)
            verify_str = f"{verify_ms:.1f}" if verify_ms >= 0 else "-"
            if elapsed_ms >= 3000:
                logger.warning(
                    "Bearer Token 换票校验耗时过长：source=%s verify_ms=%s total_ms=%.1f",
                    source,
                    verify_str,
                    elapsed_ms,
                )
            else:
                logger.debug(
                    "Bearer Token 换票校验耗时：source=%s verify_ms=%s total_ms=%.1f",
                    source,
                    verify_str,
                    elapsed_ms,
                )
            return validated
        await self._diagnose_load_access_token_failure(token)
        return None

    async def _diagnose_load_access_token_failure(self, token: str) -> None:
        error_code = "UPSTREAM_VERIFY_FAILED"
        diag: dict[str, Any] = {
            "stage": "load_access_token",
            "token_len": len(token or ""),
        }
        client_id: str | None = None

        try:
            payload = self.jwt_issuer.verify_token(token)
        except Exception as exc:  # noqa: BLE001
            error_code = "JWT_VERIFY_FAILED"
            diag["reason"] = f"{type(exc).__name__}: {exc}"[:200]
        else:
            jti = str(payload.get("jti") or "")
            raw_cid = payload.get("client_id")
            if raw_cid:
                client_id = str(raw_cid)
            if jti:
                diag["jti_prefix"] = jti[:8]
            jti_mapping = await self._jti_mapping_store.get(key=jti) if jti else None
            if not jti_mapping:
                error_code = "JTI_NOT_FOUND"
                diag["reason"] = "JTI 映射不存在或已过期"
            else:
                upstream_token_set = await self._upstream_token_store.get(
                    key=jti_mapping.upstream_token_id
                )
                if not upstream_token_set:
                    error_code = "UPSTREAM_TOKEN_NOT_FOUND"
                    diag["reason"] = "上游 Token 记录不存在或解密失败"
                else:
                    error_code = "UPSTREAM_VERIFY_FAILED"
                    diag["reason"] = "上游 GitHub 校验未通过或上游瞬时不可用"

        logger.warning(
            "Bearer Token 校验失败：code=%s client_id=%s %s",
            error_code,
            client_id,
            diag,
        )
        audit.write_audit(
            "auth_event",
            decision="deny",
            error_code=error_code,
            client_id=client_id,
            extra=diag,
        )

    # ------------------------------------------------------------------ DCR 加固
    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        """强制提供 redirect_uri，并限制 DCR 客户端总数（只拒绝新超限，不淘汰旧客户端）。"""
        if not client_info.redirect_uris:
            audit.write_audit(
                "auth_event",
                decision="deny",
                error_code="DCR_MISSING_REDIRECT_URI",
                extra={"stage": "register"},
            )
            raise RegistrationError(
                "invalid_redirect_uri",
                "At least one redirect_uri is required.",
            )

        async with self._dcr_lock:
            record = await self._client_storage.get(
                collection=_DCR_REGISTRY_COLLECTION,
                key=_DCR_REGISTRY_KEY,
            )
            raw_ids = record.get("ids", []) if isinstance(record, dict) else []
            client_ids = [str(cid) for cid in raw_ids if cid]

            is_new = bool(client_info.client_id) and client_info.client_id not in client_ids
            if is_new and len(client_ids) >= self._max_registered_clients:
                audit.write_audit(
                    "auth_event",
                    decision="deny",
                    error_code="DCR_CLIENT_LIMIT_REACHED",
                    extra={
                        "stage": "register",
                        "limit": self._max_registered_clients,
                        "count": len(client_ids),
                    },
                )
                logger.warning(
                    "DCR 注册被拒绝：已达最大客户端数量上限 (%d/%d)",
                    len(client_ids),
                    self._max_registered_clients,
                )
                raise RegistrationError(
                    "invalid_client_metadata",
                    f"Maximum registered OAuth clients ({self._max_registered_clients}) reached.",
                )

            await super().register_client(client_info)

            if is_new and client_info.client_id:
                client_ids.append(client_info.client_id)
                await self._client_storage.put(
                    collection=_DCR_REGISTRY_COLLECTION,
                    key=_DCR_REGISTRY_KEY,
                    value={"ids": client_ids},
                )

        redirect_hosts = sorted(
            {urlparse(str(uri)).netloc for uri in client_info.redirect_uris if urlparse(str(uri)).netloc}
        )
        logger.info(
            "DCR 客户端注册成功：client_id=%s redirect_hosts=%s total=%d",
            client_info.client_id,
            redirect_hosts,
            len(client_ids),
        )
        audit.write_audit(
            "auth_event",
            decision="allow",
            client_id=client_info.client_id,
            extra={
                "stage": "register",
                "redirect_hosts": redirect_hosts,
                "total_clients": len(client_ids),
            },
        )

    # ------------------------------------------------------------------ 上游与回调
    def _create_direct_upstream_oauth_client(self):
        return super()._create_upstream_oauth_client()

    def _create_upstream_oauth_client(self):  # type: ignore[override]
        verifier = self._token_validator
        effective_proxy = (
            verifier._active_proxy() if isinstance(verifier, LoginAllowlistVerifier) else self._proxy
        )
        if effective_proxy:
            from authlib.integrations.httpx_client import AsyncOAuth2Client

            connect_timeout = (
                verifier._connect_timeout_seconds
                if isinstance(verifier, LoginAllowlistVerifier)
                else min(_DEFAULT_CONNECT_TIMEOUT_SECONDS, self._verify_timeout_seconds)
            )
            login_timeout = max(self._verify_timeout_seconds, _LOGIN_MIN_TIMEOUT_SECONDS)
            login_connect = min(max(connect_timeout, _LOGIN_MIN_CONNECT_TIMEOUT_SECONDS), login_timeout)
            inner = AsyncOAuth2Client(
                client_id=self._upstream_client_id,
                client_secret=(
                    self._upstream_client_secret.get_secret_value()
                    if self._upstream_client_secret is not None
                    else None
                ),
                token_endpoint_auth_method=self._token_endpoint_auth_method,
                timeout=httpx.Timeout(login_timeout, connect=login_connect),
                proxy=effective_proxy,
            )
        else:
            inner = self._create_direct_upstream_oauth_client()
        return _GuardedOAuthClient(inner, self, proxy_used=bool(effective_proxy))

    async def _handle_idp_callback(self, request: Request):  # type: ignore[override]
        """父类单次换票并建码；随后按 GitHub 登录名裁决，拒绝则撤销授权码。"""
        started = time.monotonic()
        response = await super()._handle_idp_callback(request)

        location = response.headers.get("location") if response.status_code == 302 else None
        parsed = urlparse(location) if location else None
        query = parse_qs(parsed.query) if parsed and parsed.query else {}

        if response.status_code == 302 and "code" in query and "error" not in query:
            client_code = query["code"][0]
            code_model = await self._code_store.get(key=client_code)
            tokens = getattr(code_model, "idp_tokens", None) or {}
            try:
                await self._admit(tokens.get("access_token"))
            except LoginNotAllowed as exc:
                # 撤销刚签发的授权码：没有 code，Gemini 无法换取任何令牌
                try:
                    await self._code_store.delete(key=client_code)
                except Exception:  # noqa: BLE001
                    pass
                audit.write_audit(
                    "auth_event",
                    decision="deny",
                    error_code="LOGIN_NOT_ALLOWED",
                    extra={
                        "github_login": exc.login,
                        "allowed": sorted(self._allowlist),
                        "stage": "idp_callback",
                        "response": 403,
                        "auth_code_revoked": True,
                    },
                )
                self._log_callback_exit(
                    status_code=403,
                    parsed=None,
                    query={},
                    duration_ms=int((time.monotonic() - started) * 1000),
                )
                return HTMLResponse(content=_forbidden_html(exc.login), status_code=403)
            except UpstreamAuthError as exc:
                try:
                    await self._code_store.delete(key=client_code)
                except Exception:  # noqa: BLE001
                    pass
                logger.warning("上游 GitHub 身份校验异常：status=%d %s", exc.status_code, exc)
                audit.write_audit(
                    "auth_event",
                    decision="error",
                    error_code="UPSTREAM_GITHUB_ERROR",
                    extra={
                        "stage": "idp_callback",
                        "response": exc.status_code,
                        "reason": str(exc)[:300],
                        "auth_code_revoked": True,
                    },
                )
                self._log_callback_exit(
                    status_code=exc.status_code,
                    parsed=None,
                    query={},
                    duration_ms=int((time.monotonic() - started) * 1000),
                )
                return HTMLResponse(
                    content=_upstream_error_html(exc.status_code, str(exc)),
                    status_code=exc.status_code,
                )

        self._log_callback_exit(
            status_code=response.status_code,
            parsed=parsed,
            query=query,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
        return response

    def get_routes(self, mcp_path: str | None = None) -> list[Route]:
        """在保留父类路由行为的基础上，为 /token 增加脱敏诊断日志。"""
        routes = super().get_routes(mcp_path)
        wrapped_routes: list[Route] = []
        for route in routes:
            if (
                isinstance(route, Route)
                and route.path == "/token"
                and route.methods is not None
                and "POST" in route.methods
            ):
                wrapped_routes.append(
                    Route(
                        path=route.path,
                        endpoint=_TokenEndpointLoggerASGI(route.app, self),
                        methods=route.methods,
                        name=route.name,
                        include_in_schema=route.include_in_schema,
                    )
                )
            else:
                wrapped_routes.append(route)
        return wrapped_routes

    def _log_token_endpoint(
        self,
        *,
        scope: Any,
        raw_body: bytes,
        status_code: int,
        resp_body: bytes,
        duration_ms: int,
    ) -> None:
        auth_header = ""
        for k, v in scope.get("headers", ()):
            if k.lower() == b"authorization":
                auth_header = v.decode("latin-1", errors="ignore")
                break

        diag: dict[str, Any] = {
            "stage": "token_endpoint",
            "has_basic_auth": auth_header.lower().startswith("basic "),
            "status_code": status_code,
            "duration_ms": duration_ms,
        }
        client_id: str | None = None
        try:
            parsed = parse_qs(raw_body.decode("utf-8", errors="replace"), keep_blank_values=True)
            diag["form_param_names"] = sorted(parsed.keys())
            grant_type = (parsed.get("grant_type") or [""])[0]
            if grant_type:
                diag["grant_type"] = grant_type
            raw_cid = (parsed.get("client_id") or [""])[0]
            if raw_cid:
                client_id = raw_cid
            diag["has_code"] = bool((parsed.get("code") or [""])[0])
            diag["has_code_verifier"] = bool((parsed.get("code_verifier") or [""])[0])
            diag["has_refresh_token"] = bool((parsed.get("refresh_token") or [""])[0])
            redirect_uri = (parsed.get("redirect_uri") or [""])[0]
            diag["has_redirect_uri"] = bool(redirect_uri)
            if redirect_uri:
                diag["redirect_host"] = urlparse(redirect_uri).netloc or None
        except Exception:  # noqa: BLE001
            diag["form_parse_error"] = True

        error_code: str | None = None
        if status_code >= 400 and resp_body:
            try:
                body = json.loads(resp_body.decode("utf-8", errors="replace"))
                if isinstance(body, dict):
                    raw_err = body.get("error")
                    if raw_err is not None:
                        error_code = str(raw_err)
                        diag["error"] = error_code
                    raw_desc = body.get("error_description")
                    if raw_desc is not None:
                        diag["error_description"] = str(raw_desc)[:200]
            except Exception:  # noqa: BLE001
                pass

        if status_code >= 400:
            logger.warning("OAuth /token 请求失败：client_id=%s %s", client_id, diag)
            decision = "deny"
        else:
            logger.info("OAuth /token 请求成功：client_id=%s %s", client_id, diag)
            decision = "allow"

        audit.write_audit(
            "auth_event",
            decision=decision,
            error_code=error_code,
            duration_ms=duration_ms,
            client_id=client_id,
            extra=diag,
        )

    # ------------------------------------------------------------------ 诊断与裁决
    def _log_callback_exit(
        self,
        *,
        status_code: int,
        parsed: ParseResult | None,
        query: dict[str, list[str]],
        duration_ms: int,
    ) -> None:
        has_error = "error" in query
        error_val = query["error"][0] if has_error and query["error"] else None
        info: dict[str, Any] = {
            "stage": "idp_callback_exit",
            "status_code": status_code,
            "target_host": parsed.netloc if parsed and parsed.netloc else None,
            "target_path": parsed.path if parsed and parsed.path else None,
            "query_param_names": sorted(query.keys()),
            "has_error": has_error,
            "duration_ms": duration_ms,
        }
        if error_val is not None:
            info["error"] = error_val

        if status_code >= 400 or has_error:
            logger.warning("OAuth /auth/callback 出口异常：%s", info)
            decision = "deny" if status_code == 403 else "error"
        else:
            logger.info("OAuth /auth/callback 出口：%s", info)
            decision = "allow"

        audit.write_audit(
            "auth_event",
            decision=decision,
            error_code=error_val,
            duration_ms=duration_ms,
            extra=info,
        )

    def _exchange_diagnostics(self, kwargs: dict[str, Any]) -> dict[str, Any]:
        """换票请求的非敏感诊断信息（绝不包含 code / secret / verifier 明文）。"""
        redirect_uri = kwargs.get("redirect_uri")
        expected = f"{str(self.base_url).rstrip('/')}{self._redirect_path}"
        return {
            "endpoint": self._upstream_token_endpoint,
            "client_id": self._upstream_client_id,
            "has_client_secret": self._upstream_client_secret is not None,
            "auth_method": self._token_endpoint_auth_method or "client_secret_post(authlib默认)",
            "forward_pkce": self._forward_pkce,
            "has_code": bool(kwargs.get("code")),
            "has_code_verifier": "code_verifier" in kwargs,
            "code_len": len(str(kwargs.get("code") or "")),
            "redirect_uri": redirect_uri,
            "redirect_uri_matches_callback": (
                str(redirect_uri).rstrip("/") == expected if redirect_uri else None
            ),
            "extra_token_params": sorted((self._extra_token_params or {}).keys()),
        }

    def _log_exchange_success(self, kwargs: dict[str, Any], elapsed: float) -> None:
        info = self._exchange_diagnostics(kwargs)
        info["duration_ms"] = int(elapsed * 1000)
        logger.info("GitHub 授权码换票成功：%s", info)
        audit.write_audit("auth_event", decision="allow", extra={"stage": "token_exchange", **info})

    def _log_exchange_failure(
        self, kwargs: dict[str, Any], exc: Exception, elapsed: float
    ) -> None:
        info = self._exchange_diagnostics(kwargs)
        info["duration_ms"] = int(elapsed * 1000)
        info["error"] = str(exc)[:300]
        logger.error("GitHub 授权码换票失败：%s", info)
        audit.write_audit(
            "auth_event",
            decision="error",
            error_code="IDP_EXCHANGE_FAILED",
            extra={"stage": "token_exchange", **info},
        )

    async def _admit(self, access_token: str | None) -> None:
        """换票成功后立即裁决身份；缺失 token 或不在白名单一律 fail-closed 抛 LoginNotAllowed。"""
        if not access_token:
            raise LoginNotAllowed(None)
        started = time.monotonic()
        login = await self._fetch_login(access_token)
        elapsed_ms = int((time.monotonic() - started) * 1000)

        if login and login.lower() in self._allowlist:
            audit.write_audit(
                "auth_event",
                decision="allow",
                duration_ms=elapsed_ms,
                extra={"github_login": login, "stage": "idp_callback"},
            )
            return

        raise LoginNotAllowed(login)

    async def _fetch_login(self, access_token: str) -> str | None:
        verifier = self._token_validator
        # 复用令牌校验器的「代理失败跳过」状态：代理不可达时登录回调也不再白等一轮超时
        effective_proxy = (
            verifier._active_proxy() if isinstance(verifier, LoginAllowlistVerifier) else self._proxy
        )
        # 登录回调允许最多 2 次尝试（有代理时第 1 次走代理、失败切直连；无代理时直连瞬时失败短延迟重试 1 次）
        attempts_plan: list[str | None] = [effective_proxy, None] if effective_proxy else [None, None]
        resp: httpx.Response | None = None
        last_exc: Exception | None = None
        base_connect = (
            verifier._connect_timeout_seconds
            if isinstance(verifier, LoginAllowlistVerifier)
            else min(_DEFAULT_CONNECT_TIMEOUT_SECONDS, self._verify_timeout_seconds)
        )
        attempt_timeout = max(self._verify_timeout_seconds, _LOGIN_MIN_TIMEOUT_SECONDS)
        connect_timeout = min(max(base_connect, _LOGIN_MIN_CONNECT_TIMEOUT_SECONDS), attempt_timeout)
        client_timeout = httpx.Timeout(attempt_timeout, connect=connect_timeout)
        retry_delay = getattr(self, "_login_retry_delay_seconds", 0.25)

        for idx, proxy_url in enumerate(attempts_plan):
            has_next = idx + 1 < len(attempts_plan)
            try:
                async with httpx.AsyncClient(
                    timeout=client_timeout,
                    proxy=proxy_url,
                ) as client:
                    resp = await client.get(
                        "https://api.github.com/user",
                        headers={
                            "Authorization": f"Bearer {access_token}",
                            "Accept": "application/vnd.github.v3+json",
                            "User-Agent": "gemini-win-mcp-oauth",
                        },
                    )
            except (
                httpx.ProxyError,
                httpx.ConnectError,
                httpx.ConnectTimeout,
                httpx.ReadTimeout,
                httpx.RemoteProtocolError,
            ) as exc:
                last_exc = exc
                if has_next:
                    if proxy_url is not None:
                        if isinstance(verifier, LoginAllowlistVerifier):
                            verifier._arm_proxy_skip()
                        logger.warning(
                            "OAuth 回调查询 GitHub 代理失败（%s），回退直连重试",
                            _format_exc_reason(exc),
                        )
                    else:
                        logger.warning(
                            "OAuth 回调查询 GitHub 瞬时失败（%s），短暂停顿后重试",
                            _format_exc_reason(exc),
                        )
                        if retry_delay > 0:
                            await anyio.sleep(retry_delay)
                    continue
                if isinstance(exc, httpx.TimeoutException):
                    raise UpstreamAuthError(
                        f"请求 GitHub 用户信息超时：{_format_exc_reason(exc)}", status_code=503
                    ) from exc
                raise UpstreamAuthError(
                    f"请求 GitHub 用户信息网络失败：{_format_exc_reason(exc)}", status_code=502
                ) from exc
            except httpx.TimeoutException as exc:
                raise UpstreamAuthError(
                    f"请求 GitHub 用户信息超时：{_format_exc_reason(exc)}", status_code=503
                ) from exc
            except httpx.HTTPError as exc:
                raise UpstreamAuthError(
                    f"请求 GitHub 用户信息网络失败：{_format_exc_reason(exc)}", status_code=502
                ) from exc

            if (resp.status_code >= 500 or resp.status_code == 429) and has_next:
                logger.warning(
                    "OAuth 回调查询 GitHub 返回 HTTP %d，短暂停顿后重试",
                    resp.status_code,
                )
                if retry_delay > 0:
                    await anyio.sleep(retry_delay)
                continue
            last_exc = None
            break

        if resp is None:
            raise UpstreamAuthError(f"请求 GitHub 用户信息网络失败：{last_exc}", status_code=502)

        if resp.status_code == 429:
            raise UpstreamAuthError(
                "GitHub 用户信息接口触发限流 HTTP 429",
                status_code=503,
            )
        if resp.status_code >= 500:
            code = 503 if resp.status_code == 503 else 502
            raise UpstreamAuthError(
                f"GitHub 用户信息接口返回服务端错误 HTTP {resp.status_code}",
                status_code=code,
            )
        if resp.status_code != 200:
            return None
        try:
            payload = resp.json()
        except ValueError as exc:
            raise UpstreamAuthError("GitHub 用户信息接口返回非法 JSON", status_code=502) from exc
        if not isinstance(payload, dict):
            return None
        login = str(payload.get("login") or "") or None
        if login and login.lower() in self._allowlist and isinstance(verifier, LoginAllowlistVerifier):
            # 顺手预热 verifier 主缓存与持久化 stale 缓存，登录后的首批 MCP 请求零回源
            await verifier.prime_verified_token(
                access_token,
                user_data=payload,
                oauth_scopes_header=resp.headers.get("x-oauth-scopes", ""),
            )
        return login


def _forbidden_html(login: str | None) -> str:
    shown = html.escape(login or "unknown", quote=True)
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>403 访问被拒绝</title>
<style>
 body{{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#0f1115;color:#e6e6e6;
      display:flex;align-items:center;justify-content:center;height:100vh;margin:0}}
 .card{{max-width:560px;padding:32px 36px;background:#171a21;border:1px solid #2b3040;border-radius:14px}}
 h1{{font-size:20px;margin:0 0 12px;color:#ff6b6b}}
 p{{line-height:1.7;margin:8px 0;color:#b9c0cf}}
 code{{background:#0b0d12;padding:2px 6px;border-radius:5px;color:#ffd479}}
</style></head><body><div class="card">
<h1>403 · 该 GitHub 账号未被授权</h1>
<p>你刚刚以 GitHub 账号 <code>{shown}</code> 登录，但该账号不在本 MCP Server 的白名单
 <code>ALLOWED_GITHUB_LOGINS</code> 中。</p>
<p>授权流程已终止，未签发任何令牌。请使用被授权的账号重新登录，或在
 <code>.env</code> 中把该用户名加入白名单后重启服务。</p>
</div></body></html>"""


def _upstream_error_html(status_code: int, detail: str) -> str:
    escaped_detail = html.escape(detail or "Upstream service unavailable", quote=True)
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>{status_code} 上游认证服务暂时不可用</title>
<style>
 body{{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#0f1115;color:#e6e6e6;
      display:flex;align-items:center;justify-content:center;height:100vh;margin:0}}
 .card{{max-width:560px;padding:32px 36px;background:#171a21;border:1px solid #2b3040;border-radius:14px}}
 h1{{font-size:20px;margin:0 0 12px;color:#ffd479}}
 p{{line-height:1.7;margin:8px 0;color:#b9c0cf}}
 code{{background:#0b0d12;padding:2px 6px;border-radius:5px;color:#ffd479}}
</style></head><body><div class="card">
<h1>{status_code} · 上游 GitHub 验证暂时不可用</h1>
<p>已完成回调前序步骤，但向 GitHub 查询当前登录账号时发生网络超时或上游异常，无法确认账号归属。</p>
<p>详情：<code>{escaped_detail}</code></p>
<p>本次授权码已安全撤销，请稍后重试登录。</p>
</div></body></html>"""
