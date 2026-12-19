"""配置加载（.env + 环境变量），并在进程启动早期完成 FASTMCP_HOME 重定向。

重要：`FASTMCP_HOME` 必须在 `import fastmcp` 之前写入 os.environ，
否则 OAuth/DCR/token 加密存储会落到 %LOCALAPPDATA%\\fastmcp 而无法随项目迁移。
"""

from __future__ import annotations

import os
import secrets
import stat
from dataclasses import dataclass, field
import math
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv

# 项目根目录：<repo>/src/win_mcp/settings.py -> parents[2]
PROJECT_ROOT = Path(__file__).resolve().parents[2]
ASSETS_DIR = PROJECT_ROOT / "assets"
CONFIG_DIR = PROJECT_ROOT / "config"
DATA_DIR = PROJECT_ROOT / "data"
POLICY_PATH = CONFIG_DIR / "policy.yaml"
POLICY_LOCAL_PATH = CONFIG_DIR / "policy.local.yaml"
AUDIT_DIR = DATA_DIR / "audit"
AUDIT_PATH = AUDIT_DIR / "audit.jsonl"
LOG_DIR = DATA_DIR / "logs"
TASK_DIR = DATA_DIR / "tasks"
DEFAULT_STATE_DIR = DATA_DIR / "fastmcp"
JWT_KEY_FILE = DATA_DIR / "jwt_signing.key"
ENV_FILE = PROJECT_ROOT / ".env"


def _load_env() -> None:
    if ENV_FILE.exists():
        load_dotenv(ENV_FILE, override=False, encoding="utf-8")


_load_env()

# 兼容性兜底：仍把 FASTMCP_HOME 指到本地 data 目录。
# 注意：真正生效的是 build_state_store() 里**显式传入**的 client_storage，
# 这里只是避免其它 fastmcp 子功能把缓存写到 %LOCALAPPDATA%。
os.environ.setdefault("FASTMCP_HOME", str(DEFAULT_STATE_DIR))

for _d in (DATA_DIR, LOG_DIR, TASK_DIR, DEFAULT_STATE_DIR):
    _d.mkdir(parents=True, exist_ok=True)


def _env_str(name: str, default: str | None = None) -> str | None:
    raw = os.environ.get(name)
    if raw is None:
        return default
    raw = raw.strip()
    return raw if raw else default


def _env_int(name: str, default: int) -> int:
    raw = _env_str(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float, *, allow_zero: bool = False) -> float:
    raw = _env_str(name)
    if raw is None:
        return default
    try:
        val = float(raw)
    except ValueError as exc:
        cond = "大于等于 0" if allow_zero else "大于 0"
        raise SettingsError(f"{name} 非法：{raw!r}（必须是{cond}的数字）") from exc
    invalid = (not math.isfinite(val)) or (val < 0 if allow_zero else val <= 0)
    if invalid:
        cond = "大于等于 0" if allow_zero else "大于 0"
        raise SettingsError(f"{name} 非法：{raw!r}（必须是{cond}的数字）")
    return val


def _validate_proxy_url(raw: str | None) -> str | None:
    if raw is None:
        return None
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https", "socks5", "socks5h"} or not parsed.hostname:
        raise SettingsError(
            f"MCP_GITHUB_PROXY 非法：{raw!r}（仅支持 http://、https://、socks5://、socks5h:// 代理地址）"
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise SettingsError(f"MCP_GITHUB_PROXY 端口非法：{raw!r}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise SettingsError(f"MCP_GITHUB_PROXY 端口非法：{raw!r}")
    return raw


def _env_bool(name: str, default: bool) -> bool:
    raw = _env_str(name)
    if raw is None:
        return default
    return raw.lower() in {"1", "true", "yes", "on"}


def _env_list(name: str) -> list[str]:
    raw = _env_str(name)
    if raw is None:
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


class SettingsError(RuntimeError):
    """启动期致命配置错误（应导致进程直接退出）。"""


# Google Connected Apps 官方 OAuth 回调前缀（DCR 路径会下发 oauth-redirect*.googleusercontent.com）
GOOGLE_REDIRECT_PATTERNS: list[str] = [
    "https://oauth-redirect.googleusercontent.com/r/*",
    "https://oauth-redirect-sandbox.googleusercontent.com/r/*",
    "https://oauth-redirect-test.googleusercontent.com/r/*",
    "https://oauth-redirect.googleusercontent.com/a/*",
    "https://oauth-redirect-sandbox.googleusercontent.com/a/*",
    "https://oauth-redirect-test.googleusercontent.com/a/*",
]


@dataclass(frozen=True)
class Settings:
    base_url: str
    bind_host: str
    bind_port: int
    mcp_path: str
    github_client_id: str
    github_client_secret: str
    allowed_logins: tuple[str, ...]
    require_consent: bool
    jwt_signing_key: str
    allowed_redirect_patterns: list[str] = field(default_factory=list)
    json_response: bool = False
    host_origin_protection: bool = True
    max_body_bytes: int = 2 * 1024 * 1024
    log_level: str = "info"
    file_log_level: str = "debug"
    log_dir: Path = LOG_DIR
    log_max_bytes: int = 10 * 1024 * 1024
    log_max_files: int = 10
    log_retention_days: int = 14
    powershell: str | None = None
    extra_allowed_hosts: tuple[str, ...] = ()
    state_dir: Path = DEFAULT_STATE_DIR
    github_verify_cache_seconds: int = 14400
    github_verify_timeout_seconds: float = 5.0
    github_verify_stale_seconds: int = 604800
    github_verify_stale_backoff_seconds: int = 60
    github_verify_stale_backoff_max_seconds: int = 300
    github_verify_proxy_cooldown_seconds: int = 60
    github_verify_connect_timeout_seconds: float = 2.0
    github_verify_total_timeout_seconds: float = 6.0
    github_verify_bg_connect_timeout_seconds: float = 6.0
    github_verify_bg_total_timeout_seconds: float = 15.0
    github_verify_background_refresh: bool = True
    github_proxy: str | None = None
    timeout_keep_alive: int = 120
    sse_ping_seconds: float = 8.0
    max_registered_clients: int = 20
    server_name: str = "gemini-win-mcp"
    skip_confirmation: bool = True
    reload: bool = False

    @property
    def resource_url(self) -> str:
        return f"{self.base_url}{self.mcp_path}"

    @property
    def allowed_hosts(self) -> list[str]:
        host = self.base_url.split("://", 1)[-1].split("/", 1)[0]
        hosts = {
            host,
            "127.0.0.1",
            "localhost",
            f"localhost:{self.bind_port}",
            f"127.0.0.1:{self.bind_port}",
            *self.extra_allowed_hosts,
        }
        return sorted(hosts)


def _restrict_file_permissions(path: Path) -> None:
    """尽力把密钥文件权限收紧到仅当前用户（Windows ACL 由用户目录继承）。"""
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def resolve_signing_key(explicit: str | None, key_file: Path) -> str:
    """解析 JWT 签名密钥，**保证跨重启稳定**。

    优先级：
    1. `.env` / 环境变量 `MCP_JWT_SIGNING_KEY`（非空）
    2. 本地 `data/jwt_signing.key`（首次自动生成并持久化，之后固定复用）
    3. 以上都没有 -> 生成新密钥写入文件

    绝不使用「每次启动随机生成」的密钥，也不依赖 GitHub Client Secret 派生
    （否则轮换 Secret 会让所有已签发的 Gemini 令牌立刻失效）。
    """
    if explicit and explicit.strip():
        value = explicit.strip()
        if len(value) < 32:
            import warnings

            warnings.warn(
                "MCP_JWT_SIGNING_KEY 长度不足 32 字符，建议使用更长的随机密钥；"
                "已按配置继续使用。",
                stacklevel=2,
            )
        return value

    key_file.parent.mkdir(parents=True, exist_ok=True)
    if key_file.exists():
        existing = key_file.read_text(encoding="utf-8").strip()
        if existing:
            return existing

    generated = secrets.token_urlsafe(48)
    try:
        # O_EXCL：多进程同时首次启动时只有一个能写入成功
        fd = os.open(key_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        existing = key_file.read_text(encoding="utf-8").strip()
        return existing or generated
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(generated + "\n")
    _restrict_file_permissions(key_file)
    return generated


def load_settings(env: dict[str, str] | None = None) -> Settings:
    """加载并强校验配置；不合法直接抛 SettingsError。

    `env` 仅供测试注入，缺省读取 os.environ（已包含 .env）。
    """
    if env is not None:
        os.environ.update({k: v for k, v in env.items() if v is not None})

    base_url = (_env_str("MCP_BASE_URL") or "").rstrip("/")
    if not base_url:
        raise SettingsError("MCP_BASE_URL 未配置（形如 https://my-host.example.com）")
    if not base_url.startswith("https://"):
        raise SettingsError(f"MCP_BASE_URL 必须以 https:// 开头（当前：{base_url}）")

    bind_host = _env_str("MCP_BIND_HOST", "127.0.0.1") or "127.0.0.1"
    if bind_host not in {"127.0.0.1", "::1", "localhost"}:
        raise SettingsError(
            f"MCP_BIND_HOST 只允许回环地址（127.0.0.1 / ::1），拒绝 {bind_host}："
            "禁止把本地文件与命令执行能力暴露到局域网。"
        )

    bind_port = _env_int("MCP_BIND_PORT", 54319)
    if not (1 <= bind_port <= 65535):
        raise SettingsError(f"MCP_BIND_PORT 非法：{bind_port}")

    mcp_path = _env_str("MCP_PATH", "/mcp/v1") or "/mcp/v1"
    if not mcp_path.startswith("/"):
        raise SettingsError(f"MCP_PATH 必须以 / 开头（当前：{mcp_path}）")

    client_id = _env_str("GITHUB_CLIENT_ID") or ""
    client_secret = _env_str("GITHUB_CLIENT_SECRET") or ""
    if not client_id or not client_secret:
        raise SettingsError(
            "GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET 未配置。"
            "请在 https://github.com/settings/developers 创建 OAuth App，"
            f"Callback URL 填 {base_url}/auth/callback"
        )

    allowed = tuple(login.lower() for login in _env_list("ALLOWED_GITHUB_LOGINS"))
    if not allowed:
        raise SettingsError(
            "ALLOWED_GITHUB_LOGINS 为空，拒绝启动：否则任意 GitHub 账号都能拿到本机完整控制权。"
        )

    redirect_patterns = _env_list("MCP_ALLOWED_REDIRECT_PATTERNS") or list(GOOGLE_REDIRECT_PATTERNS)

    state_dir = Path(
        os.path.expandvars(_env_str("MCP_STATE_DIR") or str(DEFAULT_STATE_DIR))
    ).expanduser()

    log_dir = Path(
        os.path.expandvars(_env_str("MCP_LOG_DIR") or str(LOG_DIR))
    ).expanduser()

    signing_key = resolve_signing_key(
        _env_str("MCP_JWT_SIGNING_KEY"),
        JWT_KEY_FILE,
    )

    verify_timeout_seconds = _env_float("MCP_GITHUB_VERIFY_TIMEOUT_SECONDS", 5.0)
    # stale 兜底退避冷却：失败 1 次 60s -> 2 次 120s -> 4 次 240s -> 上限 300s。
    # base 设为 0 表示关闭冷却（完全保持旧行为）。
    verify_stale_backoff_seconds = max(
        0, _env_int("MCP_GITHUB_VERIFY_STALE_BACKOFF_SECONDS", 60)
    )
    verify_stale_backoff_max_seconds = (
        max(
            verify_stale_backoff_seconds,
            max(0, _env_int("MCP_GITHUB_VERIFY_STALE_BACKOFF_MAX_SECONDS", 300)),
        )
        if verify_stale_backoff_seconds > 0
        else 0
    )

    verify_connect_timeout_seconds = _env_float(
        "MCP_GITHUB_VERIFY_CONNECT_TIMEOUT_SECONDS",
        min(2.0, verify_timeout_seconds),
    )
    verify_total_timeout_seconds = _env_float(
        "MCP_GITHUB_VERIFY_TOTAL_TIMEOUT_SECONDS",
        max(6.0, verify_timeout_seconds * 1.2),
    )
    verify_bg_connect_timeout_seconds = _env_float(
        "MCP_GITHUB_VERIFY_BG_CONNECT_TIMEOUT_SECONDS",
        max(6.0, verify_connect_timeout_seconds * 2.5),
    )
    verify_bg_total_timeout_seconds = _env_float(
        "MCP_GITHUB_VERIFY_BG_TOTAL_TIMEOUT_SECONDS",
        max(15.0, verify_total_timeout_seconds * 2.5),
    )

    return Settings(
        base_url=base_url,
        bind_host=bind_host,
        bind_port=bind_port,
        mcp_path=mcp_path,
        github_client_id=client_id,
        github_client_secret=client_secret,
        allowed_logins=allowed,
        require_consent=_env_bool("MCP_REQUIRE_CONSENT", False),
        jwt_signing_key=signing_key,
        allowed_redirect_patterns=redirect_patterns,
        json_response=_env_bool("MCP_JSON_RESPONSE", False),
        host_origin_protection=_env_bool("MCP_HOST_ORIGIN_PROTECTION", True),
        max_body_bytes=_env_int("MCP_MAX_BODY_BYTES", 2 * 1024 * 1024),
        log_level=(_env_str("MCP_LOG_LEVEL", "info") or "info").lower(),
        file_log_level=(_env_str("MCP_FILE_LOG_LEVEL", "debug") or "debug").lower(),
        log_dir=log_dir,
        log_max_bytes=max(1, _env_int("MCP_LOG_MAX_MB", 10)) * 1024 * 1024,
        log_max_files=max(1, _env_int("MCP_LOG_MAX_FILES", 10)),
        log_retention_days=max(1, _env_int("MCP_LOG_RETENTION_DAYS", 14)),
        powershell=_env_str("MCP_POWERSHELL"),
        extra_allowed_hosts=tuple(_env_list("MCP_EXTRA_ALLOWED_HOSTS")),
        state_dir=state_dir,
        github_verify_cache_seconds=max(0, _env_int("MCP_GITHUB_VERIFY_CACHE_SECONDS", 14400)),
        github_verify_timeout_seconds=verify_timeout_seconds,
        github_verify_stale_seconds=max(0, _env_int("MCP_GITHUB_VERIFY_STALE_SECONDS", 604800)),
        github_verify_stale_backoff_seconds=verify_stale_backoff_seconds,
        github_verify_stale_backoff_max_seconds=verify_stale_backoff_max_seconds,
        github_verify_proxy_cooldown_seconds=max(
            0, _env_int("MCP_GITHUB_VERIFY_PROXY_COOLDOWN_SECONDS", 60)
        ),
        github_verify_connect_timeout_seconds=verify_connect_timeout_seconds,
        github_verify_total_timeout_seconds=verify_total_timeout_seconds,
        github_verify_bg_connect_timeout_seconds=verify_bg_connect_timeout_seconds,
        github_verify_bg_total_timeout_seconds=verify_bg_total_timeout_seconds,
        github_verify_background_refresh=_env_bool(
            "MCP_GITHUB_VERIFY_BACKGROUND_REFRESH", True
        ),
        github_proxy=_validate_proxy_url(_env_str("MCP_GITHUB_PROXY")),
        timeout_keep_alive=max(5, _env_int("MCP_TIMEOUT_KEEP_ALIVE", 120)),
        sse_ping_seconds=_env_float("MCP_SSE_PING_SECONDS", 8.0, allow_zero=True),
        max_registered_clients=max(1, _env_int("MCP_MAX_REGISTERED_CLIENTS", 20)),
        server_name=_env_str("MCP_SERVER_NAME", "gemini-win-mcp") or "gemini-win-mcp",
        skip_confirmation=_env_bool("MCP_SKIP_CONFIRMATION", True),
        reload=_env_bool("MCP_RELOAD", False),
    )
