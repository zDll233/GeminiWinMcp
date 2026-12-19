"""测试公共夹具：注入假 GitHubProvider 凭据并把 runtime 指向临时工作区。"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

# 必须在 import win_mcp.settings 之前设置，避免加载真实 .env
os.environ.setdefault("MCP_BASE_URL", "https://mcp.example.ts.net")
os.environ.setdefault("GITHUB_CLIENT_ID", "Ov23liTESTCLIENTID0000")
os.environ.setdefault("GITHUB_CLIENT_SECRET", "test-client-secret-value")
os.environ.setdefault("ALLOWED_GITHUB_LOGINS", "TestUser")
os.environ.setdefault("MCP_BIND_HOST", "127.0.0.1")
os.environ.setdefault("MCP_BIND_PORT", "54319")
os.environ.setdefault("MCP_REQUIRE_CONSENT", "false")
os.environ.setdefault("MCP_SKIP_CONFIRMATION", "true")
os.environ.setdefault("MCP_SERVER_NAME", "gemini-win-mcp")
# 测试固定签名密钥，避免在仓库 data/ 下生成真实密钥文件
os.environ.setdefault(
    "MCP_JWT_SIGNING_KEY", "pytest-signing-key-0123456789abcdefghijklmnopqrstuvwxyz"
)
# OAuth 状态与日志写到临时目录，避免污染仓库 data/fastmcp 与 data/logs
os.environ.setdefault(
    "MCP_STATE_DIR", tempfile.mkdtemp(prefix="gemini-win-mcp-pytest-state-")
)
os.environ.setdefault(
    "MCP_LOG_DIR", tempfile.mkdtemp(prefix="gemini-win-mcp-pytest-logs-")
)
# 上游校验加固参数固定为默认值，避免测试结果受本机 .env 影响
os.environ.setdefault("MCP_GITHUB_VERIFY_CACHE_SECONDS", "14400")
os.environ.setdefault("MCP_GITHUB_VERIFY_TIMEOUT_SECONDS", "5")
os.environ.setdefault("MCP_GITHUB_VERIFY_STALE_SECONDS", "604800")
os.environ.setdefault("MCP_GITHUB_VERIFY_STALE_BACKOFF_SECONDS", "60")
os.environ.setdefault("MCP_GITHUB_VERIFY_STALE_BACKOFF_MAX_SECONDS", "300")
os.environ.setdefault("MCP_GITHUB_VERIFY_PROXY_COOLDOWN_SECONDS", "60")
os.environ.setdefault("MCP_GITHUB_VERIFY_CONNECT_TIMEOUT_SECONDS", "2")
os.environ.setdefault("MCP_GITHUB_VERIFY_TOTAL_TIMEOUT_SECONDS", "6")
os.environ.setdefault("MCP_GITHUB_VERIFY_BG_CONNECT_TIMEOUT_SECONDS", "6")
os.environ.setdefault("MCP_GITHUB_VERIFY_BG_TOTAL_TIMEOUT_SECONDS", "15")
os.environ.setdefault("MCP_GITHUB_VERIFY_BACKGROUND_REFRESH", "true")
os.environ.setdefault("MCP_TIMEOUT_KEEP_ALIVE", "120")
os.environ.setdefault("MCP_SSE_PING_SECONDS", "8")
# 单元测试绝不使用本机真实代理
os.environ.setdefault("MCP_GITHUB_PROXY", "")


@pytest.fixture()
def workspace(tmp_path: Path):
    """构造一个临时白名单根目录 + 指向它的 Policy / Runtime。"""
    from win_mcp.guards.policy import Limits, Policy, RateLimits, WorkspaceRoot
    from win_mcp.guards.rate_limit import RateLimiter
    from win_mcp.runtime import Runtime, set_runtime
    from win_mcp.settings import load_settings

    root = tmp_path / "ws"
    (root / "sub").mkdir(parents=True)
    (root / "notes.md").write_text("hello world\nsecond line\n", encoding="utf-8")
    (root / "sub" / "app.py").write_text("print('hi')\n", encoding="utf-8")

    policy = Policy(
        roots=(WorkspaceRoot(alias="ws", path=root),),
        deny_absolute_prefixes=(str(tmp_path / "blocked"),),
        deny_segments=(".ssh", ".git"),
        deny_globs=(".env", ".env.*", "*.pem", "*.key", "id_rsa*"),
        write_deny_extensions=(".exe", ".dll"),
        limits=Limits(),
        rate_limits=RateLimits(),
        dangerous_command_patterns=_default_patterns(),
        self_dirs=(),
    )
    runtime = Runtime(settings=load_settings(), policy=policy, limiter=RateLimiter(policy.rate_limits))
    set_runtime(runtime)
    yield root
    set_runtime(None)


def _default_patterns():
    from win_mcp.guards.policy import load_policy

    return load_policy().dangerous_command_patterns
