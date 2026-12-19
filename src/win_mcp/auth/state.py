"""OAuth 状态持久化：DCR 客户端注册、授权码、上游 Token、JTI 映射、刷新令牌。

为什么必须显式指定 `client_storage`：
FastMCP 的 `OAuthProxy` 在未传 `client_storage` 时会自己造一个
`FileTreeStore`，路径取自 `fastmcp.settings.home`（即 `FASTMCP_HOME` 环境变量），
且目录名由「JWT 签名密钥派生出的加密密钥指纹」决定，存在两个坑：

1. `FASTMCP_HOME` 必须在 `import fastmcp` **之前**写入环境变量才生效，
   任何入口的导入顺序偏差都会让存储悄悄落到 `%LOCALAPPDATA%\\fastmcp`；
2. 若签名密钥来自 GitHub Client Secret，轮换 Secret 会改变目录指纹，
   旧 Token 直接"消失"，Gemini 必须重新绑定。

这里改为由我们显式传入：目录固定在 `MCP_STATE_DIR`（默认 `data/fastmcp/oauth-proxy`），
加密密钥由**本地固定的** JWT 签名密钥稳定派生，跨重启完全可复现。
"""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

from ..settings import Settings


def derive_storage_fernet_key(signing_key: str) -> bytes:
    """由固定签名密钥派生 Fernet 密钥（确定性，跨重启一致）。"""
    digest = hashlib.sha256(b"gemini-win-mcp-oauth-state-v1:" + signing_key.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def build_state_store(settings: Settings):
    """构造持久化 AsyncKeyValue 存储（加密文件树）。"""
    from cryptography.fernet import Fernet
    from key_value.aio.stores.filetree import (
        FileTreeStore,
        FileTreeV1CollectionSanitizationStrategy,
        FileTreeV1KeySanitizationStrategy,
    )
    from key_value.aio.wrappers.encryption import FernetEncryptionWrapper

    state_root: Path = settings.state_dir / "oauth-proxy"
    state_root.mkdir(parents=True, exist_ok=True)

    file_store = FileTreeStore(
        data_directory=state_root,
        key_sanitization_strategy=FileTreeV1KeySanitizationStrategy(state_root),
        collection_sanitization_strategy=FileTreeV1CollectionSanitizationStrategy(state_root),
    )
    return FernetEncryptionWrapper(
        key_value=file_store,
        fernet=Fernet(key=derive_storage_fernet_key(settings.jwt_signing_key)),
        raise_on_decryption_error=False,
    )


def state_summary(settings: Settings) -> dict[str, object]:
    """给 get_workspace_info / 启动日志用的存储自检信息。"""
    root = settings.state_dir / "oauth-proxy"
    files = 0
    total = 0
    if root.exists():
        for item in root.rglob("*"):
            if item.is_file():
                files += 1
                try:
                    total += item.stat().st_size
                except OSError:
                    pass
    key_hash = hashlib.sha256(settings.jwt_signing_key.encode("utf-8")).hexdigest()[:12]
    return {
        "state_dir": str(root),
        "state_exists": root.exists(),
        "state_files": files,
        "state_bytes": total,
        "signing_key_source": "env" if _env_key_override() else "file",
        "signing_key_fingerprint": key_hash,
    }


def _env_key_override() -> bool:
    import os

    return bool((os.environ.get("MCP_JWT_SIGNING_KEY") or "").strip())
