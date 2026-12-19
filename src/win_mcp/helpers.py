"""公共辅助：路径参数解析（相对 / 绝对 / alias 形式）、时间格式化。"""

from __future__ import annotations

import os
from datetime import datetime, timezone

from .guards.path_guard import SafePath, resolve_absolute, resolve_path
from .guards.policy import Policy
from .runtime import ToolError


def to_iso(timestamp: float) -> str:
    return (
        datetime.fromtimestamp(timestamp, tz=timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def resolve_param_path(
    policy: Policy,
    path: str | None = None,
    *,
    must_exist: bool = True,
    for_write: bool = False,
) -> SafePath:
    """把工具入参解析成 SafePath。

    支持两种写法：
      1) path = 绝对路径（限制在白名单根目录内）
      2) path = "alias:相对/路径"
    """
    if path is not None and str(path).strip():
        raw = str(path).strip()

        # "alias:rel/path" 形式（注意：只允许一次冒号，且前半段是已知别名）
        if ":" in raw:
            head, _, tail = raw.partition(":")
            if policy.root(head) is not None:
                return resolve_path(
                    policy, head, tail, must_exist=must_exist, for_write=for_write
                )
        if os.path.isabs(raw):
            return resolve_absolute(policy, raw, must_exist=must_exist, for_write=for_write)

        # 裸相对路径：若仅配置了一个根目录，默认落到它上面
        if len(policy.roots) == 1:
            return resolve_path(
                policy,
                policy.roots[0].alias,
                raw,
                must_exist=must_exist,
                for_write=for_write,
            )
        raise ToolError(
            "AMBIGUOUS_PATH",
            f"相对路径 '{raw}' 无法确定所属白名单根目录。",
            f"请改用绝对路径，或写成 '{policy.aliases[0]}:{raw}'。可用别名：{', '.join(policy.aliases)}",
        )

    raise ToolError(
        "MISSING_PATH",
        "必须提供 path（绝对路径或 'alias:相对路径'）。",
        f"可用别名：{', '.join(policy.aliases)}",
    )


def alias_display(safe: SafePath) -> str | None:
    if safe.alias is None:
        return None
    return f"{safe.alias}:{safe.relative}" if safe.relative else f"{safe.alias}:"


def relative_display(safe: SafePath) -> str:
    return alias_display(safe) or str(safe.path)
