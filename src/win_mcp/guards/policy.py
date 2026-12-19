"""策略加载：config/policy.yaml -> 不可变策略模型。

策略文件只能由用户手工编辑，工具的入参无法影响它。
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from typing import Any

import yaml

from ..settings import POLICY_LOCAL_PATH, POLICY_PATH, PROJECT_ROOT


class PolicyError(RuntimeError):
    """policy.yaml 缺失或非法。"""


@dataclass(frozen=True)
class WorkspaceRoot:
    alias: str
    path: Path


@dataclass(frozen=True)
class Limits:
    max_read_bytes: int = 2 * 1024 * 1024
    max_read_chars: int = 65536
    default_read_lines: int = 800
    max_read_lines: int = 5000
    max_write_bytes: int = 512 * 1024
    max_edit_file_bytes: int = 4 * 1024 * 1024
    max_diff_chars: int = 8000
    max_command_output_chars: int = 32768
    max_directory_entries: int = 1000
    max_directory_depth: int = 8
    max_search_files: int = 10000
    max_search_results: int = 500
    search_clip_line_chars: int = 400
    search_timeout_seconds: float = 12.0
    default_command_timeout_seconds: int = 60
    max_command_timeout_seconds: int = 300
    git_timeout_seconds: int = 30
    background_log_tail_chars: int = 24000
    max_background_wait_seconds: int = 45


@dataclass(frozen=True)
class RateLimits:
    read_per_minute: int = 300
    write_per_minute: int = 120
    exec_per_minute: int = 60


@dataclass(frozen=True)
class Policy:
    roots: tuple[WorkspaceRoot, ...]
    deny_absolute_prefixes: tuple[str, ...]
    deny_segments: tuple[str, ...]
    deny_globs: tuple[str, ...]
    write_deny_extensions: tuple[str, ...]
    limits: Limits
    rate_limits: RateLimits
    dangerous_command_patterns: tuple[re.Pattern[str], ...]
    self_dirs: tuple[Path, ...]
    write_protected_files: tuple[Path, ...] = ()
    passthrough_env: tuple[str, ...] = ()
    self_directory_access: str = "data_only"
    extra_skip_dirs: tuple[str, ...] = ()

    def root(self, alias: str) -> WorkspaceRoot | None:
        for r in self.roots:
            if r.alias == alias:
                return r
        return None

    @property
    def aliases(self) -> list[str]:
        return [r.alias for r in self.roots]

    @property
    def is_unrestricted(self) -> bool:
        return self.self_directory_access == "unrestricted"


def _as_tuple(raw: object) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        return (raw,)
    return tuple(str(item) for item in raw)  # type: ignore[arg-type]


_SHALLOW_MERGE_DICT_KEYS = frozenset({"limits", "rate_limits"})


def merge_policy_dicts(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """合并基础策略与本地覆盖策略。

    顶层标量与列表由 override 覆盖；嵌套字典 limits / rate_limits 做浅合并，
    支持本地仅覆写单个限额项。
    """
    merged: dict[str, Any] = dict(base)
    for key, val in override.items():
        if key in _SHALLOW_MERGE_DICT_KEYS:
            if val is None:
                continue
            if isinstance(val, dict):
                base_val = merged.get(key)
                merged[key] = {**(base_val if isinstance(base_val, dict) else {}), **val}
            else:
                merged[key] = val
        else:
            merged[key] = val
    return merged


def _load_yaml_mapping(file_path: Path, label: str) -> dict[str, Any]:
    with file_path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    if not isinstance(raw, dict):
        raise PolicyError(f"{label} 顶层必须是映射")
    return raw


def load_policy(path: Path | None = None, *, local_path: Path | None = None) -> Policy:
    policy_path = path or POLICY_PATH
    if not policy_path.exists():
        raise PolicyError(f"策略文件不存在：{policy_path}")

    raw = _load_yaml_mapping(policy_path, policy_path.name)

    effective_local_path = POLICY_LOCAL_PATH if (path is None and local_path is None) else local_path
    if effective_local_path is not None and effective_local_path.exists():
        local_raw = _load_yaml_mapping(effective_local_path, effective_local_path.name)
        raw = merge_policy_dicts(raw, local_raw)

    roots_raw = raw.get("workspace_roots") or []
    roots: list[WorkspaceRoot] = []
    for item in roots_raw:
        if not isinstance(item, dict) or "alias" not in item or "path" not in item:
            raise PolicyError(f"workspace_roots 条目非法：{item!r}")
        alias = str(item["alias"]).strip()
        root_path = Path(os.path.expandvars(str(item["path"]))).expanduser()
        if not root_path.is_absolute():
            root_path = (PROJECT_ROOT / root_path).resolve()
        if not alias:
            raise PolicyError(f"workspace_roots 存在空别名：{item!r}")
        if any(r.alias == alias for r in roots):
            raise PolicyError(f"workspace_roots 别名重复：{alias}")
        roots.append(WorkspaceRoot(alias=alias, path=root_path))
    if not roots:
        raise PolicyError("workspace_roots 不能为空，否则所有工具都不可用")

    limits_raw = raw.get("limits") or {}
    rate_raw = raw.get("rate_limits") or {}

    limits = Limits(**{k: v for k, v in limits_raw.items() if k in Limits.__dataclass_fields__})
    rate_limits = RateLimits(
        **{k: v for k, v in rate_raw.items() if k in RateLimits.__dataclass_fields__}
    )

    patterns: list[re.Pattern[str]] = []
    for pat in _as_tuple(raw.get("dangerous_command_patterns")):
        try:
            patterns.append(re.compile(pat))
        except re.error as exc:  # 策略写错要在启动期暴露
            raise PolicyError(f"高危命令正则非法 {pat!r}: {exc}") from exc

    raw_access = str(raw.get("self_directory_access") or "data_only").strip().lower()
    if raw_access not in {"data_only", "unrestricted"}:
        raise PolicyError(
            f"self_directory_access 非法：{raw_access!r}（仅支持 'data_only' 或 'unrestricted'）"
        )

    if raw_access == "unrestricted":
        self_dirs: tuple[Path, ...] = ()
        write_protected_files: tuple[Path, ...] = ()
    else:
        # 仅保护 data/（密钥、OAuth 持久化状态、审计日志）；src/、tests/、config/、scripts/ 允许自迭代读写，.env* 由 deny_globs 拦截
        self_dirs = (
            Path(os.path.realpath(PROJECT_ROOT / "data")),
        )
        protected: list[Path] = [Path(os.path.realpath(policy_path))]
        if effective_local_path is not None:
            local_real = Path(os.path.realpath(effective_local_path))
            if local_real not in protected:
                protected.append(local_real)
        write_protected_files = tuple(protected)
    passthrough_env = tuple(
        name.strip() for name in _as_tuple(raw.get("passthrough_env")) if name.strip()
    )
    deny_absolute_prefixes = tuple(
        str(Path(os.path.expandvars(prefix)).expanduser())
        for prefix in _as_tuple(raw.get("deny_absolute_prefixes"))
    )

    return Policy(
        roots=tuple(roots),
        deny_absolute_prefixes=deny_absolute_prefixes,
        deny_segments=tuple(seg.lower() for seg in _as_tuple(raw.get("deny_segments"))),
        deny_globs=tuple(g.lower() for g in _as_tuple(raw.get("deny_globs"))),
        write_deny_extensions=tuple(e.lower() for e in _as_tuple(raw.get("write_deny_extensions"))),
        limits=limits,
        rate_limits=rate_limits,
        dangerous_command_patterns=tuple(patterns),
        self_dirs=self_dirs,
        write_protected_files=write_protected_files,
        passthrough_env=passthrough_env,
        self_directory_access=raw_access,
        extra_skip_dirs=tuple(
            d.strip().lower() for d in _as_tuple(raw.get("skip_dirs")) if d.strip()
        ),
    )
