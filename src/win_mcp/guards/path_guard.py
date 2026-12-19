"""Windows 路径安全校验。

设计原则：
* 只接受白名单根目录内的绝对路径，或 `root_alias` + `relative_path`。
* 所有校验在代码层硬编码，不依赖提示词自觉。
* 任何一步失败都抛 `PathGuardError`，由工具层转成 JSON 错误或 MCP 错误码。
"""

from __future__ import annotations

import fnmatch
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from .policy import Policy, WorkspaceRoot

FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

RESERVED_DEVICE_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

_ILLEGAL_CHARS = {"\x00", "\r", "\n"}


class PathGuardError(Exception):
    """路径越权 / 非法。"""

    def __init__(self, code: str, message: str, hint: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint


@dataclass(frozen=True)
class SafePath:
    """已通过全部校验的路径。"""

    alias: str | None
    root: Path
    path: Path
    relative: str


def _norm(p: str | Path) -> str:
    return os.path.normcase(os.path.normpath(str(p)))


def is_reparse_point(path: Path) -> bool:
    """符号链接 / Junction / 其他重解析点。"""
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
    except OSError:
        return False
    return bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


def _check_segment_name(segment: str) -> None:
    if segment in {"", ".", ".."}:
        return
    if segment != segment.rstrip(" ."):
        raise PathGuardError(
            "INVALID_PATH",
            f"路径段 '{segment}' 包含非法尾部点或空白字符（Windows NTFS 歧义风险）。",
            "请移除文件名末尾的点或空格。",
        )
    stem = segment.split(".", 1)[0].strip().upper()
    if stem in RESERVED_DEVICE_NAMES:
        raise PathGuardError(
            "RESERVED_NAME",
            f"路径段 '{segment}' 命中 Windows 保留设备名，禁止访问。",
            "请改用真实文件名，避免 CON/PRN/AUX/NUL/COM1-9/LPT1-9。",
        )


def sanitize_relative(relative: str) -> list[str]:
    """把相对路径拆成安全的路径段列表；任何危险写法立即拒绝。"""
    if not isinstance(relative, str):
        raise PathGuardError("INVALID_PATH", "relative_path 必须是字符串。")
    if any(ch in relative for ch in _ILLEGAL_CHARS):
        raise PathGuardError("INVALID_PATH", "路径包含空字节或换行等非法字符。")

    raw = relative.lstrip()
    # 统一分隔符后判断前缀
    probe = raw.replace("\\", "/")
    if probe.startswith("//"):
        raise PathGuardError("UNC_PATH", "禁止 UNC 路径（\\\\server\\share）。")
    if probe.startswith("/"):
        # 单个前导斜杠在 Windows 语义中是「当前盘符根目录」，等同绝对路径
        raise PathGuardError(
            "ABSOLUTE_NOT_ALLOWED",
            "relative_path 不允许以 / 或 \\ 开头（会被解释为盘符根目录的绝对路径）。",
            "请传入相对路径，或改用 path 参数传绝对路径。",
        )
    if raw.startswith("\\\\?\\") or raw.startswith("\\\\.\\"):
        raise PathGuardError("EXTENDED_PATH", "禁止 Windows 扩展路径前缀（\\\\?\\ 或 \\\\.\\）。")
    if ":" in raw:
        raise PathGuardError(
            "DRIVE_OR_ADS",
            "路径中禁止出现冒号：既防止盘符绝对路径，也防止 NTFS 备用数据流（ADS）。",
        )

    segments: list[str] = []
    for part in probe.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            raise PathGuardError(
                "PATH_TRAVERSAL",
                "路径中禁止出现 '..' 段，杜绝目录穿越。",
                "请直接使用白名单根目录内的相对路径。",
            )
        _check_segment_name(part)
        segments.append(part)
    return segments


def _match_any(name: str, patterns: tuple[str, ...]) -> str | None:
    lowered = name.lower()
    for pattern in patterns:
        if fnmatch.fnmatchcase(lowered, pattern):
            return pattern
    return None


def _is_within_project_root(target_real: Path) -> bool:
    try:
        from ..settings import PROJECT_ROOT

        root_norm = _norm(os.path.realpath(PROJECT_ROOT))
        target_norm = _norm(target_real)
        return os.path.commonpath([root_norm, target_norm]) == root_norm
    except Exception:
        return False


def _assert_not_denied(policy: Policy, target_real: Path, *, for_write: bool) -> None:
    if policy.is_unrestricted:
        return

    target_norm = _norm(target_real)

    # 1) 绝对路径前缀黑名单
    for prefix in policy.deny_absolute_prefixes:
        prefix_norm = _norm(prefix)
        if target_norm == prefix_norm or target_norm.startswith(prefix_norm + os.sep):
            raise PathGuardError(
                "DENIED_PREFIX",
                f"路径落在拒绝访问的系统前缀内：{prefix}",
            )

    # 2) 本 MCP Server 受保护的数据目录（data/，含密钥、OAuth 状态与审计日志）
    for self_dir in policy.self_dirs:
        self_norm = _norm(self_dir)
        if target_norm == self_norm or target_norm.startswith(self_norm + os.sep):
            raise PathGuardError(
                "SELF_DIRECTORY",
                "禁止通过工具读写本 MCP Server 受保护的数据目录（data/，含密钥、OAuth 持久化状态与审计日志）。",
            )

    # 3) 任意层级的黑名单路径段
    parts = Path(target_real).parts
    for part in parts[1:]:  # 跳过盘符 'C:\\'
        if part.rstrip(" .").lower() in policy.deny_segments:
            raise PathGuardError(
                "DENIED_SEGMENT",
                f"路径段 '{part}' 属于硬编码敏感目录黑名单。",
            )

    # 4) 文件名 / Glob 黑名单
    name_clean = Path(target_real).name.rstrip(" .")
    matched = _match_any(name_clean, policy.deny_globs)
    if matched:
        raise PathGuardError(
            "SENSITIVE_FILE",
            f"文件名命中硬编码敏感文件黑名单（{matched}）。",
            "密钥/凭据类文件不允许被读取或写入。",
        )

    # 5) 写入扩展名黑名单与独立写保护文件（如 config/policy.yaml）
    if for_write:
        for protected_file in policy.write_protected_files:
            if target_norm == _norm(protected_file):
                raise PathGuardError(
                    "WRITE_PROTECTED_FILE",
                    f"策略文件 '{protected_file.name}' 为只读保护文件，禁止通过工具修改或删除。",
                    "如需修改安全策略，请手工编辑该文件并重启服务。",
                )
        ext = Path(name_clean).suffix.lower()
        if ext in policy.write_deny_extensions:
            raise PathGuardError(
                "WRITE_FORBIDDEN_EXT",
                f"禁止写入可执行/系统文件扩展名：{ext}",
            )


def is_denied_path(policy: Policy, target: Path, *, for_write: bool = False) -> bool:
    """供目录遍历/搜索/复制使用的轻量黑名单判定（含 self_dirs 与敏感文件）。"""
    try:
        _assert_not_denied(policy, target, for_write=for_write)
    except PathGuardError:
        return True
    return False


def contains_self_dir(policy: Policy, target: Path) -> bool:
    """目标路径是否就是或包含本 MCP Server 受保护的数据目录（data/，防止连带移动/删除/复制父目录）。"""
    target_norm = _norm(target)
    for self_dir in policy.self_dirs:
        self_norm = _norm(self_dir)
        if target_norm == self_norm or self_norm.startswith(target_norm + os.sep):
            return True
    return False


def _walk_reparse_chain(root: Path, segments: list[str]) -> None:
    """从根目录向下逐级拒绝符号链接 / Junction。"""
    current = root
    for seg in segments:
        current = current / seg
        if is_reparse_point(current):
            raise PathGuardError(
                "REPARSE_POINT",
                f"路径 '{seg}' 是符号链接 / 目录联接（Junction），存在逃逸风险，已拒绝。",
            )


def _commonpath_ok(root_real: Path, target_real: Path) -> bool:
    try:
        common = os.path.commonpath([_norm(root_real), _norm(target_real)])
    except ValueError:
        return False  # 不同盘符
    return common == _norm(root_real)


def resolve_root(policy: Policy, alias: str) -> WorkspaceRoot:
    if not isinstance(alias, str) or not alias:
        raise PathGuardError(
            "INVALID_ALIAS",
            "root_alias 必须是非空字符串。",
            f"可用别名：{', '.join(policy.aliases)}",
        )
    root = policy.root(alias)
    if root is None:
        raise PathGuardError(
            "UNKNOWN_ALIAS",
            f"未知的 root_alias：{alias}",
            f"可用别名：{', '.join(policy.aliases)}",
        )
    return root


def resolve_path(
    policy: Policy,
    alias: str,
    relative: str = "",
    *,
    must_exist: bool = False,
    for_write: bool = False,
) -> SafePath:
    """把 (alias, relative) 解析为通过全部校验的绝对路径。"""
    root = resolve_root(policy, alias)

    try:
        root_real = Path(os.path.realpath(root.path))
    except OSError as exc:
        raise PathGuardError("ROOT_UNRESOLVABLE", f"白名单根目录不可解析：{exc}") from exc

    if not root_real.exists() or not root_real.is_dir():
        raise PathGuardError(
            "ROOT_MISSING",
            f"白名单根目录不存在或不是目录：{root.path}",
            "请检查 config/policy.yaml 的 workspace_roots。",
        )

    segments = sanitize_relative(relative)

    # 逐级拒绝符号链接 / Junction（针对用户输入路径链；unrestricted 模式放开）
    if not policy.is_unrestricted:
        _walk_reparse_chain(root_real, segments)

    candidate = root_real.joinpath(*segments) if segments else root_real

    if any(ch == ":" for ch in str(candidate)[2:]):
        raise PathGuardError("DRIVE_OR_ADS", "解析后的路径仍含冒号（疑似 ADS），已拒绝。")

    target_real = Path(os.path.realpath(candidate))

    if not policy.is_unrestricted and not _commonpath_ok(root_real, target_real):
        raise PathGuardError(
            "OUTSIDE_ROOT",
            "目标路径规范化后不在白名单根目录内（realpath + commonpath 校验失败）。",
            "疑似符号链接 / Junction 逃逸或路径穿越。",
        )

    # 再次对规范化后的真实路径做黑名单校验（防止通过链接绕到敏感文件）
    _assert_not_denied(policy, target_real, for_write=for_write)

    if must_exist and not target_real.exists():
        raise PathGuardError("NOT_FOUND", f"路径不存在：{root.alias}:{'/'.join(segments)}")

    relative_out = "/".join(segments)
    return SafePath(alias=root.alias, root=root_real, path=target_real, relative=relative_out)


def resolve_absolute(
    policy: Policy, absolute: str, *, must_exist: bool = True, for_write: bool = False
) -> SafePath:
    """校验一个**绝对**路径是否位于某个白名单根目录内。

    仅用于 `execute_command` 的 `cwd`、以及允许使用绝对路径的文件工具，
    普通相对寻址请优先使用 `resolve_path`。
    """
    if not isinstance(absolute, str) or not absolute.strip():
        raise PathGuardError("INVALID_PATH", "路径不能为空。")
    raw = absolute.lstrip()
    if any(ch in raw for ch in _ILLEGAL_CHARS):
        raise PathGuardError("INVALID_PATH", "路径包含非法字符。")
    probe = raw.replace("\\", "/")
    if probe.startswith("//"):
        raise PathGuardError("UNC_PATH", "禁止 UNC 路径（\\\\server\\share）。")
    if raw.startswith("\\\\?\\") or raw.startswith("\\\\.\\"):
        raise PathGuardError("EXTENDED_PATH", "禁止 Windows 扩展路径前缀（\\\\?\\ 或 \\\\.\\）。")
    if ":" in raw[2:]:
        raise PathGuardError("DRIVE_OR_ADS", "路径中禁止出现冒号（防 ADS）。")
    raw_parts = Path(raw).parts
    if ".." in raw_parts:
        raise PathGuardError("PATH_TRAVERSAL", "绝对路径中禁止出现 '..' 段。")
    for part in raw_parts[1:]:
        _check_segment_name(part)

    try:
        original = Path(os.path.abspath(raw))
        target_real = Path(os.path.realpath(raw))
    except OSError as exc:
        raise PathGuardError("INVALID_PATH", f"路径不可解析：{exc}") from exc

    for root in policy.roots:
        root_real = Path(os.path.realpath(root.path))
        if not _commonpath_ok(root_real, target_real):
            continue

        if not policy.is_unrestricted:
            root_abs = Path(os.path.abspath(root.path))
            if _commonpath_ok(root_real, original):
                base_for_rel = root_real
            elif _commonpath_ok(root_abs, original):
                base_for_rel = root_abs
            else:
                raise PathGuardError(
                    "REPARSE_POINT",
                    "原始路径不在白名单根目录内（疑似符号链接 / 目录联接逃逸）。",
                )

            # 对原始路径（未解析链接）逐级检查符号链接 / Junction
            rel_orig = os.path.relpath(original, base_for_rel)
            rel_parts = [] if rel_orig == "." else [p for p in Path(rel_orig).parts if p not in {"", "."}]
            _walk_reparse_chain(root_real, rel_parts)

        rel = os.path.relpath(target_real, root_real)
        _assert_not_denied(policy, target_real, for_write=for_write)
        if must_exist and not target_real.exists():
            raise PathGuardError("NOT_FOUND", f"路径不存在：{absolute}")
        return SafePath(
            alias=root.alias,
            root=root_real,
            path=target_real,
            relative="" if rel == "." else rel.replace("\\", "/"),
        )

    if policy.is_unrestricted:
        if must_exist and not target_real.exists():
            raise PathGuardError("NOT_FOUND", f"路径不存在：{absolute}")
        anchor = Path(target_real.anchor) if target_real.anchor else target_real.parent
        rel = os.path.relpath(target_real, anchor)
        return SafePath(
            alias=None,
            root=anchor,
            path=target_real,
            relative="" if rel == "." else rel.replace("\\", "/"),
        )

    # 不在任何白名单根目录内（不探测根外路径存在性，防存在性侧信道）
    raise PathGuardError(
        "OUTSIDE_ROOT",
        f"路径不在任何白名单根目录内：{absolute}",
        f"允许的根目录：{', '.join(str(r.path) for r in policy.roots)}",
    )


def is_probably_binary(sample: bytes) -> bool:
    """粗略的二进制判定（用于 search_content / read_file 跳过二进制）。

    判定顺序：含 NUL -> 二进制；可严格按 UTF-8 或 GBK 解码 -> 文本；
    否则看控制字符比例。这样中文 UTF-8 文本不会被误判。
    """
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    for encoding in ("utf-8", "gbk", "utf-16"):
        try:
            sample.decode(encoding)
            return False
        except (UnicodeDecodeError, UnicodeError):
            continue
    control = sum(1 for b in sample if b < 9 or (13 < b < 32))
    return (control / len(sample)) > 0.10
