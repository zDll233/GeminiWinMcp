"""命令执行护栏：高危模式拦截、环境变量清洗、超时进程树强杀。

注意：`execute_command` 是**自用型**工具，允许自由命令（这是需求明确要求的），
因此这里不做 argv 白名单，而是：
1. 高危命令黑名单（正则）拦截；
2. 子进程环境变量清洗（剥离本服务 .env 密钥与各类 token）；
3. 硬超时 + `CREATE_NEW_PROCESS_GROUP` + `taskkill /F /T` 清理整棵进程树；
4. 输出截断。
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from .policy import Policy

CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

# 允许透传给子进程的环境变量（其余一律丢弃）
_KEEP_ENV_EXACT = {
    "path",
    "pathext",
    "systemroot",
    "systemdrive",
    "windir",
    "comspec",
    "temp",
    "tmp",
    "userprofile",
    "appdata",
    "localappdata",
    "userdomain",
    "username",
    "computername",
    "number_of_processors",
    "processor_architecture",
    "os",
    "programdata",
    "programfiles",
    "programfiles(x86)",
    "programw6432",
    "commonprogramfiles",
    "commonprogramfiles(x86)",
    "homedrive",
    "homepath",
    "lang",
    "lc_all",
    "lc_ctype",
    "chcp",
    "term",
}

# 明确剥离的敏感变量（本 MCP Server 的 .env 全部命中）
_SECRET_ENV_RE = re.compile(
    r"(?i)(^|_)(api[_-]?key|secret|token|password|passwd|pwd|credential|private[_-]?key|"
    r"github_client|client[_-]?id|client[_-]?secret|auth|jwt|cookie|session|aws_|azure_|"
    r"openai|anthropic|gemini|google_application)"
)

_PS_UTF8_PREFIX = (
    "[Console]::InputEncoding = [Console]::OutputEncoding = $OutputEncoding = "
    "[System.Text.UTF8Encoding]::new($false); "
    "if ($PSStyle) {$PSStyle.OutputRendering = 'PlainText' }; "
)

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:"
    r"\[[0-9;?]*[ -/]*[@-~]"
    r"|\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|[@-Z\\-_]"
    r")"
)


def strip_ansi(text: str) -> str:
    """剥离 ANSI/VT 转义控制码，保留换行与制表符。"""
    if "\x1b" not in text:
        return text
    return _ANSI_ESCAPE_RE.sub("", text)


class CommandBlockedError(Exception):
    def __init__(self, pattern: str, command: str) -> None:
        super().__init__(f"命令命中高危黑名单：{pattern}")
        self.pattern = pattern
        self.command = command


@dataclass
class CommandResult:
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    truncated: bool = False
    killed_tree: bool = False
    pid: int | None = None


_PROJECT_RELATIVE_SECRET_RE = re.compile(
    r"(?i)(?:^|[\s\"'`;|&()<>])(?:\./|\.\\)?(?:\.env(?:\.[A-Za-z0-9._-]+)?|data[/\\]+(?:fastmcp|jwt_signing\.key))\b"
)


def _is_within_project_root(cwd: Path | None) -> bool:
    if cwd is None:
        return False
    try:
        from ..settings import PROJECT_ROOT

        cwd_real = Path(os.path.realpath(cwd))
        root_real = Path(os.path.realpath(PROJECT_ROOT))
        return os.path.commonpath([os.path.normcase(str(root_real)), os.path.normcase(str(cwd_real))]) == os.path.normcase(str(root_real))
    except Exception:
        return False


def check_dangerous(policy: Policy, command: str, *, cwd: Path | None = None) -> None:
    """高危命令黑名单校验，命中即抛 CommandBlockedError（unrestricted 模式跳过）。"""
    if not isinstance(command, str) or not command.strip():
        raise CommandBlockedError("<empty>", command or "")
    if policy.is_unrestricted:
        return
    for pattern in policy.dangerous_command_patterns:
        if pattern.search(command):
            raise CommandBlockedError(pattern.pattern, command)
    if _is_within_project_root(cwd) and _PROJECT_RELATIVE_SECRET_RE.search(command):
        raise CommandBlockedError(_PROJECT_RELATIVE_SECRET_RE.pattern, command)


def clean_env(
    extra: dict[str, str] | None = None,
    *,
    passthrough_names: Iterable[str] = (),
    unrestricted: bool = False,
) -> dict[str, str]:
    """构造子进程环境：默认白名单保留并剥离疑似密钥；unrestricted 模式透传完整环境。"""
    if unrestricted:
        env = dict(os.environ)
        # 避免把 MCP Server 自身的强制着色开关透传给子进程，确保输出为纯文本
        for color_key in ("WIN_MCP_FORCE_COLOR", "FORCE_COLOR", "CLICOLOR_FORCE"):
            env.pop(color_key, None)
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["NO_COLOR"] = "1"
        if extra:
            env.update(extra)
        return env

    allowed_names = set(_KEEP_ENV_EXACT)
    for raw_name in passthrough_names:
        norm_name = str(raw_name).strip().lower()
        if norm_name and not _SECRET_ENV_RE.search(norm_name):
            allowed_names.add(norm_name)

    env: dict[str, str] = {}
    for key, value in os.environ.items():
        lowered = key.lower()
        if lowered in allowed_names and not _SECRET_ENV_RE.search(lowered):
            env[key] = value
    # 明确补上几个工具链常用的非敏感变量
    for key in ("PATH", "PATHEXT", "SYSTEMROOT", "TEMP", "TMP"):
        if key not in env and key in os.environ:
            env[key] = os.environ[key]
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["NO_COLOR"] = "1"
    if extra:
        for key, value in extra.items():
            if not _SECRET_ENV_RE.search(key.lower()):
                env[key] = value
    return env


def resolve_powershell(explicit: str | None = None) -> str:
    """定位 PowerShell 可执行文件：显式配置 -> pwsh.exe -> powershell.exe。"""
    if explicit:
        candidate = Path(explicit)
        if candidate.exists():
            return str(candidate)
        found = shutil.which(explicit)
        if found:
            return found
        raise FileNotFoundError(f"指定的 PowerShell 不存在：{explicit}")
    for name in ("pwsh.exe", "powershell.exe"):
        found = shutil.which(name)
        if found:
            return found
    raise FileNotFoundError("未找到 pwsh.exe 或 powershell.exe")


def build_argv(powershell: str, command: str) -> list[str]:
    """构造 PowerShell 调用参数数组（shell=False，避免 cmd.exe 介入）。"""
    return [
        powershell,
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        f"{_PS_UTF8_PREFIX}{command}",
    ]


def _kill_process_tree(pid: int) -> bool:
    """taskkill /F /T 强杀整棵进程树；失败再退回 os.killpg。"""
    killed = False
    try:
        completed = subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=CREATE_NO_WINDOW,
        )
        killed = completed.returncode == 0
    except (OSError, subprocess.SubprocessError):
        killed = False

    if not killed:
        try:
            if os.name == "nt":
                os.kill(pid, signal.SIGTERM)
            else:
                os.killpg(os.getpgid(pid), signal.SIGKILL)
            killed = True
        except (OSError, ProcessLookupError):
            pass
    return killed


def _truncate(text: str, limit: int) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    keep_head = limit // 4
    keep_tail = limit - keep_head
    head = text[:keep_head] if keep_head > 0 else ""
    tail = text[-keep_tail:] if keep_tail > 0 else ""
    return (
        head + f"\n…<truncated {len(text) - limit} chars>…\n" + tail,
        True,
    )


def _run_subprocess(
    argv: list[str],
    *,
    cwd: Path,
    timeout_seconds: int,
    max_output_chars: int,
    env_extra: dict[str, str] | None = None,
    unrestricted: bool = False,
) -> CommandResult:
    """执行子进程：硬超时 + 进程树强杀 + 输出截断。"""
    started = time.monotonic()
    process = subprocess.Popen(
        argv,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        env=clean_env(env_extra, unrestricted=unrestricted),
        creationflags=CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )

    timed_out = False
    killed_tree = False
    try:
        stdout, stderr = process.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        killed_tree = _kill_process_tree(process.pid)
        try:
            stdout, stderr = process.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = "", ""

    duration_ms = int((time.monotonic() - started) * 1000)
    stdout = strip_ansi(stdout or "")
    stderr = strip_ansi(stderr or "")

    if timed_out and not stderr:
        stderr = f"[timeout] 命令超过 {timeout_seconds}s，已强杀进程树 pid={process.pid}"

    stdout, t1 = _truncate(stdout, max_output_chars)
    remaining = max(1000, max_output_chars - len(stdout))
    stderr, t2 = _truncate(stderr, remaining)

    return CommandResult(
        exit_code=process.returncode,
        stdout=stdout,
        stderr=stderr,
        duration_ms=duration_ms,
        timed_out=timed_out,
        truncated=t1 or t2,
        killed_tree=killed_tree,
        pid=process.pid,
    )


def run_command(
    powershell: str,
    command: str,
    *,
    cwd: Path,
    timeout_seconds: int,
    max_output_chars: int,
    env_extra: dict[str, str] | None = None,
    unrestricted: bool = False,
) -> CommandResult:
    """执行 PowerShell 命令：硬超时 + 进程树强杀 + 输出截断。"""
    return _run_subprocess(
        build_argv(powershell, command),
        cwd=cwd,
        timeout_seconds=timeout_seconds,
        max_output_chars=max_output_chars,
        env_extra=env_extra,
        unrestricted=unrestricted,
    )


def run_argv(
    argv: list[str],
    *,
    cwd: Path,
    timeout_seconds: int,
    max_output_chars: int,
    env_extra: dict[str, str] | None = None,
    unrestricted: bool = False,
) -> CommandResult:
    """执行固定 argv（用于只读 git 检查），同样带超时与输出截断。"""
    return _run_subprocess(
        argv,
        cwd=cwd,
        timeout_seconds=timeout_seconds,
        max_output_chars=max_output_chars,
        env_extra=env_extra,
        unrestricted=unrestricted,
    )
