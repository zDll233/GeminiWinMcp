"""终端可观测性查看器：双区实时交互视图（Tasks + Audit）与命令行直查子命令。

既可从系统托盘经 Windows Terminal 拉起（无参默认进入交互视图），也可在终端直接调用：
    .venv\\Scripts\\python.exe -X utf8 src/win_mcp/ops/inspect_cli.py
    .venv\\Scripts\\python.exe -X utf8 src/win_mcp/ops/inspect_cli.py audit -n 30 --only-error
    .venv\\Scripts\\python.exe -X utf8 src/win_mcp/ops/inspect_cli.py audit --req req_3b1efdcdef
    .venv\\Scripts\\python.exe -X utf8 src/win_mcp/ops/inspect_cli.py tasks
    .venv\\Scripts\\python.exe -X utf8 src/win_mcp/ops/inspect_cli.py tasks log <task_id> -f
    .venv\\Scripts\\python.exe -X utf8 src/win_mcp/ops/inspect_cli.py tasks kill <task_id>
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

TZ_CN = timezone(timedelta(hours=8))

# 允许直接作为脚本运行（不依赖外部 PYTHONPATH）
_SRC_DIR = str(Path(__file__).resolve().parents[2])
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from rich import box  # noqa: E402
from rich.console import Console, Group  # noqa: E402
from rich.live import Live  # noqa: E402
from rich.panel import Panel  # noqa: E402
from rich.syntax import Syntax  # noqa: E402
from rich.table import Table  # noqa: E402
from rich.text import Text  # noqa: E402

from win_mcp.ops import audit, tasks  # noqa: E402
from win_mcp.runtime import _summarize_tool_args  # noqa: E402
from win_mcp.settings import AUDIT_PATH, LOG_DIR, PROJECT_ROOT, TASK_DIR  # noqa: E402

_WINDOW_TITLE = "gemini-win-mcp · 控制台"
_MAX_FINISHED_SHOWN_IN_LIVE = 5


def _write_pid_file(pid_file: str | None) -> None:
    if not pid_file:
        return
    try:
        path = Path(pid_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(str(os.getpid()), encoding="utf-8")
    except Exception:
        pass


def _cleanup_pid_file(pid_file: str | None) -> None:
    if not pid_file:
        return
    try:
        path = Path(pid_file)
        if path.is_file() and path.read_text(encoding="utf-8").strip() == str(os.getpid()):
            path.unlink(missing_ok=True)
    except Exception:
        pass


def _set_console_title(title: str = _WINDOW_TITLE) -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.kernel32.SetConsoleTitleW(title)  # type: ignore[attr-defined]
    except Exception:
        pass


def _enable_windows_ansi() -> None:
    if sys.platform != "win32":
        return
    try:
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def _format_bytes(size: int | None) -> str:
    if not size or size <= 0:
        return "0B"
    if size < 1024:
        return f"{size}B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f}KB"
    return f"{size / (1024 * 1024):.1f}MB"


def _format_duration_ms(ms: int | float | None) -> str:
    if ms is None:
        return "-"
    val = float(ms)
    if val < 1000:
        return f"{val:.0f}ms"
    secs = val / 1000.0
    if secs < 60:
        return f"{secs:.1f}s"
    mins = int(secs // 60)
    rem = int(secs % 60)
    if mins < 60:
        return f"{mins}m{rem:02d}s"
    hours = mins // 60
    mins = mins % 60
    return f"{hours}h{mins:02d}m"


def _parse_to_cn_datetime(value: str | float | int | datetime | None) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(TZ_CN)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc).astimezone(TZ_CN)
        except (OverflowError, OSError, ValueError):
            return None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        num = float(raw)
        if re.fullmatch(r"[+-]?\d+(?:\.\d+)?", raw):
            return datetime.fromtimestamp(num, tz=timezone.utc).astimezone(TZ_CN)
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(TZ_CN)


def format_cn_datetime(
    value: str | float | int | datetime | None,
    fmt: str = "%Y-%m-%d %H:%M:%S",
    fallback: str = "-",
) -> str:
    dt = _parse_to_cn_datetime(value)
    if dt is None:
        if isinstance(value, str) and value.strip():
            raw = value.strip()
            return raw[11:19] if fmt == "%H:%M:%S" and len(raw) >= 19 else raw
        return fallback
    return dt.strftime(fmt)


def _format_cn_time(
    value: str | float | int | datetime | None,
    fmt: str = "%Y-%m-%d %H:%M:%S",
    fallback: str = "-",
) -> str:
    return format_cn_datetime(value, fmt=fmt, fallback=fallback)


def _format_audit_time(ts: str | None) -> str:
    if not ts:
        return "-"
    dt = _parse_to_cn_datetime(ts)
    if dt is not None:
        return dt.strftime("%H:%M:%S")
    return ts[11:19] if len(ts) >= 19 else ts
def _truncate_text(text: str, limit: int = 60) -> str:
    single = " ".join(text.split())
    if len(single) > limit:
        return single[: max(1, limit - 1)] + "…"
    return single


def _status_style(status: str) -> str:
    return {
        "running": "bold green",
        "exited": "dim",
        "failed": "bold red",
        "killed": "yellow",
        "exited/stale": "dim yellow",
    }.get(status, "dim")


def _decision_text(record: dict[str, Any]) -> Text:
    decision = str(record.get("decision") or "-")
    error_code = record.get("error_code")
    label = f"{decision}({error_code})" if error_code else decision
    if decision == "error":
        return Text(label, style="bold red")
    if decision == "deny":
        return Text(label, style="red")
    if error_code:
        return Text(label, style="yellow")
    return Text(label, style="green")


def _audit_args_summary(record: dict[str, Any]) -> str:
    tool = str(record.get("tool") or "")
    args_summary = record.get("args_summary")
    if isinstance(args_summary, dict):
        summary = _summarize_tool_args(tool, args_summary, max_len=90)
        if summary:
            return summary
    if record.get("reason"):
        return _truncate_text(str(record["reason"]), 90)
    if record.get("recoverable"):
        return _truncate_text(str(record["recoverable"]), 90)
    return "-"


def filter_audit_records(
    records: list[dict[str, Any]],
    *,
    only_error: bool = False,
    tool: str | None = None,
    req: str | None = None,
    keyword: str | None = None,
) -> list[dict[str, Any]]:
    tool_q = tool.strip().lower() if tool else ""
    req_q = req.strip() if req else ""
    kw_q = keyword.strip().lower() if keyword else ""

    out: list[dict[str, Any]] = []
    for rec in records:
        if only_error:
            dec = str(rec.get("decision") or "")
            if dec not in {"deny", "error"} and not rec.get("error_code"):
                continue
        if req_q and str(rec.get("request_id") or "") != req_q:
            continue
        if tool_q:
            rec_tool = str(rec.get("tool") or "").lower()
            if tool_q not in rec_tool:
                continue
        if kw_q:
            haystack = json.dumps(rec, ensure_ascii=False, default=str).lower()
            if kw_q not in haystack:
                continue
        out.append(rec)
    return out


def build_tasks_panel(
    task_items: list[dict[str, Any]],
    *,
    limit_finished: int | None = None,
) -> tuple[Panel, list[dict[str, Any]]]:
    """构建后台任务表格面板，返回 (Panel, 实际展示的任务列表)。"""
    running = [t for t in task_items if t.get("status") == "running"]
    finished = [t for t in task_items if t.get("status") != "running"]
    if limit_finished is not None:
        displayed = running + finished[: max(0, limit_finished)]
    else:
        displayed = running + finished

    title = f"后台任务 (运行中 {len(running)} / 共 {len(task_items)})"
    if not displayed:
        return (
            Panel(
                Text("暂无后台任务", style="dim"),
                title=title,
                border_style="bright_black",
                box=box.ROUNDED,
            ),
            [],
        )

    table = Table(box=box.SIMPLE_HEAD, expand=True, pad_edge=False)
    table.add_column("#", justify="right", style="cyan", width=3, no_wrap=True)
    table.add_column("task_id", style="bold", no_wrap=True)
    table.add_column("状态", no_wrap=True)
    table.add_column("PID", justify="right", no_wrap=True)
    table.add_column("端口", no_wrap=True)
    table.add_column("创建", no_wrap=True)
    table.add_column("更新", no_wrap=True)
    table.add_column("日志大小", justify="right", no_wrap=True)
    table.add_column("耗时", justify="right", no_wrap=True)
    table.add_column("命令摘要", overflow="ellipsis")

    for idx, item in enumerate(displayed, start=1):
        status = str(item.get("status") or "unknown")
        pid = str(item["pid"]) if item.get("pid") else "-"
        port = str(item.get("port") or "-")
        created_val = item.get("created_at") if item.get("created_at") is not None else item.get("started_at")
        updated_val = item.get("updated_at") if item.get("updated_at") is not None else item.get("ended_at")
        created_str = _format_cn_time(created_val, "%H:%M", "-")
        updated_str = _format_cn_time(updated_val, "%H:%M", "-")
        size_str = _format_bytes(item.get("log_size_bytes"))
        dur_str = _format_duration_ms(item.get("duration_ms"))
        cmd = _truncate_text(str(item.get("command") or ""), 64)
        table.add_row(
            str(idx),
            str(item.get("task_id") or "-"),
            Text(status, style=_status_style(status)),
            pid,
            port,
            created_str,
            updated_str,
            size_str,
            dur_str,
            cmd,
        )

    border = "green" if running else "bright_black"
    return Panel(table, title=title, border_style=border, box=box.ROUNDED), displayed


def build_audit_panel(
    records: list[dict[str, Any]],
    *,
    filter_label: str = "全部",
) -> Panel:
    """构建最近工具调用审计表格面板。"""
    title = f"最近工具调用 ({len(records)} 条 · 过滤: {filter_label})"
    if not records:
        return Panel(
            Text("暂无匹配的审计记录", style="dim"),
            title=title,
            border_style="bright_black",
            box=box.ROUNDED,
        )

    table = Table(box=box.SIMPLE_HEAD, expand=True, pad_edge=False, collapse_padding=True)
    table.add_column("#", justify="right", style="cyan", width=3, no_wrap=True)
    table.add_column("时间", width=8, no_wrap=True)
    table.add_column("工具", style="bold", max_width=15, no_wrap=True, overflow="ellipsis")
    table.add_column("结果", max_width=14, no_wrap=True, overflow="ellipsis")
    table.add_column("耗时", justify="right", width=7, no_wrap=True)
    table.add_column("核心参数摘要", min_width=24, ratio=2, overflow="ellipsis")

    for idx, rec in enumerate(records, start=1):
        dur = rec.get("duration_ms")
        dur_text = _format_duration_ms(dur)
        dur_style = "bold yellow" if isinstance(dur, (int, float)) and dur > 1000 else ""
        table.add_row(
            str(idx),
            _format_audit_time(rec.get("ts")),
            str(rec.get("tool") or rec.get("event") or "-"),
            _decision_text(rec),
            Text(dur_text, style=dur_style),
            _audit_args_summary(rec),
        )

    return Panel(table, title=title, border_style="blue", box=box.ROUNDED)


def _copy_to_clipboard(text: str) -> tuple[bool, str]:
    try:
        import pyperclip

        pyperclip.copy(text)
        return True, "已复制到剪贴板"
    except Exception as exc:
        return False, f"复制失败: {exc}"


def _read_key_nonblocking() -> str | None:
    if sys.platform == "win32":
        import msvcrt

        if not msvcrt.kbhit():
            return None
        ch = msvcrt.getwch()
        # 过滤方向键/功能键双字节前缀
        if ch in ("\x00", "\xe0") and msvcrt.kbhit():
            msvcrt.getwch()
            return None
        return ch
    return None


def _wait_any_key() -> str:
    if sys.platform == "win32":
        import msvcrt

        ch = msvcrt.getwch()
        if ch in ("\x00", "\xe0") and msvcrt.kbhit():
            msvcrt.getwch()
        return ch
    try:
        return input()
    except (EOFError, KeyboardInterrupt):
        return ""


def _show_audit_detail(console: Console, record: dict[str, Any]) -> None:
    formatted = json.dumps(record, ensure_ascii=False, indent=2, default=str)
    console.clear()
    syntax = Syntax(formatted, "json", theme="monokai", word_wrap=True)
    req_id = record.get("request_id") or "-"
    tool = record.get("tool") or record.get("event") or "-"
    console.print(
        Panel(
            syntax,
            title=f"审计详情 · tool={tool} · req={req_id}",
            subtitle="[c] 复制 JSON 到剪贴板 · [任意键] 返回列表",
            border_style="cyan",
        )
    )
    while True:
        key = _wait_any_key()
        if key.lower() == "c":
            ok, msg = _copy_to_clipboard(formatted)
            style = "green" if ok else "red"
            console.print(f"[{style}]{msg}[/{style}]（按任意键返回）")
            _wait_any_key()
            return
        return


def _follow_task_log(
    console: Console,
    task_id: str,
    *,
    task_dir: Path,
    follow: bool = True,
    max_chars: int = 8000,
) -> int:
    log_path = task_dir / f"{task_id}.log"
    if not log_path.is_file():
        console.print(f"[red]未找到任务日志文件：{log_path}[/red]")
        return 1

    orig_task_dir = tasks.TASK_DIR
    tasks.TASK_DIR = task_dir
    try:
        if follow:
            console.print(
                f"[dim]── 正在跟踪任务日志 {task_id} ({log_path}) · 按 Ctrl+C 返回 ──[/dim]"
            )
        offset = 0
        while True:
            chunk, next_offset, truncated, _size = tasks.read_log_from(
                task_id, offset=offset, max_chars=max_chars
            )
            if chunk:
                sys.stdout.write(chunk)
                sys.stdout.flush()
            offset = next_offset
            if not follow:
                if not truncated:
                    break
                continue
            if not truncated:
                time.sleep(0.3)
    except KeyboardInterrupt:
        if follow:
            console.print("\n[dim]── 已停止日志跟踪 ──[/dim]")
        return 0
    finally:
        tasks.TASK_DIR = orig_task_dir
    return 0


def _kill_task_by_record(
    item: dict[str, Any],
    *,
    task_dir: Path,
) -> tuple[bool, str]:
    task_id = str(item.get("task_id") or "")
    pid = item.get("pid")
    if item.get("status") != "running" or not isinstance(pid, int) or pid <= 0:
        return False, f"任务 {task_id} 未在运行中（status={item.get('status')}）"
    if tasks._proc_status(pid) is None:
        tasks.mark_snapshot_task_killed(task_id, killed_tree=False, task_dir=task_dir)
        return False, f"任务 {task_id} 进程 PID={pid} 已退出"
    killed = tasks._kill_process_tree(pid)
    tasks.mark_snapshot_task_killed(task_id, killed_tree=killed, task_dir=task_dir)
    if killed:
        return True, f"已强制终止任务 {task_id}（PID={pid}，进程树已清理）"
    return False, f"尝试终止任务 {task_id}（PID={pid}）失败，可能已退出或权限不足"


# ---------------------------------------------------------------- 子命令入口
def cmd_audit(args: argparse.Namespace, console: Console) -> int:
    audit_path = Path(args.audit_path) if args.audit_path else AUDIT_PATH
    limit = max(1, int(args.limit))
    fetch_limit = max(limit * 10, 200) if (args.only_error or args.tool or args.req or args.keyword) else limit
    records = audit.tail_audit(limit=fetch_limit, path=audit_path)
    filtered = filter_audit_records(
        records,
        only_error=bool(args.only_error),
        tool=args.tool,
        req=args.req,
        keyword=args.keyword,
    )

    if args.req:
        if not filtered:
            if args.json:
                print("null")
            else:
                console.print(f"[yellow]未找到 request_id={args.req} 的审计记录[/yellow]")
            return 1
        target = filtered[0]
        if args.json:
            print(json.dumps(target, ensure_ascii=False, indent=2, default=str))
            return 0
        syntax = Syntax(
            json.dumps(target, ensure_ascii=False, indent=2, default=str),
            "json",
            theme="monokai",
            word_wrap=True,
        )
        console.print(Panel(syntax, title=f"审计详情 · req={args.req}", border_style="cyan"))
        return 0

    sliced = filtered[:limit]
    if args.json:
        print(json.dumps(sliced, ensure_ascii=False, indent=2, default=str))
        return 0

    parts = []
    if args.only_error:
        parts.append("仅异常")
    if args.tool:
        parts.append(f"tool={args.tool}")
    if args.keyword:
        parts.append(f"kw={args.keyword}")
    filter_label = ", ".join(parts) if parts else "全部"
    console.print(build_audit_panel(sliced, filter_label=filter_label))
    return 0


def cmd_tasks(args: argparse.Namespace, console: Console) -> int:
    task_dir = Path(args.task_dir) if args.task_dir else TASK_DIR
    action = getattr(args, "tasks_action", None)

    if action == "log":
        return _follow_task_log(
            console,
            args.task_id,
            task_dir=task_dir,
            follow=bool(args.follow),
            max_chars=max(256, int(args.max_chars)),
        )

    if action == "kill":
        items = tasks.load_tasks_snapshot(task_dir=task_dir, include_ports=False)
        matched = next((t for t in items if t.get("task_id") == args.task_id), None)
        if matched is None:
            console.print(f"[red]未找到任务：{args.task_id}[/red]")
            return 1
        if matched.get("status") != "running":
            console.print(
                f"[yellow]任务 {args.task_id} 当前状态为 {matched.get('status')}，无需强杀[/yellow]"
            )
            return 1
        if not args.yes:
            try:
                ans = input(
                    f"确认强杀任务 {args.task_id} (PID={matched.get('pid')}, cmd={_truncate_text(str(matched.get('command') or ''), 40)})? [y/N]: "
                ).strip().lower()
            except (EOFError, KeyboardInterrupt):
                console.print("\n已取消。")
                return 1
            if ans not in {"y", "yes"}:
                console.print("已取消。")
                return 0
        ok, msg = _kill_task_by_record(matched, task_dir=task_dir)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        return 0 if ok else 1

    items = tasks.load_tasks_snapshot(task_dir=task_dir, include_ports=True)
    if getattr(args, "json", False):
        print(json.dumps(items, ensure_ascii=False, indent=2, default=str))
        return 0
    panel, _ = build_tasks_panel(items, limit_finished=None)
    console.print(panel)
    return 0


# ---------------------------------------------------------------- 交互式实时视图
class _FileChangeWatcher:
    """基于 watchfiles 监听 audit.jsonl 与 tasks/state.json 变更，实现低延迟事件驱动刷新。"""

    def __init__(
        self,
        *,
        audit_path: Path,
        task_dir: Path,
        debounce_ms: int = 150,
    ) -> None:
        self._audit_path = audit_path
        self._task_dir = task_dir
        self._debounce_ms = max(50, int(debounce_ms))
        self._changed = threading.Event()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._active = False

    @property
    def active(self) -> bool:
        return self._active

    def _matches_target(self, _change: Any, path_str: str) -> bool:
        p = Path(path_str)
        name = p.name
        if p.parent == self._audit_path.parent:
            return name == self._audit_path.name or (
                name.startswith(f"{self._audit_path.stem}-") and name.endswith(self._audit_path.suffix or ".jsonl")
            )
        if p.parent == self._task_dir:
            if name == "state.json":
                return True
            if not (self._task_dir / "state.json").exists() and name.endswith(".log"):
                return True
        return False

    def start(self) -> bool:
        if self._active:
            return True
        try:
            from watchfiles import watch
        except Exception:
            self._active = False
            return False

        watch_dirs: list[Path] = []
        for directory in (self._audit_path.parent, self._task_dir):
            try:
                directory.mkdir(parents=True, exist_ok=True)
            except OSError:
                continue
            if directory.is_dir() and directory not in watch_dirs:
                watch_dirs.append(directory)

        if not watch_dirs:
            self._active = False
            return False

        self._stop_event.clear()

        def _worker() -> None:
            try:
                for changes in watch(
                    *watch_dirs,
                    watch_filter=self._matches_target,
                    stop_event=self._stop_event,
                    debounce=self._debounce_ms,
                    rust_timeout=200,
                    yield_on_timeout=False,
                ):
                    if changes:
                        self._changed.set()
            except Exception:
                self._active = False

        self._active = True
        self._thread = threading.Thread(
            target=_worker,
            name="inspect-cli-watchfiles",
            daemon=True,
        )
        self._thread.start()
        return True

    def consume(self) -> bool:
        if self._changed.is_set():
            self._changed.clear()
            return True
        return False

    def stop(self) -> None:
        self._stop_event.set()
        self._active = False
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=0.5)


def _render_dashboard(
    task_items: list[dict[str, Any]],
    audit_items: list[dict[str, Any]],
    *,
    filter_label: str,
    paused: bool,
    status_msg: str,
    updated_str: str,
    watch_active: bool = False,
    refresh_interval: float = 2.0,
) -> tuple[Group, list[dict[str, Any]]]:
    tasks_panel, displayed_tasks = build_tasks_panel(
        task_items, limit_finished=_MAX_FINISHED_SHOWN_IN_LIVE
    )
    audit_panel = build_audit_panel(audit_items, filter_label=filter_label)

    if paused:
        state_badge = "[bold yellow]已暂停[/bold yellow]"
    elif watch_active:
        state_badge = "[green]watchfiles 实时监听[/green]"
    else:
        state_badge = f"[green]{refresh_interval:g}s 自动刷新[/green]"
    footer_lines = [
        f"[bold cyan]操作:[/bold cyan] [1-9/d] 审计详情  [l] 任务日志  [k] 强杀任务  [f] 过滤  [Space] 暂停/恢复  [r] 刷新  [q] 退出",
        f"[dim]状态:[/dim] {state_badge}  [dim]更新: {updated_str}[/dim]"
        + (f"  [yellow]· {status_msg}[/yellow]" if status_msg else ""),
    ]
    footer = Panel(Text.from_markup("\n".join(footer_lines)), box=box.ROUNDED, border_style="bright_black")
    return Group(tasks_panel, audit_panel, footer), displayed_tasks


def run_interactive(
    *,
    audit_path: Path = AUDIT_PATH,
    task_dir: Path = TASK_DIR,
    pid_file: str | None = None,
    refresh_interval: float = 2.0,
    audit_limit: int = 15,
    use_watchfiles: bool = True,
) -> int:
    _set_console_title()
    _enable_windows_ansi()
    _write_pid_file(pid_file)
    console = Console()

    paused = False
    only_error = False
    keyword_filter = ""
    status_msg = ""
    last_refresh = 0.0
    interval = max(0.5, float(refresh_interval))

    watcher = _FileChangeWatcher(audit_path=audit_path, task_dir=task_dir)
    if use_watchfiles:
        watcher.start()

    task_items: list[dict[str, Any]] = []
    displayed_tasks: list[dict[str, Any]] = []
    audit_items: list[dict[str, Any]] = []
    updated_str = "-"

    def _current_filter_label() -> str:
        if only_error and keyword_filter:
            return f"仅异常 + {keyword_filter}"
        if only_error:
            return "仅 deny/error"
        if keyword_filter:
            return f"关键字:{keyword_filter}"
        return "全部"

    def _reload() -> None:
        nonlocal task_items, audit_items, updated_str, last_refresh
        task_items = tasks.load_tasks_snapshot(task_dir=task_dir, include_ports=True)
        fetch_n = 200 if (only_error or keyword_filter) else audit_limit
        raw_audit = audit.tail_audit(limit=fetch_n, path=audit_path)
        audit_items = filter_audit_records(
            raw_audit,
            only_error=only_error,
            keyword=keyword_filter or None,
        )[:audit_limit]
        updated_str = datetime.now().strftime("%H:%M:%S")
        last_refresh = time.monotonic()

    try:
        _reload()
        renderable, displayed_tasks = _render_dashboard(
            task_items,
            audit_items,
            filter_label=_current_filter_label(),
            paused=paused,
            status_msg=status_msg,
            updated_str=updated_str,
            watch_active=watcher.active,
            refresh_interval=interval,
        )
        with Live(renderable, console=console, screen=True, auto_refresh=False) as live:
            while True:
                now = time.monotonic()
                file_changed = watcher.consume() if not paused else False
                if not paused and (file_changed or (now - last_refresh) >= interval):
                    _reload()
                    renderable, displayed_tasks = _render_dashboard(
                        task_items,
                        audit_items,
                        filter_label=_current_filter_label(),
                        paused=paused,
                        status_msg=status_msg,
                        updated_str=updated_str,
                        watch_active=watcher.active,
                        refresh_interval=interval,
                    )
                    live.update(renderable, refresh=True)

                key = _read_key_nonblocking()
                if key is None:
                    time.sleep(0.05 if watcher.active else 0.1)
                    continue

                lower = key.lower()
                if lower == "q" or key == "\x03":
                    break
                if key == " ":
                    paused = not paused
                    status_msg = "已暂停自动刷新" if paused else "已恢复自动刷新"
                    if not paused and watcher.consume():
                        _reload()
                elif lower == "r":
                    status_msg = "已手动刷新"
                    _reload()
                elif key in "123456789":
                    idx = int(key) - 1
                    if 0 <= idx < len(audit_items):
                        live.stop()
                        try:
                            _show_audit_detail(console, audit_items[idx])
                        finally:
                            live.start(refresh=True)
                        status_msg = ""
                    else:
                        status_msg = f"无第 {key} 条审计记录"
                elif lower == "d":
                    if not audit_items:
                        status_msg = "当前没有可查看的审计记录"
                    else:
                        live.stop()
                        try:
                            raw_idx = input(f"输入要查看的审计序号 (1-{len(audit_items)}, 回车取消): ").strip()
                            if raw_idx.isdigit():
                                idx = int(raw_idx) - 1
                                if 0 <= idx < len(audit_items):
                                    _show_audit_detail(console, audit_items[idx])
                                    status_msg = ""
                                else:
                                    status_msg = f"序号超出范围: {raw_idx}"
                        except (EOFError, KeyboardInterrupt):
                            pass
                        finally:
                            live.start(refresh=True)
                elif lower == "l":
                    if not displayed_tasks:
                        status_msg = "当前没有可跟踪日志的任务"
                    else:
                        live.stop()
                        try:
                            if len(displayed_tasks) == 1:
                                chosen = displayed_tasks[0]
                            else:
                                raw_idx = input(f"输入要跟踪日志的任务序号 (1-{len(displayed_tasks)}, 回车取消): ").strip()
                                chosen = (
                                    displayed_tasks[int(raw_idx) - 1]
                                    if raw_idx.isdigit() and 1 <= int(raw_idx) <= len(displayed_tasks)
                                    else None
                                )
                            if chosen is not None:
                                console.clear()
                                _follow_task_log(
                                    console,
                                    str(chosen["task_id"]),
                                    task_dir=task_dir,
                                    follow=True,
                                )
                                status_msg = ""
                        except (EOFError, KeyboardInterrupt):
                            pass
                        finally:
                            live.start(refresh=True)
                elif lower == "k":
                    running_tasks = [t for t in displayed_tasks if t.get("status") == "running"]
                    if not running_tasks:
                        status_msg = "当前没有运行中的任务可强杀"
                    else:
                        live.stop()
                        try:
                            console.print("[bold yellow]运行中的任务：[/bold yellow]")
                            for i, t in enumerate(running_tasks, start=1):
                                console.print(
                                    f"  {i}. {t['task_id']}  PID={t.get('pid')}  {_truncate_text(str(t.get('command') or ''), 50)}"
                                )
                            raw_idx = input(f"选择要强杀的序号 (1-{len(running_tasks)}, 回车取消): ").strip()
                            if raw_idx.isdigit() and 1 <= int(raw_idx) <= len(running_tasks):
                                target = running_tasks[int(raw_idx) - 1]
                                confirm = input(
                                    f"二次确认：输入 y 强杀 {target['task_id']} (PID={target.get('pid')}): "
                                ).strip().lower()
                                if confirm in {"y", "yes"}:
                                    _ok, msg = _kill_task_by_record(target, task_dir=task_dir)
                                    status_msg = msg
                                    _reload()
                                else:
                                    status_msg = "已取消强杀"
                            else:
                                status_msg = "已取消强杀"
                        except (EOFError, KeyboardInterrupt):
                            status_msg = "已取消强杀"
                        finally:
                            live.start(refresh=True)
                elif lower == "f":
                    live.stop()
                    try:
                        console.print(
                            "[cyan]过滤模式：输入 1=全部，2=仅 deny/error，或直接输入工具名/关键字（直接回车重置为全部）[/cyan]"
                        )
                        choice = input("过滤条件: ").strip()
                        if choice in {"", "1"}:
                            only_error = False
                            keyword_filter = ""
                            status_msg = "已重置为显示全部"
                        elif choice == "2":
                            only_error = True
                            keyword_filter = ""
                            status_msg = "已切换为仅显示 deny/error"
                        else:
                            only_error = False
                            keyword_filter = choice
                            status_msg = f"已过滤关键字: {choice}"
                        _reload()
                    except (EOFError, KeyboardInterrupt):
                        pass
                    finally:
                        live.start(refresh=True)

                renderable, displayed_tasks = _render_dashboard(
                    task_items,
                    audit_items,
                    filter_label=_current_filter_label(),
                    paused=paused,
                    status_msg=status_msg,
                    updated_str=updated_str,
                    watch_active=watcher.active,
                    refresh_interval=interval,
                )
                live.update(renderable, refresh=True)
    except KeyboardInterrupt:
        return 0
    finally:
        watcher.stop()
        _cleanup_pid_file(pid_file)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="inspect_cli",
        description="gemini-win-mcp 任务与审计终端查看器（无子命令默认进入实时交互视图）",
    )
    parser.add_argument("--audit-path", default=None, help="自定义 audit.jsonl 路径")
    parser.add_argument("--task-dir", default=None, help="自定义 tasks 目录路径")
    parser.add_argument("--log-dir", default=None, help="自定义 logs 目录路径（用于关联 server 日志）")
    parser.add_argument("--hub-file", default=None, help="托盘 LogHub 端点文件路径（.log_hub.json）")
    parser.add_argument("--project-root", default=None, help="项目根目录路径")
    parser.add_argument(
        "--tab",
        default="logs",
        choices=("logs", "audit", "tasks", "overview"),
        help="TUI 默认打开的标签页（默认 logs）",
    )
    parser.add_argument("--pid-file", default=None, help="托盘单实例 PID 文件路径")
    parser.add_argument("--refresh", type=float, default=2.0, help="交互视图兜底刷新间隔秒数（默认 2.0）")
    parser.add_argument("--audit-limit", type=int, default=100, help="交互视图展示最近审计条数（默认 100）")
    parser.add_argument("--no-watch", action="store_true", help="禁用 watchfiles 文件监听，仅按固定间隔轮询")
    parser.add_argument("--classic", action="store_true", help="使用经典 rich.Live 轻量视图而非 Textual TUI")

    sub = parser.add_subparsers(dest="command")

    # audit 子命令
    p_audit = sub.add_parser("audit", help="查询最近工具调用审计记录")
    p_audit.add_argument("-n", "--limit", type=int, default=20, help="展示条数（默认 20）")
    p_audit.add_argument("--only-error", action="store_true", help="仅显示 deny / error 或带错误码记录")
    p_audit.add_argument("--tool", default=None, help="按工具名过滤")
    p_audit.add_argument("--req", default=None, help="按 request_id 查看单条完整 JSON 详情")
    p_audit.add_argument("-k", "--keyword", default=None, help="按关键字过滤")
    p_audit.add_argument("--json", action="store_true", help="输出原始 JSON（便于管道处理）")

    # tasks 子命令
    p_tasks = sub.add_parser("tasks", help="查看、跟踪日志或终止后台任务")
    p_tasks.add_argument("--json", action="store_true", help="输出原始 JSON")
    tasks_sub = p_tasks.add_subparsers(dest="tasks_action")

    p_log = tasks_sub.add_parser("log", help="查看或实时跟踪指定任务日志")
    p_log.add_argument("task_id", help="任务 ID")
    p_log.add_argument("-f", "--follow", action="store_true", help="持续增量跟踪输出（Ctrl+C 退出）")
    p_log.add_argument("-n", "--max-chars", type=int, default=8000, help="单次增量读取字符上限")

    p_kill = tasks_sub.add_parser("kill", help="强杀运行中的后台任务进程树")
    p_kill.add_argument("task_id", help="任务 ID")
    p_kill.add_argument("-y", "--yes", action="store_true", help="跳过二次确认直接终止")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    console = Console()

    if args.command == "audit":
        return cmd_audit(args, console)
    if args.command == "tasks":
        return cmd_tasks(args, console)

    audit_path = Path(args.audit_path) if args.audit_path else AUDIT_PATH
    task_dir = Path(args.task_dir) if args.task_dir else TASK_DIR
    log_dir = Path(args.log_dir) if args.log_dir else LOG_DIR
    project_root = Path(args.project_root) if args.project_root else PROJECT_ROOT
    hub_file = Path(args.hub_file) if args.hub_file else (log_dir / "tray" / ".log_hub.json")

    if not args.classic:
        try:
            from win_mcp.ops.inspect_tui import run_tui

            return run_tui(
                audit_path=audit_path,
                task_dir=task_dir,
                log_dir=log_dir,
                project_root=project_root,
                hub_file=hub_file,
                initial_tab=args.tab,
                pid_file=args.pid_file,
                refresh_interval=args.refresh,
                audit_limit=args.audit_limit,
                use_watchfiles=not bool(args.no_watch),
            )
        except ImportError:
            pass

    return run_interactive(
        audit_path=audit_path,
        task_dir=task_dir,
        pid_file=args.pid_file,
        refresh_interval=args.refresh,
        audit_limit=min(args.audit_limit, 25),
        use_watchfiles=not bool(args.no_watch),
    )


if __name__ == "__main__":
    raise SystemExit(main())
