"""基于 Textual 的统一本地运维 TUI Dashboard。

四合一控制台（零新端口、零前端、仍由 Windows Terminal 承载）：
1. 实时日志：直连托盘 LogHub（自动重连、ANSI 彩色、按关键字/异常级别过滤、暂停滚屏、离线回退读 server-*.log）
2. 审计记录：响应式主从分屏（宽屏 >=140 列默认左右分屏，支持 v 切换上下/左右；结构化摘要 + 高亮 JSON + 关联 server-*.log）
3. 后台任务：响应式主从分屏（对齐元数据 + 剥离 ANSI 的实时日志 + 模态二次确认强杀）
4. 服务概览：顶部 4 格 KPI 指标条 + 双栏运行详情、服务控制条、工作区白名单与磁盘占用比例图
"""

from __future__ import annotations

import collections
import json
import os
import queue
import re
import socket
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from rich.cells import cell_len, get_character_cell_size
from rich.markup import escape as rich_escape
from rich.rule import Rule
from rich.segment import Segment
from rich.style import Style
from rich.table import Table
from rich.text import Text
from textual import on
from textual.actions import SkipAction
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.events import Click, Event, MouseDown, MouseMove, MouseUp, Resize
from textual.geometry import Offset
from textual.screen import ModalScreen, Screen
from textual.selection import SelectEnd, Selection
from textual.strip import Strip
from textual.widgets import (
    Button,
    DataTable,
    Input,
    RichLog,
    Static,
    TabbedContent,
    TabPane,
    Tabs,
)

from win_mcp.guards.command_guard import strip_ansi
from win_mcp.ops import audit, inspect_cli, tasks, tray as tray_ops
from win_mcp.settings import AUDIT_PATH, LOG_DIR, PROJECT_ROOT, TASK_DIR

_TAB_ALIASES = {
    "logs": "tab-logs",
    "tab-logs": "tab-logs",
    "audit": "tab-audit",
    "tab-audit": "tab-audit",
    "tasks": "tab-tasks",
    "tab-tasks": "tab-tasks",
    "overview": "tab-overview",
    "tab-overview": "tab-overview",
}

_WIDE_SPLIT_MIN_WIDTH = 140
_MAX_LIVE_LOG_LINES = 2000
_ERROR_LINE_RE = re.compile(
    r"(?i)(\bWARN(?:ING)?\b|\bERROR\b|\bCRITICAL\b|\bDENY\b|Traceback|Exception|异常退出|失败)"
)


def _latest_server_log_file(log_dir: Path = LOG_DIR) -> Path | None:
    server_dir = log_dir / "server"
    if not server_dir.is_dir():
        return None
    candidates = sorted(
        (p for p in server_dir.glob("server-*.log") if p.is_file()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return candidates[0] if candidates else None


def _read_server_log_tail(log_dir: Path = LOG_DIR, max_lines: int = 120) -> tuple[Path | None, list[str]]:
    latest = _latest_server_log_file(log_dir)
    if latest is None:
        return None, []
    try:
        text = latest.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return latest, []
    return latest, text.splitlines()[-max_lines:]


def _find_related_server_logs(
    request_id: str | None,
    *,
    log_dir: Path = LOG_DIR,
    max_lines: int = 20,
) -> tuple[str | None, list[str]]:
    """按 request_id 在最近的 server-*.log 中检索关联的服务端原始日志行。"""
    if not request_id or not request_id.strip():
        return None, []
    server_dir = log_dir / "server"
    if not server_dir.is_dir():
        return None, []
    candidates = sorted(
        (p for p in server_dir.glob("server-*.log") if p.is_file()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )[:2]
    needle = request_id.strip()
    matched: list[str] = []
    matched_file: str | None = None
    for log_file in candidates:
        try:
            text = log_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        file_hits = [line for line in text.splitlines() if needle in line]
        if file_hits:
            matched_file = str(log_file)
            matched.extend(file_hits[-max_lines:])
            if len(matched) >= max_lines:
                break
    return matched_file, matched[-max_lines:]


def _open_path_in_os(target: Path) -> tuple[bool, str]:
    """用系统默认关联程序打开指定文件或目录。"""
    if not target.exists():
        return False, f"文件不存在：{target}"
    try:
        if sys.platform == "win32":
            os.startfile(str(target))  # type: ignore[attr-defined]
            return True, f"已打开：{target.name}"
        return False, f"当前平台不支持自动打开，路径：{target}"
    except OSError as exc:
        return False, f"打开失败：{exc}"


_LOGHUB_RESET_SENTINEL = "\x00__WIN_MCP_LOGHUB_RESET__"


def _filter_tasks(items: list[dict[str, Any]], keyword: str) -> list[dict[str, Any]]:
    kw = keyword.strip().lower()
    if not kw:
        return items
    out: list[dict[str, Any]] = []
    for item in items:
        haystack = " ".join(
            str(item.get(k) or "")
            for k in ("task_id", "status", "pid", "port", "command", "cwd")
        ).lower()
        if kw in haystack:
            out.append(item)
    return out


def _line_matches_filter(line: str, *, keyword: str, only_error: bool) -> bool:
    plain = strip_ansi(line) if "\x1b" in line else line
    if only_error and not _ERROR_LINE_RE.search(plain):
        return False
    if keyword and keyword.lower() not in plain.lower():
        return False
    return True


def _audit_row_key(rec: dict[str, Any], idx: int) -> str:
    req = str(rec.get("request_id") or "")
    ts = str(rec.get("ts") or "")
    tool = str(rec.get("tool") or rec.get("event") or "")
    return f"{ts}|{req}|{tool}|{idx}"


def _is_audit_error(rec: dict[str, Any]) -> bool:
    dec = str(rec.get("decision") or "")
    return dec in {"deny", "error"} or bool(rec.get("error_code"))


def _dir_disk_stats(path: Path) -> tuple[int, int]:
    """返回目录下 (文件数, 总字节数)。"""
    if not path.exists():
        return 0, 0
    if path.is_file():
        try:
            return 1, path.stat().st_size
        except OSError:
            return 0, 0
    count = 0
    total = 0
    try:
        for entry in path.rglob("*"):
            if entry.is_file():
                try:
                    total += entry.stat().st_size
                    count += 1
                except OSError:
                    pass
    except OSError:
        pass
    return count, total


def _read_tray_status(project_root: Path, log_dir: Path) -> dict[str, Any] | None:
    candidates = [
        log_dir / "tray" / ".tray_status.json",
        project_root / "data" / "logs" / "tray" / ".tray_status.json",
    ]
    for path in candidates:
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except (OSError, json.JSONDecodeError):
                pass
    return None


def _read_policy_summary(project_root: Path) -> dict[str, Any]:
    """读取 config/policy.yaml（并合并 config/policy.local.yaml）中的工作区白名单与权限模式（兼容 workspace_roots 与 roots）。"""
    policy_file = project_root / "config" / "policy.yaml"
    local_policy_file = project_root / "config" / "policy.local.yaml"
    result: dict[str, Any] = {
        "roots": [],
        "access_mode": None,
        "rate_limits": {},
    }
    if not policy_file.is_file():
        return result
    try:
        import yaml

        from win_mcp.guards.policy import merge_policy_dicts

        data = yaml.safe_load(policy_file.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            return result
        if local_policy_file.is_file():
            local_data = yaml.safe_load(local_policy_file.read_text(encoding="utf-8")) or {}
            if isinstance(local_data, dict):
                data = merge_policy_dicts(data, local_data)
        raw_roots = data.get("workspace_roots") or data.get("roots") or []
        roots: list[tuple[str, str]] = []
        for item in raw_roots:
            if isinstance(item, dict) and item.get("alias") and item.get("path"):
                roots.append((str(item["alias"]), str(item["path"])))
        result["roots"] = roots
        if data.get("self_directory_access"):
            result["access_mode"] = str(data["self_directory_access"])
        if isinstance(data.get("rate_limits"), dict):
            result["rate_limits"] = data["rate_limits"]
        return result
    except Exception:
        return result


def _read_policy_roots(project_root: Path) -> list[tuple[str, str]]:
    return list(_read_policy_summary(project_root)["roots"])


def _compact_decision_cell(rec: dict[str, Any], max_len: int = 10) -> Text:
    decision = str(rec.get("decision") or "-")
    error_code = rec.get("error_code")
    raw = f"{decision}({error_code})" if error_code else decision
    label = inspect_cli._truncate_text(raw, max_len)
    if decision == "error":
        return Text(label, style="bold #f7768e")
    if decision == "deny":
        return Text(label, style="#f7768e")
    if error_code:
        return Text(label, style="#e0af68")
    return Text(label, style="#9ece6a")


def _compact_port_cell(port: Any, max_len: int = 7) -> str:
    raw = str(port or "-").strip()
    if not raw or raw == "-":
        return "-"
    for prefix in ("127.0.0.1:", "0.0.0.0:", "[::1]:", "localhost:"):
        if raw.startswith(prefix):
            raw = ":" + raw[len(prefix) :]
            break
    return inspect_cli._truncate_text(raw, max_len)


def _task_status_cell(status: str) -> Text:
    icons = {
        "running": ("● running", "bold #9ece6a"),
        "exited": ("✓ exited", "#787c99"),
        "failed": ("! failed", "bold #f7768e"),
        "killed": ("× killed", "#e0af68"),
        "exited/stale": ("○ stale", "#e0af68"),
    }
    label, style = icons.get(status, (inspect_cli._truncate_text(status, 9), "#787c99"))
    return Text(label, style=style)


def _disk_bar(size: int, total: int, width: int = 12) -> Text:
    ratio = (size / total) if total > 0 else 0.0
    filled = int(round(ratio * width))
    if size > 0 and filled == 0:
        filled = 1
    filled = min(width, max(0, filled))
    bar = Text()
    bar.append("█" * filled, style="#7aa2f7")
    bar.append("░" * (width - filled), style="#292e42")
    return bar


def _format_footer_keys(pairs: list[tuple[str, str]]) -> Text:
    text = Text(no_wrap=True, overflow="ignore")
    for idx, (key, label) in enumerate(pairs):
        if idx > 0:
            text.append(" ")
        text.append(f"{key}", style="bold #7aa2f7 on #24283b")
        text.append(f"{label}", style="#9aa5ce")
    return text


_JSON_TOKEN_RE = re.compile(
    r'(?P<key>"(?:\\.|[^"\\])*")(?=\s*:)'
    r'|(?P<str>"(?:\\.|[^"\\])*")'
    r'|(?P<bool>\b(?:true|false)\b)'
    r'|(?P<null>\bnull\b)'
    r'|(?P<num>-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)'
    r'|(?P<punct>[{}\[\]:,])'
)


def _highlight_json_text(formatted: str, *, wrap: bool) -> Text:
    """无背景色的 Tokyo Night JSON 语法高亮（彻底移除 Syntax 自带的黑底）。"""
    text = Text(no_wrap=not wrap, overflow="fold" if wrap else "ignore")
    pos = 0
    for match in _JSON_TOKEN_RE.finditer(formatted):
        start, end = match.span()
        if start > pos:
            text.append(formatted[pos:start], style="#c0caf5")
        kind = match.lastgroup
        token = match.group(0)
        if kind == "key":
            text.append(token, style="#7aa2f7")
        elif kind == "str":
            text.append(token, style="#9ece6a")
        elif kind == "num":
            text.append(token, style="#ff9e64")
        elif kind == "bool":
            text.append(token, style="#bb9af7")
        elif kind == "null":
            text.append(token, style="italic #787c99")
        else:
            text.append(token, style="#565f89")
        pos = end
    if pos < len(formatted):
        text.append(formatted[pos:], style="#c0caf5")
    return text


def _build_kv_grid(rows: list[tuple[str, str | Text]], *, key_width: int = 9, wrap: bool = True) -> Table:
    grid = Table.grid(padding=(0, 1), expand=wrap)
    grid.add_column(width=key_width, min_width=key_width, style="#7aa2f7", no_wrap=True)
    if wrap:
        grid.add_column(ratio=1, overflow="fold")
    else:
        grid.add_column(no_wrap=True, overflow="ignore")
    for k, v in rows:
        grid.add_row(k, v)
    return grid


def _build_kv_lines(rows: list[tuple[str, str | Text]], *, key_width: int = 9) -> list[Text]:
    """不换行模式下逐行构造对齐的键值 Text，彻底避免 Table 窄列压缩成省略号。"""
    lines: list[Text] = []
    for k, v in rows:
        line = Text(no_wrap=True, overflow="ignore")
        pad = max(1, key_width - cell_len(k)) + 1
        line.append(k, style="#7aa2f7")
        line.append(" " * pad)
        if isinstance(v, Text):
            line.append_text(v)
        else:
            line.append(str(v), style="#c0caf5")
        lines.append(line)
    return lines


_SELECTABLE_LOG_IDS = frozenset({"live-log-view", "audit-detail-log", "task-detail-log"})


def _char_index_at_cell(text: str, target_cell: int) -> tuple[int, bool]:
    """将横向滚动的 cell 偏移换算为 (起始字符下标, 首列是否为被截断双宽字符的占位空格)。"""
    if target_cell <= 0 or not text:
        return 0, False
    cells = 0
    for idx, ch in enumerate(text):
        w = get_character_cell_size(ch)
        if cells == target_cell:
            return idx, False
        if cells + w > target_cell:
            # target_cell 落在双宽字符中间，strip 左侧会有一个 1 列的占位空格
            return idx + 1, True
        cells += w
    return len(text), False


def _char_word_class(ch: str) -> str:
    """终端双击选词的字符分类：空白 / CJK / ASCII词元(字母数字下划线) / 单个标点。"""
    if ch.isspace():
        return "space"
    code = ord(ch)
    if (
        0x4E00 <= code <= 0x9FFF
        or 0x3400 <= code <= 0x4DBF
        or 0xF900 <= code <= 0xFAFF
    ):
        return "cjk"
    if ch.isalnum() or ch == "_":
        return "word"
    return f"punct:{ch}"


def _word_span_at(text: str, pos: int) -> tuple[int, int] | None:
    """按终端双击选词规则返回 pos 所在词元的 [start, end) 字符范围。"""
    if not text or pos < 0 or pos >= len(text):
        return None
    cls = _char_word_class(text[pos])
    start = pos
    while start > 0 and _char_word_class(text[start - 1]) == cls:
        start -= 1
    end = pos + 1
    while end < len(text) and _char_word_class(text[end]) == cls:
        end += 1
    return start, end


class _NonSelectableRichLog(RichLog):
    """禁止文本选中与点击聚焦的展示面板。"""

    ALLOW_SELECT = False
    FOCUS_ON_CLICK = False


class _SelectableRichLog(RichLog):
    """支持字符级拖选高亮、宽字符精准对齐与右键复制的 RichLog。"""

    ALLOW_SELECT = True
    FOCUS_ON_CLICK = False

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._plain_lines: list[str] = []

    @property
    def allow_selection(self) -> bool:
        return (self.id or "") in _SELECTABLE_LOG_IDS

    def clear(self) -> "_SelectableRichLog":
        self._plain_lines.clear()
        try:
            if self.is_mounted and self in self.screen.selections:
                self.screen.clear_selection()
        except Exception:
            pass
        return super().clear()

    def write(
        self,
        content: Any,
        width: int | None = None,
        expand: bool = False,
        shrink: bool = True,
        scroll_end: bool | None = None,
        animate: bool = False,
    ) -> "_SelectableRichLog":
        prev_len = len(self.lines)
        super().write(
            content,
            width=width,
            expand=expand,
            shrink=shrink,
            scroll_end=scroll_end,
            animate=animate,
        )
        if self._size_known and len(self.lines) > prev_len:
            for strip in self.lines[prev_len:]:
                self._plain_lines.append(strip.text.rstrip())
            if self.max_lines is not None and len(self._plain_lines) > self.max_lines:
                self._plain_lines = self._plain_lines[-self.max_lines :]
        return self

    def on_resize(self, event: Resize) -> None:
        was_known = self._size_known
        deferred = list(self._deferred_renders)
        super().on_resize(event)
        if not was_known and self._size_known and deferred and not self._plain_lines:
            for strip in self.lines:
                self._plain_lines.append(strip.text.rstrip())

    def _line_text_at(self, abs_y: int) -> str:
        if len(self._plain_lines) == len(self.lines):
            return self._plain_lines[abs_y]
        return self.lines[abs_y].text.rstrip()

    async def _on_click(self, event: Click) -> None:
        """覆盖 Textual 默认双击/三击全选，对齐终端习惯：左键双击选词、三击选整行，右键绝不触发选区。"""
        # Textual 按 MRO 依次派发各基类 _on_click，必须 prevent_default 阻断 Widget._on_click 的 text_select_all()
        event.prevent_default()
        if (
            event.widget is self
            and event.button == 1
            and event.chain >= 2
            and not getattr(self.screen, "_last_left_was_drag", False)
            and self.allow_selection
            and self.screen.allow_select
            and self.app.ALLOW_SELECT
            and self.lines
        ):
            hit_widget, offset = self.screen.get_widget_and_offset_at(
                int(event.screen_x), int(event.screen_y)
            )
            if (
                hit_widget is self
                and offset is not None
                and self.content_region.contains(int(event.screen_x), int(event.screen_y))
            ):
                abs_y = max(0, min(len(self.lines) - 1, offset.y))
                line_text = self._line_text_at(abs_y)
                if event.chain == 2:
                    span = _word_span_at(line_text, offset.x)
                    if span is not None:
                        start_x, end_x = span
                        self.screen.selections = {
                            self: Selection(Offset(start_x, abs_y), Offset(end_x, abs_y))
                        }
                else:
                    if line_text:
                        self.screen.selections = {
                            self: Selection(Offset(0, abs_y), Offset(len(line_text), abs_y))
                        }
        await self.broker_event("click", event)

    def get_selection(self, selection: Selection) -> tuple[str, str] | None:
        if not self.allow_selection or not self.lines:
            return None
        lines = (
            self._plain_lines
            if len(self._plain_lines) == len(self.lines)
            else [s.text.rstrip() for s in self.lines]
        )
        if not lines:
            return None
        start_pos = selection.start
        end_pos = selection.end
        if start_pos is None and end_pos is None:
            return "\n".join(lines), "\n"
        start_y = 0 if start_pos is None else max(0, min(len(lines) - 1, start_pos.y))
        end_y = len(lines) - 1 if end_pos is None else max(0, min(len(lines) - 1, end_pos.y))
        if start_y > end_y:
            start_y, end_y = end_y, start_y
        start_x = 0 if start_pos is None else max(0, start_pos.x)
        end_x = None if end_pos is None else max(0, end_pos.x)
        if start_y == end_y:
            row = lines[start_y]
            return row[start_x:end_x], "\n"
        selected: list[str] = [lines[start_y][start_x:]]
        for idx in range(start_y + 1, end_y):
            selected.append(lines[idx])
        selected.append(lines[end_y][:end_x])
        return "\n".join(selected), "\n"

    def _attach_offset_meta(self, strip: Strip, abs_y: int, scroll_x: int) -> Strip:
        """为可见 Strip 注入 Textual Compositor 所需的字符坐标 meta。"""
        full_text = self._line_text_at(abs_y)
        text_len = len(full_text)
        if text_len == 0:
            anchor = Segment("", Style.from_meta({"offset": (0, abs_y)}))
            return Strip([anchor, *strip._segments], strip.cell_length)

        char_pos, leading_pad = _char_index_at_cell(full_text, scroll_x)
        remaining = max(0, text_len - char_pos)
        if remaining == 0:
            anchor = Segment("", Style.from_meta({"offset": (text_len, abs_y)}))
            return Strip([anchor, *strip._segments], strip.cell_length)

        tagged: list[Segment] = []
        skip_pad = leading_pad
        for seg in strip._segments:
            if not seg.text or remaining <= 0:
                tagged.append(seg)
                continue
            seg_text = seg.text
            if skip_pad:
                tagged.append(Segment(seg_text[:1], seg.style, seg.control))
                seg_text = seg_text[1:]
                skip_pad = False
                if not seg_text:
                    continue
            take = min(len(seg_text), remaining)
            head_txt = seg_text[:take]
            tail_txt = seg_text[take:]
            meta_style = Style.from_meta({"offset": (char_pos, abs_y)})
            new_style = (seg.style + meta_style) if seg.style else meta_style
            tagged.append(Segment(head_txt, new_style, seg.control))
            char_pos += take
            remaining -= take
            if tail_txt:
                tagged.append(Segment(tail_txt, seg.style, seg.control))
        return Strip(tagged, strip.cell_length)

    def render_line(self, y: int) -> Strip:
        strip = super().render_line(y)
        if not self.allow_selection:
            return strip
        abs_y = y + int(self.scroll_y)
        if abs_y < 0:
            return strip
        if abs_y >= len(self.lines):
            if self.lines:
                last_y = len(self.lines) - 1
                last_len = len(self._line_text_at(last_y))
                anchor = Segment("", Style.from_meta({"offset": (last_len, last_y)}))
                return Strip([anchor, *strip._segments], strip.cell_length)
            return strip

        scroll_x = int(self.scroll_x)
        strip = self._attach_offset_meta(strip, abs_y, scroll_x)

        selection = self.screen.selections.get(self)
        if selection is None:
            return strip
        span = selection.get_span(abs_y)
        if span is None:
            return strip

        full_text = self._line_text_at(abs_y)
        char_start, char_end = span
        char_start = max(0, min(len(full_text), char_start))
        if char_end < 0 or char_end > len(full_text):
            char_end = len(full_text)
        if char_end <= char_start:
            return strip

        # 将字符索引精确换算为终端列宽（cell），修正中文等双宽字符高亮偏移
        cell_start = cell_len(full_text[:char_start])
        cell_end = cell_len(full_text[:char_end])
        vis_start = max(0, min(strip.cell_length, cell_start - scroll_x))
        vis_end = max(0, min(strip.cell_length, cell_end - scroll_x))
        if vis_end <= vis_start:
            return strip

        highlight = self.screen.selection_style
        before = strip.crop(0, vis_start)
        middle_raw = strip.crop(vis_start, vis_end)
        middle = Strip(
            [
                Segment(
                    seg.text,
                    (seg.style + highlight) if seg.style else highlight,
                    seg.control,
                )
                for seg in middle_raw._segments
            ],
            middle_raw.cell_length,
        )
        after = strip.crop(vis_end, strip.cell_length)
        return Strip.join([before, middle, after])


class _ClickableErrorPill(Static):
    """顶栏可点击异常数徽章：点击筛选异常行，再次点击退出筛选。"""

    ALLOW_SELECT = False
    FOCUS_ON_CLICK = False

    def on_click(self, event: Click) -> None:
        if event.button != 1:
            return
        event.stop()
        app = self.app
        if isinstance(app, InspectApp):
            app.action_toggle_only_error()


class _DashboardTabs(TabbedContent):
    """在一体顶栏下方嵌入按需展开的纯搜索过滤条（状态区常驻顶栏，不随搜索栏显隐）。"""

    def compose(self) -> ComposeResult:
        for child in super().compose():
            yield child
            if isinstance(child, Tabs):
                with Horizontal(id="filter-bar", classes="hidden"):
                    yield Static("/", id="filter-prefix")
                    yield Input(
                        placeholder="过滤关键字... (Enter 应用 · Esc 收起)",
                        id="filter-input",
                    )
                    yield Static("Enter 应用 · Esc 收起", id="filter-tip")


class _LogHubStreamClient:
    """后台线程连接托盘 LogHub，断线自动重连，并将日志行推入线程安全队列。"""

    def __init__(self, hub_file: Path, *, reconnect_interval: float = 1.0) -> None:
        self._hub_file = hub_file
        self._reconnect_interval = max(0.2, float(reconnect_interval))
        self._stop_event = threading.Event()
        self._queue: queue.Queue[str] = queue.Queue(maxsize=4000)
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._connected = False
        self._endpoint_label = "离线"

    @property
    def connected(self) -> bool:
        with self._lock:
            return self._connected

    @property
    def endpoint_label(self) -> str:
        with self._lock:
            return self._endpoint_label

    def _set_status(self, connected: bool, label: str) -> None:
        with self._lock:
            self._connected = connected
            self._endpoint_label = label

    def _read_endpoint(self) -> tuple[str, int, str] | None:
        if not self._hub_file.is_file():
            return None
        try:
            data = json.loads(self._hub_file.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return None
            host = str(data.get("host") or "127.0.0.1").strip() or "127.0.0.1"
            port = int(data["port"])
            token = str(data["token"]).strip()
            if port <= 0 or not token:
                return None
            return host, port, token
        except Exception:
            return None

    def _enqueue(self, line: str) -> None:
        try:
            self._queue.put_nowait(line)
        except queue.Full:
            try:
                self._queue.get_nowait()
                self._queue.put_nowait(line)
            except Exception:
                pass

    def _clear_and_enqueue_reset(self) -> None:
        while True:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break
        self._enqueue(_LOGHUB_RESET_SENTINEL)

    def drain(self, max_items: int = 200) -> list[str]:
        items: list[str] = []
        for _ in range(max_items):
            try:
                items.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return items

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop,
            name="tui-loghub-client",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=0.5)

    def _loop(self) -> None:
        last_endpoint: tuple[str, int, str] | None = None
        while not self._stop_event.is_set():
            endpoint = self._read_endpoint()
            if endpoint is None:
                self._set_status(False, "离线文件模式")
                self._stop_event.wait(self._reconnect_interval)
                continue

            host, port, token = endpoint
            try:
                with socket.create_connection((host, port), timeout=1.0) as sock:
                    sock.sendall(f"{token}\n".encode("utf-8"))
                    sock.settimeout(0.25)
                    self._set_status(True, f"LogHub {host}:{port}")
                    prev_endpoint = last_endpoint
                    last_endpoint = endpoint
                    # 切换托盘会话（如管理员/普通权限重启）或重连重放缓冲前，清空旧会话残留日志
                    self._clear_and_enqueue_reset()
                    if prev_endpoint is not None:
                        banner = (
                            "\x1b[32m────────── 已切换到新的托盘日志流 ──────────\x1b[0m"
                            if endpoint != prev_endpoint
                            else "\x1b[32m────────── 已重新连接到托盘日志流 ──────────\x1b[0m"
                        )
                        self._enqueue(banner)
                    buf = b""
                    while not self._stop_event.is_set():
                        try:
                            chunk = sock.recv(4096)
                        except TimeoutError:
                            continue
                        if not chunk:
                            break
                        buf += chunk
                        while b"\n" in buf:
                            raw_line, buf = buf.split(b"\n", 1)
                            line = raw_line.rstrip(b"\r").decode("utf-8", errors="replace")
                            self._enqueue(line)
                    if buf:
                        self._enqueue(buf.rstrip(b"\r").decode("utf-8", errors="replace"))
            except OSError:
                pass

            if not self._stop_event.is_set():
                self._set_status(False, "日志流重连中...")
                self._stop_event.wait(self._reconnect_interval)


class KillConfirmScreen(ModalScreen[bool]):
    """强杀运行中任务的模态二次确认对话框。"""

    ALLOW_SELECT = False

    CSS = """
    KillConfirmScreen {
        align: center middle;
        background: rgba(15, 17, 26, 0.78);
    }
    #kill-dialog {
        width: 72;
        max-width: 90%;
        height: auto;
        padding: 1 2;
        border: round #f7768e;
        background: #1f2335;
    }
    #kill-title {
        text-style: bold;
        color: #f7768e;
        margin-bottom: 1;
    }
    #kill-body {
        color: #c0caf5;
        margin-bottom: 1;
    }
    #kill-buttons {
        height: 1;
        align-horizontal: right;
    }
    #kill-buttons Button {
        margin-left: 2;
    }
    """

    BINDINGS = [
        Binding("escape", "cancel", "取消", show=False),
        Binding("n", "cancel", "取消", show=False),
        Binding("y", "confirm", "确认", show=False),
    ]

    def __init__(self, task_item: dict[str, Any]) -> None:
        super().__init__()
        self._task_item = task_item

    def compose(self) -> ComposeResult:
        task_id = str(self._task_item.get("task_id") or "-")
        pid = self._task_item.get("pid")
        port = self._task_item.get("port") or "-"
        cmd = inspect_cli._truncate_text(str(self._task_item.get("command") or ""), 120)
        with Vertical(id="kill-dialog"):
            yield Static("⚠ 二次确认：强杀后台任务进程树？", id="kill-title")
            yield Static(
                f"任务 ID : {task_id}\nPID     : {pid}   端口: {port}\n命令    : {cmd}\n\n"
                "此操作将执行 taskkill /F /T 强制结束该任务及全部子进程。",
                id="kill-body",
            )
            with Horizontal(id="kill-buttons"):
                yield Button("取消 (N / Esc)", id="btn-cancel", variant="default", compact=True)
                yield Button("确认强杀 (Y)", id="btn-confirm", variant="error", compact=True)

    def on_mount(self) -> None:
        self.query_one("#btn-cancel", Button).focus()

    def action_cancel(self) -> None:
        self.dismiss(False)

    def action_confirm(self) -> None:
        self.dismiss(True)

    @on(Button.Pressed, "#btn-cancel")
    def _on_cancel(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#btn-confirm")
    def _on_confirm(self) -> None:
        self.dismiss(True)


class _InspectScreen(Screen[Any]):
    """终端风格选区与复制策略：仅 3 个白名单面板允许拖选/双击选词/三击选行，右键与 Ctrl+C 复制选区。"""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._last_left_down_offset: Offset | None = None
        self._last_left_was_drag: bool = False

    async def _on_click(self, event: Click) -> None:
        # 禁止在 Screen 空白区双击/三击触发全屏全选
        await self.broker_event("click", event)

    def _select_all_in_widget(self, widget: Any) -> None:
        # 禁止通过默认连击机制触发整块组件或容器全选
        return

    def _reset_click_chain(self) -> None:
        self.app._click_chain_last_offset = None
        self.app._click_chain_last_time = None
        self.app._chained_clicks = 1

    def _copy_selection_for_widget(self, target: _SelectableRichLog) -> bool:
        selection = self.selections.get(target)
        if selection is None:
            return False
        extracted = target.get_selection(selection)
        selected = extracted[0] if extracted is not None else ""
        if not selected:
            return False
        ok, msg = inspect_cli._copy_to_clipboard(selected)
        self.app._clipboard = selected
        self.clear_selection()
        line_cnt = selected.count("\n") + 1
        tip = f"{msg}（已复制选中文本 {line_cnt} 行）" if ok else msg
        self.app.notify(tip, severity="information" if ok else "error")
        return True

    def _handle_right_click_copy(self, event: MouseUp) -> None:
        target: Any = event.widget
        if not isinstance(target, _SelectableRichLog):
            try:
                target, _ = self.get_widget_at(int(event.screen_x), int(event.screen_y))
            except Exception:
                return
        if not isinstance(target, _SelectableRichLog) or not target.allow_selection:
            return
        self._copy_selection_for_widget(target)

    def action_copy_text(self) -> None:
        """Ctrl+C 在存在白名单选区时写入系统剪贴板并清除选区（与终端行为一致）。"""
        for widget in list(self.selections.keys()):
            if isinstance(widget, _SelectableRichLog) and widget.allow_selection:
                if self._copy_selection_for_widget(widget):
                    return
        raise SkipAction()

    def _forward_event(self, event: Event) -> None:
        # 1) 右键事件：完全拦截（不触发清选、不触发聚焦、不触发双击全选），抬起时直接复制选区
        if isinstance(event, (MouseDown, MouseUp, Click)) and event.button == 3:
            if event.is_forwarded:
                return
            event._set_forwarded()
            self._reset_click_chain()
            if isinstance(event, MouseUp):
                self._handle_right_click_copy(event)
            return

        # 中键 Click 不触发任何选区连击
        if isinstance(event, Click) and event.button != 1:
            if event.is_forwarded:
                return
            event._set_forwarded()
            self._reset_click_chain()
            return

        # 拖拽收尾由 App.on_event 派生的左键 Click：吞掉并清空连击计数，防止后续单击取消选区时误触双击选词
        if isinstance(event, Click) and event.button == 1 and self._last_left_was_drag:
            if event.is_forwarded:
                return
            event._set_forwarded()
            self._last_left_was_drag = False
            self._reset_click_chain()
            return

        # 2) 左键按下：仅允许在 3 个白名单面板内容区内起选；其余区域清理旧选区并禁止起选
        disallowed_left_down = False
        if isinstance(event, MouseDown) and event.button == 1 and not self.app.mouse_captured:
            self._last_left_down_offset = event.screen_offset
            self._last_left_was_drag = False
            select_widget, _ = self.get_widget_and_offset_at(event.x, event.y)
            in_allowed_content = (
                isinstance(select_widget, _SelectableRichLog)
                and select_widget.allow_selection
                and select_widget.content_region.contains(int(event.x), int(event.y))
            )
            if not in_allowed_content:
                disallowed_left_down = True
                if select_widget is None or not select_widget.has_class("-textual-system"):
                    self.clear_selection()

        # 3) 左键抬起：记录本次是否为拖拽，避免拖拽收尾误触双击选词
        if isinstance(event, MouseUp) and event.button == 1:
            self._last_left_was_drag = (
                self._last_left_down_offset is not None
                and self._last_left_down_offset != event.screen_offset
            )
            if self._last_left_was_drag:
                self._reset_click_chain()

        # 4) 拖动中：仅允许在起始白名单面板内部更新选区；指针移出边界时夹紧到面板边缘并支持自动滚动
        if isinstance(event, MouseMove) and self._selecting and self._select_state is not None:
            start_widget = self._select_state.start.content_widget
            if not (isinstance(start_widget, _SelectableRichLog) and start_widget.allow_selection):
                self._select_state = None
                self._selecting = False
                self.clear_selection()
                return
            cur_widget, cur_offset = self.get_widget_and_offset_at(event.x, event.y)
            if (
                cur_widget is not start_widget
                or cur_offset is None
                or not start_widget.content_region.contains(int(event.x), int(event.y))
            ):
                if not event.is_forwarded:
                    event._set_forwarded()
                    event.style = self.get_style_at(event.screen_x, event.screen_y)
                    self._handle_mouse_move(event)
                region = start_widget.content_region
                if region.width > 0 and region.height > 0:
                    cx = max(region.x, min(region.right - 1, int(event.x)))
                    cy = max(region.y, min(region.bottom - 1, int(event.y)))
                    _, clamped_offset = self.get_widget_and_offset_at(cx, cy)
                    if clamped_offset is not None:
                        self._select_state = self._select_state.update_end(
                            Offset(cx, cy),
                            SelectEnd(start_widget.parent, start_widget, clamped_offset),
                        )
                    self._check_auto_scroll(
                        start_widget,
                        (float(cx), float(cy)),
                        event.delta_y,
                    )
                return

        super()._forward_event(event)

        if disallowed_left_down:
            self._select_state = None
            self._selecting = False


class InspectApp(App[int]):
    """gemini-win-mcp 四合一本地运维 TUI Dashboard。"""

    TITLE = inspect_cli._WINDOW_TITLE
    ENABLE_COMMAND_PALETTE = False

    CSS = """
    * {
        scrollbar-size: 1 1;
        scrollbar-background: transparent;
        scrollbar-background-hover: transparent;
        scrollbar-background-active: transparent;
        scrollbar-color: #292e42;
        scrollbar-color-hover: #565f89;
        scrollbar-color-active: #7aa2f7;
    }
    Screen {
        layout: vertical;
        background: #1a1b26;
        color: #c0caf5;
    }
    Screen > .screen--selection {
        background: #3d59a1;
        color: #ffffff;
    }

    /* 顶部一体化 Header（第1行品牌+常驻状态，第2行紧贴 Tab 栏并带统一收口底线） */
    #topbar {
        height: 1;
        padding: 0 2;
        background: #16161e;
        color: #c0caf5;
    }
    #brand {
        width: auto;
        height: 1;
    }
    #top-spacer {
        width: 1fr;
        height: 1;
    }
    #error-pill {
        width: auto;
        height: 1;
        content-align: right middle;
        margin-right: 1;
        pointer: pointer;
    }
    #error-pill.hidden {
        display: none;
    }
    #error-pill:hover {
        text-style: bold underline;
    }
    #status-pill {
        width: auto;
        height: 1;
        content-align: right middle;
    }

    /* 主内容区与一体式 Tab 导航栏 */
    #main-tabs {
        height: 1fr;
        padding: 0;
    }
    #main-tabs > ContentTabs {
        height: 2;
        background: #16161e;
        padding: 0 2;
        margin: 0;
        border-bottom: solid #292e42;
    }
    #main-tabs Underline {
        display: none;
    }
    Tab {
        height: 1;
        padding: 0 2;
        margin-right: 1;
        color: #787c99;
        background: #16161e;
    }
    Tab:hover {
        color: #c0caf5;
        background: #24283b;
    }
    Tab.-active {
        color: #ffffff;
        background: #3d59a1;
        text-style: bold;
    }
    #main-tabs > ContentSwitcher {
        height: 1fr;
        padding: 1 2 0 2;
    }
    #main-tabs TabPane {
        padding: 0;
        height: 1fr;
    }

    /* 按需展开的纯过滤条（滑出在 Header 下方，概览页自动隐藏） */
    #filter-bar {
        height: 1;
        padding: 0 2;
        margin: 0 2;
        background: #24283b;
    }
    #filter-bar.hidden {
        display: none;
    }
    #filter-prefix {
        width: auto;
        height: 1;
        color: #7aa2f7;
        text-style: bold;
        padding: 0 1 0 0;
    }
    #filter-input {
        width: 1fr;
        height: 1;
        border: none;
        padding: 0;
        background: transparent;
        color: #c0caf5;
    }
    #filter-input:focus {
        border: none;
        background: #2e3450;
    }
    #filter-tip {
        width: auto;
        height: 1;
        padding: 0 0 0 2;
        color: #565f89;
    }

    /* 圆角边框面板（清晰对比度 + 舒适留白；移除点击聚焦高亮边框与背景泛白） */
    .framed-panel {
        border: round #3b4261;
        border-title-color: #7aa2f7;
        border-title-style: bold;
        border-subtitle-color: #787c99;
        background: #1f2335;
        padding: 0 1;
    }
    .framed-panel:focus, RichLog:focus, DataTable:focus {
        background-tint: transparent;
    }
    DataTable:focus > .datatable--header {
        background-tint: transparent;
    }
    DataTable:focus > .datatable--cursor {
        background: #2e3c64;
        color: #ffffff;
        text-style: bold;
    }
    #live-log-view {
        height: 1fr;
        padding: 0 2;
    }
    #audit-detail-log, #task-detail-log {
        padding: 0 2;
    }

    /* 响应式主从分屏容器（窄屏上下 / 宽屏 >=140 列默认左右，v 键可切换） */
    .split-container {
        layout: vertical;
        height: 1fr;
    }
    .split-container .split-master {
        width: 1fr;
        height: 52%;
        min-height: 6;
        margin-bottom: 1;
    }
    .split-container .split-detail {
        width: 1fr;
        height: 48%;
        min-height: 6;
    }
    .split-container.split-side {
        layout: horizontal;
    }
    .split-container.split-side .split-master {
        width: 60%;
        height: 1fr;
        margin-right: 1;
        margin-bottom: 0;
    }
    .split-container.split-side .split-detail {
        width: 40%;
        height: 1fr;
    }

    DataTable, DataTable.framed-panel {
        height: 1fr;
        padding: 0;
        background: #1f2335;
    }
    DataTable > .datatable--header {
        background: #24283b;
        color: #7aa2f7;
        text-style: bold;
    }
    DataTable > .datatable--cursor {
        background: #2e3c64;
        color: #ffffff;
        text-style: bold;
    }
    DataTable > .datatable--even-row {
        background: #1f2335;
    }
    DataTable > .datatable--odd-row {
        background: #1b1e2e;
    }

    /* 服务概览 Dashboard：顶部 KPI 卡片 + 下方双栏 */
    #overview-root {
        height: 1fr;
    }
    #overview-kpi-row {
        height: 4;
        margin-bottom: 1;
    }
    .kpi-card {
        width: 1fr;
        height: 4;
        border: round #3b4261;
        border-title-color: #787c99;
        background: #1f2335;
        padding: 0 2;
        margin-right: 1;
    }
    .kpi-card.kpi-last {
        margin-right: 0;
    }
    #overview-grid {
        height: 1fr;
    }
    #overview-left {
        width: 1fr;
        height: 1fr;
        margin-right: 1;
    }
    #overview-right {
        width: 1fr;
        height: 1fr;
    }
    #overview-status-log {
        height: 1fr;
        padding: 0 2;
    }
    #overview-env-log {
        height: 1fr;
        padding: 0 2;
    }
    #overview-actions {
        height: 3;
        padding: 0 1;
        border: round #3b4261;
        border-title-color: #7aa2f7;
        border-title-style: bold;
        background: #1f2335;
        align-vertical: middle;
        margin-top: 1;
    }
    #overview-actions Button {
        min-width: 9;
        padding: 0 1;
        margin-right: 1;
    }
    #overview-actions Button:focus {
        text-style: bold;
        background-tint: transparent;
    }

    /* 底部上下文快捷键栏（细顶边隔离内容区） */
    #footer-bar {
        dock: bottom;
        height: 2;
        padding: 0 1;
        background: #16161e;
        color: #787c99;
        border-top: solid #292e42;
    }
    """

    BINDINGS = [
        Binding("1", "show_logs_tab", "日志", show=False),
        Binding("2", "show_audit_tab", "审计", show=False),
        Binding("3", "show_tasks_tab", "任务", show=False),
        Binding("4", "show_overview_tab", "概览", show=False),
        Binding("slash", "focus_filter", "过滤", show=False),
        Binding("v", "toggle_split_layout", "切换分屏", show=False),
        Binding("w", "toggle_wrap", "换行", show=False),
        Binding("e", "toggle_only_error", "仅异常", show=False),
        Binding("c", "copy_detail", "复制", show=False),
        Binding("o", "open_source", "打开原文", show=False),
        Binding("k", "kill_selected_task", "强杀", show=False),
        Binding("x", "clear_live_logs", "清屏", show=False),
        Binding("space", "toggle_pause", "暂停/恢复", show=False),
        Binding("r", "manual_refresh", "刷新", show=False),
        Binding("q", "quit_app", "退出", show=False),
    ]

    def __init__(
        self,
        *,
        audit_path: Path = AUDIT_PATH,
        task_dir: Path = TASK_DIR,
        log_dir: Path = LOG_DIR,
        project_root: Path = PROJECT_ROOT,
        hub_file: Path | None = None,
        initial_tab: str = "logs",
        pid_file: str | None = None,
        refresh_interval: float = 2.0,
        audit_limit: int = 100,
        use_watchfiles: bool = True,
        connect_log_hub: bool = True,
    ) -> None:
        super().__init__()
        self._audit_path = audit_path
        self._task_dir = task_dir
        self._log_dir = log_dir
        self._project_root = project_root
        self._hub_file = hub_file or (log_dir / "tray" / ".log_hub.json")
        self._initial_tab = _TAB_ALIASES.get(initial_tab, "tab-logs")
        self._pid_file = pid_file
        self._refresh_interval = max(0.5, float(refresh_interval))
        self._audit_limit = max(20, int(audit_limit))
        self._use_watchfiles = use_watchfiles
        self._connect_log_hub = connect_log_hub

        self._watcher = inspect_cli._FileChangeWatcher(
            audit_path=audit_path,
            task_dir=task_dir,
        )
        self._log_client = _LogHubStreamClient(self._hub_file)
        self._live_lines: collections.deque[str] = collections.deque(maxlen=_MAX_LIVE_LOG_LINES)
        self._loaded_offline_fallback = False

        self._paused = False
        self._only_error = False
        self._wrap_lines = True  # 默认自动换行（按 w 切换不换行并支持水平滚动）
        self._keyword = ""
        self._layout_override: str | None = None  # None=自动(>=140左右), "side", "stack"
        self._last_refresh = 0.0
        self._updated_str = "-"

        self._audit_items: list[dict[str, Any]] = []
        self._audit_error_total: int = 0
        self._task_items: list[dict[str, Any]] = []
        self._selected_audit_idx: int = -1
        self._selected_task_idx: int = -1

        # 渲染签名缓存：数据未变时跳过重建，避免周期刷新打断用户滚动浏览
        self._selected_log_idx: int = -1
        self._last_logs_table_sig: Any = None
        self._last_log_detail_sig: Any = None
        self._last_log_detail_key: Any = None
        self._last_audit_table_sig: Any = None
        self._last_tasks_table_sig: Any = None
        self._last_audit_detail_sig: Any = None
        self._last_audit_detail_rec_key: Any = None
        self._last_task_detail_sig: Any = None
        self._last_task_detail_id: Any = None
        self._last_overview_left_sig: Any = None
        self._last_overview_right_sig: Any = None
        self._last_tab_labels: dict[str, str] = {}
        self._brand_initialized: bool = False
        self._last_pill_sig: Any = None
        self._last_footer_sig: Any = None

    def compose(self) -> ComposeResult:
        with Horizontal(id="topbar"):
            yield Static("", id="brand")
            yield Static("", id="top-spacer")
            yield _ClickableErrorPill("", id="error-pill", classes="hidden")
            yield Static("", id="status-pill")
        with _DashboardTabs(initial=self._initial_tab, id="main-tabs"):
            with TabPane("实时日志", id="tab-logs"):
                yield _SelectableRichLog(
                    id="live-log-view",
                    classes="framed-panel",
                    min_width=1,
                    wrap=True,
                    highlight=False,
                    markup=False,
                    auto_scroll=True,
                )
            with TabPane("审计记录", id="tab-audit"):
                with Container(id="audit-split", classes="split-container"):
                    yield DataTable(
                        id="audit-table",
                        classes="framed-panel split-master",
                        cursor_type="row",
                        zebra_stripes=True,
                    )
                    yield _SelectableRichLog(
                        id="audit-detail-log",
                        classes="framed-panel split-detail",
                        min_width=1,
                        wrap=True,
                        highlight=False,
                        markup=False,
                        auto_scroll=False,
                    )
            with TabPane("后台任务", id="tab-tasks"):
                with Container(id="tasks-split", classes="split-container"):
                    yield DataTable(
                        id="tasks-table",
                        classes="framed-panel split-master",
                        cursor_type="row",
                        zebra_stripes=True,
                    )
                    yield _SelectableRichLog(
                        id="task-detail-log",
                        classes="framed-panel split-detail",
                        min_width=1,
                        wrap=True,
                        highlight=False,
                        markup=False,
                        auto_scroll=False,
                    )
            with TabPane("服务概览", id="tab-overview"):
                with Vertical(id="overview-root"):
                    with Horizontal(id="overview-kpi-row"):
                        yield Static("", id="kpi-service", classes="kpi-card")
                        yield Static("", id="kpi-tasks", classes="kpi-card")
                        yield Static("", id="kpi-audit", classes="kpi-card")
                        yield Static("", id="kpi-disk", classes="kpi-card kpi-last")
                    with Horizontal(id="overview-grid"):
                        with Vertical(id="overview-left"):
                            yield _NonSelectableRichLog(
                                id="overview-status-log",
                                classes="framed-panel",
                                min_width=1,
                                wrap=True,
                                highlight=False,
                                markup=False,
                                auto_scroll=False,
                            )
                            with Horizontal(id="overview-actions"):
                                yield Button("重启服务", id="btn-srv-restart", variant="primary", compact=True)
                                yield Button("停止服务", id="btn-srv-stop", variant="warning", compact=True)
                                yield Button("启动服务", id="btn-srv-start", variant="success", compact=True)
                                yield Button("刷新", id="btn-srv-refresh", variant="default", compact=True)
                        with Vertical(id="overview-right"):
                            yield _NonSelectableRichLog(
                                id="overview-env-log",
                                classes="framed-panel",
                                min_width=1,
                                wrap=True,
                                highlight=False,
                                markup=False,
                                auto_scroll=False,
                            )
        yield Static("", id="footer-bar")

    def on_mount(self) -> None:
        self.theme = "tokyo-night"
        inspect_cli._set_console_title()
        inspect_cli._write_pid_file(self._pid_file)

        live_view = self.query_one("#live-log-view", RichLog)
        live_view.border_title = "实时日志"
        live_view.border_subtitle = "连接中..."

        audit_table = self.query_one("#audit-table", DataTable)
        audit_table.border_title = "工具调用审计"
        audit_table.add_column("#", width=3)
        audit_table.add_column("时间", width=8)
        audit_table.add_column("工具", width=18)
        audit_table.add_column("结果", width=10)
        audit_table.add_column("耗时", width=7)
        audit_table.add_column("核心参数摘要")

        audit_detail = self.query_one("#audit-detail-log", RichLog)
        audit_detail.border_title = "审计详情"

        tasks_table = self.query_one("#tasks-table", DataTable)
        tasks_table.border_title = "后台任务列表"
        tasks_table.add_column("#", width=3)
        tasks_table.add_column("时间", width=8)
        tasks_table.add_column("任务 ID", width=15)
        tasks_table.add_column("状态", width=9)
        tasks_table.add_column("PID", width=6)
        tasks_table.add_column("端口", width=6)
        tasks_table.add_column("日志", width=7)
        tasks_table.add_column("耗时", width=6)
        tasks_table.add_column("命令摘要")

        task_detail = self.query_one("#task-detail-log", RichLog)
        task_detail.border_title = "任务详情"

        self.query_one("#kpi-service", Static).border_title = "MCP 服务"
        self.query_one("#kpi-tasks", Static).border_title = "后台任务"
        self.query_one("#kpi-audit", Static).border_title = "审计统计"
        self.query_one("#kpi-disk", Static).border_title = "数据占用"
        self.query_one("#overview-status-log", RichLog).border_title = "服务与连接状态"
        self.query_one("#overview-env-log", RichLog).border_title = "工作区目录与磁盘占用"
        self.query_one("#overview-actions", Horizontal).border_title = "服务控制"

        self._apply_split_layout()
        self._sync_filter_bar_visibility()

        if self._use_watchfiles:
            self._watcher.start()
        if self._connect_log_hub:
            self._log_client.start()

        if not self._hub_file.is_file():
            self._load_offline_server_log_tail()

        self.reload_data()
        self._apply_selection_policy()
        self._focus_active_widget()
        self.set_interval(0.15, self._tick_refresh)

    def get_default_screen(self) -> Screen[Any]:
        return _InspectScreen(id="_default")

    def _apply_selection_policy(self) -> None:
        """白名单策略：仅允许实时日志、审计详情、任务详情面板选中文本，其余所有区域一律禁止选中。"""
        for widget in self.query("*"):
            if isinstance(widget, Screen):
                continue
            if (getattr(widget, "id", None) or "") not in _SELECTABLE_LOG_IDS:
                widget.ALLOW_SELECT = False

    def on_unmount(self) -> None:
        self._closing = True
        self._log_client.stop()
        self._watcher.stop()
        inspect_cli._cleanup_pid_file(self._pid_file)

    def on_resize(self, _event: Resize) -> None:
        self._apply_split_layout()
        self._repopulate_tables_for_width()
        self._render_audit_detail(force=True)
        self._render_task_detail(force=True)
        self._render_overview(force=True)
        self._update_top_chrome()

    # ---------------------------------------------------------------- 响应式分屏与宽度计算
    @property
    def effective_split_mode(self) -> str:
        if self._layout_override in {"side", "stack"}:
            return self._layout_override
        return "side" if self.size.width >= _WIDE_SPLIT_MIN_WIDTH else "stack"

    def _apply_split_layout(self) -> bool:
        use_side = self.effective_split_mode == "side"
        changed = False
        for cid in ("#audit-split", "#tasks-split"):
            try:
                container = self.query_one(cid, Container)
            except Exception:
                continue
            had_side = container.has_class("split-side")
            if use_side != had_side:
                container.set_class(use_side, "split-side")
                changed = True
        return changed

    def _summary_col_limit(self, *, table: DataTable | None = None, fixed_width: int = 52) -> int:
        if table is not None and len(table.ordered_columns) > 1:
            used_cols = sum(col.get_render_width(table) for col in table.ordered_columns[:-1])
            pad_last = 2 * table.cell_padding
            avail = int(getattr(table.scrollable_content_region, "width", 0) or 0)
            if avail <= 0:
                total_w = max(80, self.size.width - 4)
                avail = (int(total_w * 0.60) - 3) if self.effective_split_mode == "side" else (total_w - 3)
            # 预留 1 列纵向滚动条宽度，防止行数超出时触发 1 列横向溢出
            return max(8, avail - used_cols - pad_last - 1)
        total_w = max(80, self.size.width - 4)
        master_w = int(total_w * 0.60) - 4 if self.effective_split_mode == "side" else total_w - 4
        return max(8, master_w - fixed_width)

    def _richlog_inner_width(self, log: RichLog, *, fallback: int) -> int:
        # 优先使用实际内容区宽度（预留 1 列纵向滚动条空间，防止内容变长后触发 1 列横向滚动条）
        scr_w = int(getattr(log.scrollable_content_region, "width", 0) or 0)
        cs_w = int(getattr(log.content_size, "width", 0) or 0)
        if scr_w >= 16:
            return max(16, min(scr_w, cs_w - 1) if cs_w >= 16 else scr_w - 1)
        if cs_w >= 16:
            return max(16, cs_w - 1)
        return max(24, fallback - 6)

    def _write_rich_text(self, log: RichLog, text: Text, *, pane_w: int, scroll_end: bool | None = None) -> None:
        if self._wrap_lines:
            text.no_wrap = False
            text.overflow = "fold"
            log.write(text, width=pane_w, expand=False, shrink=True, scroll_end=scroll_end)
        else:
            text.no_wrap = True
            text.overflow = "ignore"
            log.write(text, expand=False, shrink=False, scroll_end=scroll_end)

    def _write_kv_rows(
        self,
        log: RichLog,
        rows: list[tuple[str, str | Text]],
        *,
        key_width: int,
        pane_w: int,
    ) -> None:
        if self._wrap_lines:
            log.write(_build_kv_grid(rows, key_width=key_width, wrap=True), width=pane_w, expand=True)
        else:
            for line in _build_kv_lines(rows, key_width=key_width):
                self._write_rich_text(log, line, pane_w=pane_w)

    def _apply_wrap_mode(self) -> None:
        for log_id in (
            "#live-log-view",
            "#audit-detail-log",
            "#task-detail-log",
            "#overview-status-log",
            "#overview-env-log",
        ):
            try:
                self.query_one(log_id, RichLog).wrap = self._wrap_lines
            except Exception:
                pass

    def _repopulate_tables_for_width(self) -> None:
        prev_audit_sig = None
        if 0 <= self._selected_audit_idx < len(self._audit_items):
            rec = self._audit_items[self._selected_audit_idx]
            prev_audit_sig = (rec.get("ts"), rec.get("request_id"), rec.get("tool"))
        prev_task_id = None
        if 0 <= self._selected_task_idx < len(self._task_items):
            prev_task_id = self._task_items[self._selected_task_idx].get("task_id")
        self._populate_audit_table(prev_audit_sig, force=True)
        self._populate_tasks_table(prev_task_id, force=True)

    def _sync_filter_bar_visibility(self, *, force_show: bool = False) -> None:
        tab = self._active_tab_id()
        bar = self.query_one("#filter-bar", Horizontal)
        inp = self.query_one("#filter-input", Input)
        if tab == "tab-overview":
            show = False
        else:
            show = force_show or (self.focused is inp) or bool(self._keyword)
        bar.set_class(not show, "hidden")
        if not show and not self._keyword and inp.value:
            inp.value = ""
        placeholders = {
            "tab-logs": "过滤实时日志关键字... (Enter 应用 · Esc 收起)",
            "tab-audit": "过滤工具名 / 参数 / req_id... (Enter 应用 · Esc 收起)",
            "tab-tasks": "过滤任务 ID / 命令 / 端口 / 状态... (Enter 应用 · Esc 收起)",
        }
        if tab in placeholders:
            inp.placeholder = placeholders[tab]

    # ---------------------------------------------------------------- 实时日志流
    def _load_offline_server_log_tail(self) -> None:
        if self._loaded_offline_fallback:
            return
        self._loaded_offline_fallback = True
        latest, lines = _read_server_log_tail(self._log_dir, max_lines=120)
        if latest and lines:
            self._live_lines.append(
                f"\x1b[90m── 托盘未连接，已加载最近服务端日志尾部：{latest.name} ({len(lines)} 行) ──\x1b[0m"
            )
            self._live_lines.extend(lines)
            self._rerender_live_log()

    def _is_live_log_at_bottom(self, view: RichLog) -> bool:
        return view.max_scroll_y <= 0 or view.is_vertical_scroll_end

    def _update_live_log_chrome(self) -> None:
        if getattr(self, "_closing", False) or not self.is_mounted:
            return
        try:
            view = self.query_one("#live-log-view", RichLog)
        except Exception:
            return
        view.border_title = "实时日志"
        parts = [f"{len(self._live_lines)} 行"]
        if self._only_error:
            parts.append("仅异常")
        if self._keyword:
            parts.append(f"过滤:{rich_escape(self._keyword)}")
        if self._paused:
            parts.append("已暂停")
        view.border_subtitle = " · ".join(parts)

    def _rerender_live_log(self, *, preserve_scroll: bool = False) -> None:
        view = self.query_one("#live-log-view", RichLog)
        saved_y = float(view.scroll_y) if preserve_scroll else 0.0
        was_bottom = self._is_live_log_at_bottom(view)
        view.clear()
        view.wrap = self._wrap_lines
        follow = (not self._paused) and (was_bottom if preserve_scroll else True)
        view.auto_scroll = follow
        pane_w = self._richlog_inner_width(view, fallback=max(40, self.size.width - 10))
        for line in self._live_lines:
            if _line_matches_filter(line, keyword=self._keyword, only_error=self._only_error):
                self._write_rich_text(view, Text.from_ansi(line), pane_w=pane_w, scroll_end=follow)
        if preserve_scroll and not follow:
            view.scroll_to(y=saved_y, animate=False, immediate=True)
        self._update_live_log_chrome()

    def _drain_live_logs(self) -> None:
        if getattr(self, "_closing", False) or not self.is_mounted:
            return
        incoming = self._log_client.drain(max_items=200)
        if not incoming:
            self._update_live_log_chrome()
            return
        try:
            view = self.query_one("#live-log-view", RichLog)
        except Exception:
            return
        reset_idx = -1
        for idx, line in enumerate(incoming):
            if line == _LOGHUB_RESET_SENTINEL:
                reset_idx = idx
        if reset_idx >= 0:
            self._live_lines.clear()
            self._loaded_offline_fallback = False
            view.clear()
            incoming = incoming[reset_idx + 1 :]
        # 智能吸附底部：用户手动上滚回看历史日志或正在选中文本时，不再强行拉回底部
        has_selection = view in getattr(self.screen, "selections", {})
        should_follow = (not self._paused) and (not has_selection) and (
            reset_idx >= 0 or self._is_live_log_at_bottom(view)
        )
        view.auto_scroll = should_follow
        pane_w = self._richlog_inner_width(view, fallback=max(40, self.size.width - 10))
        for line in incoming:
            self._live_lines.append(line)
            if _line_matches_filter(line, keyword=self._keyword, only_error=self._only_error):
                self._write_rich_text(view, Text.from_ansi(line), pane_w=pane_w, scroll_end=should_follow)
        self._update_live_log_chrome()
        self._update_top_chrome()

    # ---------------------------------------------------------------- 顶部与底部状态栏
    def _active_tab_id(self) -> str:
        try:
            return self.query_one("#main-tabs", TabbedContent).active or "tab-logs"
        except Exception:
            return "tab-logs"

    def _update_top_chrome(self) -> None:
        if getattr(self, "_closing", False) or not self.is_mounted:
            return
        try:
            tabs = self.query_one("#main-tabs", TabbedContent)
        except Exception:
            return
        running_cnt = sum(1 for t in self._task_items if t.get("status") == "running")
        tab = tabs.active or "tab-logs"

        # 左侧品牌标识（精简为品牌名，仅初始化渲染一次）
        if not self._brand_initialized:
            brand = Text()
            brand.append("◆ ", style="bold #7aa2f7")
            brand.append("gemini-win-mcp", style="bold #c0caf5")
            try:
                self.query_one("#brand", Static).update(brand)
                self._brand_initialized = True
            except Exception:
                return

        # 右侧状态区：仅在状态变化时刷新，避免 0.15s 定时器空转重绘
        pill_sig = (tab, self._audit_error_total, self._only_error, running_cnt, self._paused)
        if pill_sig != self._last_pill_sig:
            error_text = Text()
            show_error_pill = False
            if tab == "tab-audit":
                show_error_pill = True
                if self._only_error:
                    error_text.append(
                        f" ✓ {self._audit_error_total} 异常 ",
                        style="bold #1a1b26 on #f7768e",
                    )
                elif self._audit_error_total > 0:
                    error_text.append(
                        f" {self._audit_error_total} 异常 ",
                        style="bold #ffffff on #c53b53",
                    )
                else:
                    error_text.append(" 0 异常 ", style="#9ece6a on #202436")
            elif tab == "tab-logs" and self._only_error:
                show_error_pill = True
                error_text.append(" ✓ 仅异常 ", style="bold #1a1b26 on #f7768e")

            pill = Text()
            if tab == "tab-tasks" and running_cnt > 0:
                pill.append(f" ● {running_cnt} 运行 ", style="#9ece6a on #202436")
                pill.append(" ")

            if self._paused:
                pill.append(" PAUSED ", style="bold #1a1b26 on #e0af68")
                pill.append(" ")
            try:
                error_pill = self.query_one("#error-pill", _ClickableErrorPill)
                error_pill.set_class(not show_error_pill, "hidden")
                error_pill.update(error_text)
                error_pill.tooltip = (
                    "点击退出异常筛选" if self._only_error else "点击筛选异常行"
                ) if show_error_pill else None
                self.query_one("#status-pill", Static).update(pill)
                self._last_pill_sig = pill_sig
            except Exception:
                return

        # Tab 标签仅在文本变化时赋值，防止周期刷新反复重启 Tabs 动画
        desired_labels = {
            "tab-logs": f"1 实时日志 ({len(self._live_lines)})",
            "tab-audit": f"2 审计记录 ({len(self._audit_items)})",
            "tab-tasks": f"3 后台任务 ({running_cnt}/{len(self._task_items)})",
            "tab-overview": "4 服务概览",
        }
        for tid, label in desired_labels.items():
            if self._last_tab_labels.get(tid) != label:
                try:
                    tabs.get_tab(tid).label = label
                    self._last_tab_labels[tid] = label
                except Exception:
                    pass

        self._sync_filter_bar_visibility()
        self._update_footer()

    def _update_footer(self) -> None:
        if getattr(self, "_closing", False) or not self.is_mounted:
            return
        tab = self._active_tab_id()
        footer_sig = (tab, self._paused, self._only_error, self._wrap_lines)
        if footer_sig == self._last_footer_sig:
            return
        pause_label = "恢复" if self._paused else "暂停"
        err_label = "看全部" if self._only_error else "仅异常"
        wrap_label = "不换行" if self._wrap_lines else "换行"
        if tab == "tab-logs":
            pairs = [
                ("1-4", "切页"),
                ("/", "过滤"),
                ("e", err_label),
                ("w", wrap_label),
                ("x", "清屏"),
                ("c", "复制"),
                ("o", "日志"),
                ("Space", pause_label),
                ("q", "退出"),
            ]
        elif tab == "tab-audit":
            pairs = [
                ("1-4", "切页"),
                ("↑↓", "选行"),
                ("/", "过滤"),
                ("e", err_label),
                ("v", "分屏"),
                ("w", wrap_label),
                ("c", "复制"),
                ("o", "原文"),
                ("Space", pause_label),
                ("q", "退出"),
            ]
        elif tab == "tab-tasks":
            pairs = [
                ("1-4", "切页"),
                ("↑↓", "选行"),
                ("/", "过滤"),
                ("v", "分屏"),
                ("w", wrap_label),
                ("k", "强杀"),
                ("c", "复制"),
                ("o", "日志"),
                ("Space", pause_label),
                ("q", "退出"),
            ]
        else:
            pairs = [
                ("1-4", "切页"),
                ("w", wrap_label),
                ("r", "刷新"),
                ("c", "状态"),
                ("o", "目录"),
                ("Space", pause_label),
                ("q", "退出"),
            ]
        try:
            self.query_one("#footer-bar", Static).update(_format_footer_keys(pairs))
            self._last_footer_sig = footer_sig
        except Exception:
            pass

    # ---------------------------------------------------------------- 数据加载与渲染
    def reload_data(self, *, force: bool = False, reset_scroll: bool = False) -> None:
        fetch_n = max(self._audit_limit * 4, 300) if (self._only_error or self._keyword) else self._audit_limit
        raw_audit = audit.tail_audit(limit=fetch_n, path=self._audit_path)
        self._audit_error_total = sum(1 for r in raw_audit[: self._audit_limit] if _is_audit_error(r))
        filtered_audit = inspect_cli.filter_audit_records(
            raw_audit,
            only_error=self._only_error,
            keyword=self._keyword or None,
        )[: self._audit_limit]
        # 列表时间最新的行放最上面
        new_audit = list(filtered_audit)

        raw_tasks = tasks.load_tasks_snapshot(task_dir=self._task_dir, include_ports=True)
        filtered_tasks = _filter_tasks(raw_tasks, self._keyword)
        # 后台列表按创建时间倒序（最新创建时间放最上面）
        new_tasks = sorted(
            filtered_tasks,
            key=lambda item: (
                float(
                    item.get("created_at")
                    if item.get("created_at") is not None
                    else item.get("started_at") or 0.0
                ),
                str(item.get("task_id") or ""),
            ),
            reverse=True,
        )

        prev_audit_sig = None
        if 0 <= self._selected_audit_idx < len(self._audit_items):
            prev_rec = self._audit_items[self._selected_audit_idx]
            prev_audit_sig = (prev_rec.get("ts"), prev_rec.get("request_id"), prev_rec.get("tool"))

        prev_task_id = None
        if 0 <= self._selected_task_idx < len(self._task_items):
            prev_task_id = self._task_items[self._selected_task_idx].get("task_id")

        self._audit_items = new_audit
        self._task_items = new_tasks
        self._updated_str = inspect_cli._format_cn_time(datetime.now(timezone.utc), "%H:%M:%S")
        self._last_refresh = time.monotonic()

        self._populate_audit_table(prev_audit_sig, force=force, reset_scroll=reset_scroll)
        self._populate_tasks_table(prev_task_id, force=force, reset_scroll=reset_scroll)
        self._render_audit_detail(force=force)
        self._render_task_detail(force=force)
        self._render_overview(force=force)
        self._update_top_chrome()

    def _populate_audit_table(
        self,
        prev_sig: tuple[Any, Any, Any] | None,
        *,
        force: bool = False,
        reset_scroll: bool = False,
    ) -> None:
        table = self.query_one("#audit-table", DataTable)
        if not table.columns:
            return
        # 5 个固定列含单元格内边距：(3+2)+(8+2)+(18+2)+(10+2)+(7+2)=56，再加摘要列 2 格内边距 = 58
        summary_max = self._summary_col_limit(table=table, fixed_width=58)
        row_sigs = tuple(
            (
                rec.get("ts"),
                rec.get("request_id"),
                rec.get("tool") or rec.get("event"),
                rec.get("decision"),
                rec.get("error_code"),
                rec.get("duration_ms"),
            )
            for rec in self._audit_items
        )
        table_sig = (summary_max, self._only_error, row_sigs)
        if not force and not reset_scroll and table_sig == self._last_audit_table_sig:
            return

        saved_scroll_y = 0.0 if reset_scroll else float(table.scroll_y)
        prev_selected_idx = self._selected_audit_idx
        target_row = 0
        prev_sig_found = False

        with table.prevent(DataTable.RowHighlighted):
            table.clear(columns=False)
            for idx, rec in enumerate(self._audit_items):
                dur = rec.get("duration_ms")
                dur_str = inspect_cli._format_duration_ms(dur)
                dur_style = "bold #e0af68" if isinstance(dur, (int, float)) and dur > 1000 else "#9aa5ce"
                tool_name = inspect_cli._truncate_text(str(rec.get("tool") or rec.get("event") or "-"), 18)
                summary = inspect_cli._truncate_text(inspect_cli._audit_args_summary(rec), summary_max)
                table.add_row(
                    Text(str(idx + 1), style="#565f89"),
                    Text(inspect_cli._format_audit_time(rec.get("ts")), style="#9aa5ce"),
                    Text(tool_name, style="#c0caf5"),
                    _compact_decision_cell(rec, max_len=10),
                    Text(dur_str, style=dur_style),
                    Text(summary, style="#a9b1d6"),
                    key=_audit_row_key(rec, idx),
                )
                if (
                    not prev_sig_found
                    and prev_sig is not None
                    and (rec.get("ts"), rec.get("request_id"), rec.get("tool")) == prev_sig
                ):
                    target_row = idx
                    prev_sig_found = True

            table.border_subtitle = f"{len(self._audit_items)} 条" + (" · 仅异常" if self._only_error else "")
            if self._audit_items:
                self._selected_audit_idx = min(target_row, len(self._audit_items) - 1)
                table.move_cursor(row=self._selected_audit_idx, animate=False, scroll=False)
            else:
                self._selected_audit_idx = -1

        restore_y = saved_scroll_y
        if not reset_scroll and saved_scroll_y > 0 and prev_sig_found and prev_selected_idx >= 0:
            delta = target_row - prev_selected_idx
            if delta != 0:
                restore_y = max(0.0, saved_scroll_y + delta)
        elif not reset_scroll and prev_selected_idx < 0 and self._audit_items:
            restore_y = 0.0
        table.scroll_to(y=restore_y, animate=False, immediate=True)
        # Textual DataTable.watch_cursor_coordinate 会在 _require_update_dimensions 时
        # 排队 call_after_refresh(_scroll_cursor_into_view)，在队列尾部补一次恢复兜底
        table.call_after_refresh(
            lambda r=self._selected_audit_idx, y=restore_y, is_new_tail=(reset_scroll or prev_sig is None or not prev_sig_found): (
                table.scroll_to(y=0.0, animate=False, immediate=True)
                if (is_new_tail and r >= 0)
                else table.scroll_to(y=y, animate=False, immediate=True)
            )
        )
        self._last_audit_table_sig = table_sig

    def _populate_tasks_table(
        self,
        prev_task_id: Any,
        *,
        force: bool = False,
        reset_scroll: bool = False,
    ) -> None:
        table = self.query_one("#tasks-table", DataTable)
        if not table.columns:
            return
        # 8 个固定列含单元格内边距：(3+2)+(8+2)+(15+2)+(9+2)+(6+2)+(6+2)+(7+2)+(6+2)=76，再加摘要列 2 格内边距 = 78
        cmd_max = self._summary_col_limit(table=table, fixed_width=78)
        row_sigs = tuple(
            (
                item.get("task_id"),
                item.get("status"),
                item.get("pid"),
                item.get("port"),
                item.get("created_at"),
                item.get("log_size_bytes"),
                inspect_cli._format_duration_ms(item.get("duration_ms")),
                item.get("command"),
            )
            for item in self._task_items
        )
        table_sig = (cmd_max, row_sigs)
        if not force and not reset_scroll and table_sig == self._last_tasks_table_sig:
            return

        saved_scroll_y = 0.0 if reset_scroll else float(table.scroll_y)
        prev_selected_idx = self._selected_task_idx
        target_row = 0
        prev_id_found = False
        running_cnt = 0
        with table.prevent(DataTable.RowHighlighted):
            table.clear(columns=False)
            for idx, item in enumerate(self._task_items):
                status = str(item.get("status") or "unknown")
                if status == "running":
                    running_cnt += 1
                pid = str(item["pid"]) if item.get("pid") else "-"
                port = _compact_port_cell(item.get("port"), max_len=6)
                created_val = item.get("created_at") if item.get("created_at") is not None else item.get("started_at")
                created_str = inspect_cli._format_cn_time(created_val, "%H:%M:%S", "-")
                size_str = inspect_cli._format_bytes(item.get("log_size_bytes"))
                dur_str = inspect_cli._format_duration_ms(item.get("duration_ms"))
                cmd = inspect_cli._truncate_text(str(item.get("command") or ""), cmd_max)
                task_id = inspect_cli._truncate_text(str(item.get("task_id") or "-"), 15)
                table.add_row(
                    Text(str(idx + 1), style="#565f89"),
                    Text(created_str, style="#a9b1d6"),
                    Text(task_id, style="#7dcfff"),
                    _task_status_cell(status),
                    Text(pid, style="#9aa5ce"),
                    Text(port, style="#73daca" if port != "-" else "#565f89"),
                    Text(size_str, style="#9aa5ce"),
                    Text(dur_str, style="#9aa5ce"),
                    Text(cmd, style="#c0caf5"),
                    key=f"{item.get('task_id') or '-'}|{idx}",
                )
                if not prev_id_found and prev_task_id is not None and item.get("task_id") == prev_task_id:
                    target_row = idx
                    prev_id_found = True

            table.border_subtitle = f"运行中 {running_cnt} / 共 {len(self._task_items)}"
            if self._task_items:
                self._selected_task_idx = min(target_row, len(self._task_items) - 1)
                table.move_cursor(row=self._selected_task_idx, animate=False, scroll=False)
            else:
                self._selected_task_idx = -1

        restore_y = saved_scroll_y
        if not reset_scroll and saved_scroll_y > 0 and prev_id_found and prev_selected_idx >= 0:
            delta = target_row - prev_selected_idx
            if delta != 0:
                restore_y = max(0.0, saved_scroll_y + delta)
        elif not reset_scroll and prev_selected_idx < 0 and self._task_items:
            restore_y = 0.0
        table.scroll_to(y=restore_y, animate=False, immediate=True)
        table.call_after_refresh(
            lambda r=self._selected_task_idx, y=restore_y, is_new_tail=(reset_scroll or prev_task_id is None or not prev_id_found): (
                table.scroll_to(y=0.0, animate=False, immediate=True)
                if (is_new_tail and r >= 0)
                else table.scroll_to(y=y, animate=False, immediate=True)
            )
        )
        self._last_tasks_table_sig = table_sig

    def _render_audit_detail(self, *, force: bool = False) -> None:
        log = self.query_one("#audit-detail-log", RichLog)
        if not (0 <= self._selected_audit_idx < len(self._audit_items)):
            sig: Any = ("empty",)
            if not force and sig == self._last_audit_detail_sig:
                return
            log.clear()
            log.border_title = "审计详情"
            log.border_subtitle = "暂无选中记录"
            log.write(Text("暂无匹配的审计记录。", style="dim"))
            self._last_audit_detail_sig = sig
            self._last_audit_detail_rec_key = None
            return
        rec = self._audit_items[self._selected_audit_idx]
        tool = str(rec.get("tool") or rec.get("event") or "-")
        req_id = str(rec.get("request_id") or "-")
        decision = str(rec.get("decision") or "-")
        dur_str = inspect_cli._format_duration_ms(rec.get("duration_ms"))
        ts_str = inspect_cli._format_audit_time(rec.get("ts"))

        fallback_w = int((self.size.width - 8) * (0.40 if self.effective_split_mode == "side" else 0.96))
        pane_w = self._richlog_inner_width(log, fallback=fallback_w)

        srv_stat: Any = None
        if rec.get("request_id"):
            latest_srv = _latest_server_log_file(self._log_dir)
            if latest_srv is not None:
                try:
                    st = latest_srv.stat()
                    srv_stat = (latest_srv.name, st.st_mtime_ns, st.st_size)
                except OSError:
                    srv_stat = latest_srv.name

        rec_key = (rec.get("ts"), rec.get("request_id"), tool)
        detail_sig = (rec_key, decision, rec.get("error_code"), rec.get("duration_ms"), pane_w, self._wrap_lines, srv_stat)
        if not force and detail_sig == self._last_audit_detail_sig:
            return

        same_record = rec_key == self._last_audit_detail_rec_key
        saved_y = float(log.scroll_y) if same_record else 0.0
        log.clear()
        log.wrap = self._wrap_lines

        log.border_title = f"审计详情 · {rich_escape(tool)}"
        log.border_subtitle = f"{rich_escape(req_id)} · c 复制 · o 打开原文"

        # 顶部结构化摘要头（无需向下滚动即可一眼看清核心信息）
        badge_style = {
            "allow": "bold #1a1b26 on #9ece6a",
            "deny": "bold #ffffff on #f7768e",
            "error": "bold #ffffff on #f7768e",
        }.get(decision, "bold #1a1b26 on #e0af68")
        head = Text()
        head.append(f" {decision.upper()} ", style=badge_style)
        head.append(f"  {tool}", style="bold #c0caf5")
        if rec.get("error_code"):
            head.append(f"  code={rec['error_code']}", style="bold #e0af68")
        head.append(f"  ·  {dur_str}", style="#7dcfff")
        head.append(f"  ·  {ts_str}", style="#787c99")
        self._write_rich_text(log, head, pane_w=pane_w)

        summary = inspect_cli._audit_args_summary(rec)
        if summary and summary != "-":
            sum_line = Text()
            sum_line.append("参数  ", style="#7aa2f7")
            sum_line.append(summary, style="#a9b1d6")
            self._write_rich_text(log, sum_line, pane_w=pane_w)

        log.write(Rule(style="#3b4261"), width=pane_w, expand=True)

        formatted = json.dumps(rec, ensure_ascii=False, indent=2, default=str)
        self._write_rich_text(log, _highlight_json_text(formatted, wrap=self._wrap_lines), pane_w=pane_w)

        srv_file, srv_hits = _find_related_server_logs(
            str(rec.get("request_id") or ""),
            log_dir=self._log_dir,
        )
        if srv_hits:
            fname = Path(srv_file).name if srv_file else "server.log"
            log.write(Text(""))
            log.write(Rule(f"关联服务端日志 ({fname})", style="#9ece6a"), width=pane_w, expand=True)
            for hit in srv_hits:
                self._write_rich_text(log, Text(hit, style="#a9b1d6"), pane_w=pane_w)

        log.scroll_to(y=saved_y, animate=False, immediate=True)
        self._last_audit_detail_sig = detail_sig
        self._last_audit_detail_rec_key = rec_key

    def _render_task_detail(self, *, force: bool = False) -> None:
        log = self.query_one("#task-detail-log", RichLog)

        if not (0 <= self._selected_task_idx < len(self._task_items)):
            sig: Any = ("empty",)
            if not force and sig == self._last_task_detail_sig:
                return
            log.clear()
            log.border_title = "任务详情"
            log.border_subtitle = "暂无选中任务"
            log.write(Text("暂无后台任务。可通过 MCP 工具 background_task 启动后台任务。", style="dim"))
            self._last_task_detail_sig = sig
            self._last_task_detail_id = None
            return

        item = self._task_items[self._selected_task_idx]
        task_id = str(item.get("task_id") or "-")
        status = str(item.get("status") or "unknown")
        log_path = Path(str(item.get("log_path") or (self._task_dir / f"{task_id}.log")))

        fallback_w = int((self.size.width - 8) * (0.40 if self.effective_split_mode == "side" else 0.96))
        pane_w = self._richlog_inner_width(log, fallback=fallback_w)

        log_stat: Any = None
        if log_path.is_file():
            try:
                st = log_path.stat()
                log_stat = (st.st_mtime_ns, st.st_size)
            except OSError:
                log_stat = None

        dur_display = inspect_cli._format_duration_ms(item.get("duration_ms"))
        detail_sig = (
            task_id,
            status,
            item.get("pid"),
            item.get("port"),
            item.get("exit_code"),
            dur_display,
            item.get("cwd"),
            item.get("command"),
            str(log_path),
            log_stat,
            pane_w,
            self._wrap_lines,
        )
        if not force and detail_sig == self._last_task_detail_sig:
            return

        same_task = task_id == self._last_task_detail_id
        was_at_bottom = same_task and status == "running" and log.max_scroll_y > 0 and log.is_vertical_scroll_end
        saved_y = float(log.scroll_y) if same_task else 0.0
        log.clear()
        log.wrap = self._wrap_lines

        # 避免 [status] 被 Rich markup 吞掉，使用中点分隔并转义
        log.border_title = f"任务详情 · {rich_escape(task_id)} · {rich_escape(status)}"
        log.border_subtitle = f"{rich_escape(log_path.name)} · c 复制 · o 打开日志 · k 强杀"

        status_line = Text()
        status_line.append_text(_task_status_cell(status))
        status_line.append(f"   PID {item.get('pid') or '-'}", style="#9aa5ce")
        if item.get("port"):
            status_line.append(f"   端口 {item['port']}", style="#73daca")
        if item.get("exit_code") is not None:
            status_line.append(f"   exit={item['exit_code']}", style="#e0af68")

        created_val = item.get("created_at") if item.get("created_at") is not None else item.get("started_at")
        updated_val = item.get("updated_at") if item.get("updated_at") is not None else item.get("ended_at")
        created_cn = inspect_cli._format_cn_time(created_val, "%Y-%m-%d %H:%M:%S", "-")
        updated_cn = inspect_cli._format_cn_time(updated_val, "%Y-%m-%d %H:%M:%S", "-")
        self._write_kv_rows(
            log,
            [
                ("状态", status_line),
                (
                    "创建",
                    Text(f"{created_cn}   耗时 {dur_display}", style="#9aa5ce"),
                ),
                (
                    "更新",
                    Text(updated_cn, style="#a9b1d6"),
                ),
                ("目录", Text(str(item.get("cwd") or "-"), style="#a9b1d6")),
                (
                    "日志",
                    Text(
                        f"{log_path} ({inspect_cli._format_bytes(item.get('log_size_bytes'))})",
                        style="#787c99",
                    ),
                ),
                ("命令", Text(str(item.get("command") or "-"), style="bold #e0af68")),
            ],
            key_width=6,
            pane_w=pane_w,
        )
        log.write(Rule("任务输出日志（最新 24KB，已剥离 ANSI）", style="#3b4261"), width=pane_w, expand=True)

        if log_path.is_file():
            orig_dir = tasks.TASK_DIR
            tasks.TASK_DIR = self._task_dir
            try:
                tail_text, truncated = tasks.tail_log(task_id, max_chars=24000)
            finally:
                tasks.TASK_DIR = orig_dir
            if truncated:
                self._write_rich_text(log, Text("[... 前文已省略，按 o 打开完整日志文件 ...]", style="#e0af68"), pane_w=pane_w)
            if tail_text:
                self._write_rich_text(log, Text(tail_text, style="#c0caf5"), pane_w=pane_w)
            else:
                log.write(Text("(日志文件为空)", style="dim"))
        else:
            log.write(Text("(未找到对应日志文件)", style="dim"))

        if was_at_bottom:
            log.scroll_end(animate=False)
        else:
            log.scroll_to(y=saved_y, animate=False, immediate=True)
        self._last_task_detail_sig = detail_sig
        self._last_task_detail_id = task_id

    def _render_overview(self, *, force: bool = False) -> None:
        left_log = self.query_one("#overview-status-log", RichLog)
        right_log = self.query_one("#overview-env-log", RichLog)

        half_fallback = max(32, (self.size.width - 18) // 2)
        left_w = self._richlog_inner_width(left_log, fallback=half_fallback)
        right_w = self._richlog_inner_width(right_log, fallback=half_fallback)

        status = _read_tray_status(self._project_root, self._log_dir)
        bind_host, bind_port = tray_ops._read_bind_address(self._project_root)
        if status:
            bind_host = str(status.get("bind_host") or bind_host)
            bind_port = int(status.get("bind_port") or bind_port)
        port_up = tray_ops._is_port_listening(bind_host, bind_port, timeout=0.15)

        running_tasks = [t for t in self._task_items if t.get("status") == "running"]
        err_audit_cnt = sum(1 for r in self._audit_items if _is_audit_error(r))
        logs_cnt, logs_bytes = _dir_disk_stats(self._log_dir)
        audit_cnt, audit_bytes = _dir_disk_stats(self._audit_path.parent)
        tasks_cnt, tasks_bytes = _dir_disk_stats(self._task_dir)
        total_files = logs_cnt + audit_cnt + tasks_cnt
        total_bytes = logs_bytes + audit_bytes + tasks_bytes
        policy = _read_policy_summary(self._project_root)

        # 顶部 4 格 KPI 卡片
        srv_state = str(status.get("server_state") or "unknown") if status else "offline"
        kpi_srv = Text()
        if port_up:
            kpi_srv.append("● 运行中", style="bold #9ece6a")
        elif status:
            kpi_srv.append(f"○ {srv_state}", style="bold #e0af68")
        else:
            kpi_srv.append("○ 未连接托盘", style="bold #f7768e")
        kpi_srv.append(f"\n{bind_host}:{bind_port}", style="#787c99")
        self.query_one("#kpi-service", Static).update(kpi_srv)

        kpi_tasks = Text()
        kpi_tasks.append(f"{len(running_tasks)} 运行中", style="bold #9ece6a" if running_tasks else "bold #c0caf5")
        kpi_tasks.append(f"\n共 {len(self._task_items)} 条记录", style="#787c99")
        self.query_one("#kpi-tasks", Static).update(kpi_tasks)

        kpi_audit = Text()
        if err_audit_cnt:
            kpi_audit.append(f"{err_audit_cnt} 异常", style="bold #f7768e")
        else:
            kpi_audit.append("0 异常", style="bold #9ece6a")
        kpi_audit.append(f"\n近 {len(self._audit_items)} 条调用", style="#787c99")
        self.query_one("#kpi-audit", Static).update(kpi_audit)

        kpi_disk = Text()
        kpi_disk.append(inspect_cli._format_bytes(total_bytes), style="bold #7dcfff")
        kpi_disk.append(f"\n{total_files} 个数据文件", style="#787c99")
        self.query_one("#kpi-disk", Static).update(kpi_disk)

        # 左栏：服务与运行参数（签名未变则跳过重建，保留滚动位置）
        access_mode = policy.get("access_mode") or "-"
        access_style = "#e0af68" if access_mode == "unrestricted" else "#9ece6a"
        loghub_label = self._log_client.endpoint_label if self._connect_log_hub else "离线模式"
        uptime_str = "-"
        if status:
            uptime_ms = max(0, int((time.time() - float(status.get("started_at") or time.time())) * 1000))
            uptime_str = inspect_cli._format_duration_ms(uptime_ms)
        left_sig = (
            left_w,
            self._wrap_lines,
            bool(status),
            srv_state,
            port_up,
            bind_host,
            bind_port,
            status.get("server_pid") if status else None,
            status.get("tray_pid") if status else None,
            status.get("admin") if status else None,
            status.get("log_hub_port") if status else None,
            uptime_str,
            access_mode,
            loghub_label,
            self._log_client.connected,
        )
        if force or left_sig != self._last_overview_left_sig:
            saved_left_y = float(left_log.scroll_y)
            left_log.clear()
            left_log.wrap = self._wrap_lines
            if status:
                admin_flag = "是" if status.get("admin") else "否"
                left_log.border_subtitle = f"{rich_escape(srv_state)} · {'监听中' if port_up else '未监听'}"
                left_rows: list[tuple[str, str | Text]] = [
                    (
                        "服务状态",
                        Text(
                            f"{'● ' if port_up else '○ '}{srv_state}  ({'监听中' if port_up else '未监听'})",
                            style="bold #9ece6a" if port_up else "bold #e0af68",
                        ),
                    ),
                    (
                        "进程 PID",
                        Text(
                            f"Server {status.get('server_pid') or '-'}  ·  Tray {status.get('tray_pid') or '-'}",
                            style="#c0caf5",
                        ),
                    ),
                    ("运行时长", Text(uptime_str, style="#c0caf5")),
                    ("权限模式", Text(f"{access_mode}  (管理员: {admin_flag})", style=access_style)),
                    ("LogHub", Text(loghub_label, style="#73daca" if self._log_client.connected else "#787c99")),
                ]
            else:
                left_log.border_subtitle = "托盘未运行"
                left_rows = [
                    ("托盘状态", Text("未检测到运行中的托盘快照 (.tray_status.json)", style="#e0af68")),
                    ("配置地址", Text(f"{bind_host}:{bind_port}", style="#7dcfff")),
                    (
                        "端口连通",
                        Text("监听中" if port_up else "未监听", style="#9ece6a" if port_up else "#f7768e"),
                    ),
                    ("权限模式", Text(access_mode, style=access_style)),
                    ("日志流", Text(loghub_label, style="#787c99")),
                ]
            self._write_kv_rows(left_log, left_rows, key_width=9, pane_w=left_w)
            left_log.scroll_to(y=saved_left_y, animate=False, immediate=True)
            self._last_overview_left_sig = left_sig
        # 右栏：工作区白名单 + 磁盘占用可视化比例条（签名未变则跳过重建）
        roots = policy["roots"]
        right_sig = (
            right_w,
            self._wrap_lines,
            tuple(roots),
            logs_cnt,
            logs_bytes,
            audit_cnt,
            audit_bytes,
            tasks_cnt,
            tasks_bytes,
        )
        if force or right_sig != self._last_overview_right_sig:
            saved_right_y = float(right_log.scroll_y)
            right_log.clear()
            right_log.wrap = self._wrap_lines
            right_log.border_subtitle = f"{len(roots)} 个根目录 · 共 {inspect_cli._format_bytes(total_bytes)}"
            self._write_rich_text(right_log, Text("工作区白名单 (config/policy.yaml)", style="bold #7aa2f7"), pane_w=right_w)
            if roots:
                if self._wrap_lines:
                    root_grid = Table.grid(padding=(0, 1), expand=True)
                    root_grid.add_column(width=9, style="bold #73daca", no_wrap=True)
                    root_grid.add_column(width=2, style="#565f89", no_wrap=True)
                    root_grid.add_column(ratio=1, overflow="fold", style="#c0caf5")
                    for alias, rpath in roots:
                        root_grid.add_row(f"  {alias}", "→", rpath)
                    right_log.write(root_grid, width=right_w, expand=True)
                else:
                    for alias, rpath in roots:
                        rline = Text(no_wrap=True, overflow="ignore")
                        pad = max(1, 7 - cell_len(alias))
                        rline.append(f"  {alias}", style="bold #73daca")
                        rline.append(" " * pad)
                        rline.append("→  ", style="#565f89")
                        rline.append(rpath, style="#c0caf5")
                        self._write_rich_text(right_log, rline, pane_w=right_w)

            right_log.write(Text(""))

            right_log.write(Text(""))
            self._write_rich_text(right_log, Text("数据目录磁盘占用", style="bold #7aa2f7"), pane_w=right_w)
            bar_w = 14 if right_w >= 54 else 10
            disk_grid = Table.grid(padding=(0, 1), expand=True)
            disk_grid.add_column(width=10, style="#9aa5ce", no_wrap=True)
            disk_grid.add_column(width=bar_w, no_wrap=True)
            disk_grid.add_column(width=8, justify="right", style="#c0caf5", no_wrap=True)
            disk_grid.add_column(ratio=1, style="#565f89", no_wrap=True)
            for label, cnt, nbytes in (
                ("  运行日志", logs_cnt, logs_bytes),
                ("  审计日志", audit_cnt, audit_bytes),
                ("  任务日志", tasks_cnt, tasks_bytes),
            ):
                disk_grid.add_row(
                    label,
                    _disk_bar(nbytes, total_bytes, width=bar_w),
                    inspect_cli._format_bytes(nbytes),
                    f"{cnt} 文件",
                )
            right_log.write(disk_grid, width=right_w, expand=True)

            right_log.write(Text(""))
            self._write_kv_rows(
                right_log,
                [("项目目录", Text(str(self._project_root), style="#787c99"))],
                key_width=9,
                pane_w=right_w,
            )
            right_log.scroll_to(y=saved_right_y, animate=False, immediate=True)
            self._last_overview_right_sig = right_sig

    def _tick_refresh(self) -> None:
        if getattr(self, "_closing", False) or not self.is_mounted:
            return
        self._drain_live_logs()
        if self._paused:
            self._update_top_chrome()
            return
        file_changed = self._watcher.consume()
        now = time.monotonic()
        if file_changed or (now - self._last_refresh) >= self._refresh_interval:
            self.reload_data()
        else:
            self._update_top_chrome()

    # ---------------------------------------------------------------- 事件响应
    @on(Input.Changed, "#filter-input")
    def _on_filter_changed(self, event: Input.Changed) -> None:
        self._keyword = event.value.strip()
        self._rerender_live_log()
        self.reload_data(reset_scroll=True)

    @on(Input.Submitted, "#filter-input")
    def _on_filter_submitted(self) -> None:
        self._focus_active_widget()
        self._sync_filter_bar_visibility()

    @on(Input.Blurred, "#filter-input")
    def _on_filter_blurred(self) -> None:
        self._sync_filter_bar_visibility()

    def on_key(self, event: Any) -> None:
        if event.key == "escape" and self.focused is self.query_one("#filter-input", Input):
            self._focus_active_widget()
            self._sync_filter_bar_visibility()

    def _prune_disallowed_selections(self) -> None:
        try:
            screen = self.screen
        except Exception:
            return
        selections = getattr(screen, "selections", None)
        if not isinstance(selections, dict) or not selections:
            return
        disallowed = [
            widget
            for widget in selections
            if (getattr(widget, "id", None) or "") not in _SELECTABLE_LOG_IDS
        ]
        if disallowed:
            for widget in disallowed:
                selections.pop(widget, None)
            if not selections:
                screen.clear_selection()

    def on_mouse_down(self, event: MouseDown) -> None:
        if event.button == 3:
            event.stop()
            return
        self.call_after_refresh(self._prune_disallowed_selections)

    def on_mouse_move(self, _event: Any) -> None:
        try:
            has_sel = bool(getattr(self.screen, "selections", None))
        except Exception:
            has_sel = False
        if has_sel:
            self._prune_disallowed_selections()

    def on_mouse_up(self, event: MouseUp) -> None:
        self._prune_disallowed_selections()
        if event.button != 3:
            return
        event.stop()
        if isinstance(self.screen, _InspectScreen):
            self.screen._handle_right_click_copy(event)

    @on(TabbedContent.TabActivated, "#main-tabs")
    def _on_tab_activated(self) -> None:
        self.screen.clear_selection()
        tab = self._active_tab_id()
        if tab == "tab-audit":
            self._render_audit_detail()
            self.call_after_refresh(self._render_audit_detail)
        elif tab == "tab-tasks":
            self._render_task_detail()
            self.call_after_refresh(self._render_task_detail)
        elif tab == "tab-overview":
            self._render_overview()
            self.call_after_refresh(self._render_overview)
        self._update_top_chrome()

    @on(DataTable.RowHighlighted, "#audit-table")
    def _on_audit_highlighted(self, event: DataTable.RowHighlighted) -> None:
        self._selected_audit_idx = event.cursor_row
        self._render_audit_detail()

    @on(DataTable.RowHighlighted, "#tasks-table")
    def _on_task_highlighted(self, event: DataTable.RowHighlighted) -> None:
        self._selected_task_idx = event.cursor_row
        self._render_task_detail()

    def _send_server_control(self, cmd: str) -> None:
        ok, msg = tray_ops.send_hub_command(
            self._project_root,
            cmd,
            hub_file=self._hub_file,
        )
        self.notify(msg, severity="information" if ok else "error")
        self.reload_data()

    def _reset_overview_button_focus(self) -> None:
        if self._active_tab_id() == "tab-overview":
            self._focus_active_widget()

    @on(Button.Pressed, "#btn-srv-restart")
    def _on_btn_restart(self) -> None:
        self._send_server_control("restart")
        self._reset_overview_button_focus()

    @on(Button.Pressed, "#btn-srv-stop")
    def _on_btn_stop(self) -> None:
        self._send_server_control("stop")
        self._reset_overview_button_focus()

    @on(Button.Pressed, "#btn-srv-start")
    def _on_btn_start(self) -> None:
        self._send_server_control("start")
        self._reset_overview_button_focus()

    @on(Button.Pressed, "#btn-srv-refresh")
    def _on_btn_refresh(self) -> None:
        self.reload_data(force=True)
        self.notify("已刷新概览")
        self._reset_overview_button_focus()

    def _focus_active_widget(self) -> None:
        tab = self._active_tab_id()
        if tab == "tab-audit":
            self.query_one("#audit-table", DataTable).focus()
        elif tab == "tab-tasks":
            self.query_one("#tasks-table", DataTable).focus()
        elif tab == "tab-overview":
            self.query_one("#overview-status-log", RichLog).focus()
        else:
            self.query_one("#live-log-view", RichLog).focus()

    # ---------------------------------------------------------------- 快捷键动作
    def action_show_logs_tab(self) -> None:
        self.query_one("#main-tabs", TabbedContent).active = "tab-logs"
        self.query_one("#live-log-view", RichLog).focus()
        self._update_top_chrome()

    def action_show_audit_tab(self) -> None:
        self.query_one("#main-tabs", TabbedContent).active = "tab-audit"
        self.query_one("#audit-table", DataTable).focus()
        self._render_audit_detail()
        self._update_top_chrome()

    def action_show_tasks_tab(self) -> None:
        self.query_one("#main-tabs", TabbedContent).active = "tab-tasks"
        self.query_one("#tasks-table", DataTable).focus()
        self._render_task_detail()
        self._update_top_chrome()

    def action_show_overview_tab(self) -> None:
        self.query_one("#main-tabs", TabbedContent).active = "tab-overview"
        self._render_overview()
        self.query_one("#overview-status-log", RichLog).focus()
        self._update_top_chrome()

    def action_focus_filter(self) -> None:
        if self._active_tab_id() == "tab-overview":
            return
        self._sync_filter_bar_visibility(force_show=True)
        self.query_one("#filter-input", Input).focus()

    def action_toggle_split_layout(self) -> None:
        next_mode = "stack" if self.effective_split_mode == "side" else "side"
        self._layout_override = next_mode
        self._apply_split_layout()
        self._repopulate_tables_for_width()
        self._render_audit_detail(force=True)
        self._render_task_detail(force=True)
        self._update_top_chrome()
        self.notify("已切换为：左右主从分屏" if next_mode == "side" else "已切换为：上下主从分屏")

    def action_toggle_wrap(self) -> None:
        self._wrap_lines = not self._wrap_lines
        self._apply_wrap_mode()
        self._rerender_live_log(preserve_scroll=True)
        self._render_audit_detail(force=True)
        self._render_task_detail(force=True)
        self._render_overview(force=True)
        self._update_top_chrome()
        self.notify("已开启自动换行" if self._wrap_lines else "已关闭自动换行（支持左右水平滚动）")

    def action_toggle_only_error(self) -> None:
        self._only_error = not self._only_error
        self._rerender_live_log()
        self.reload_data(reset_scroll=True)
        self.notify("已切换为：仅看异常 (WARN/ERROR/DENY)" if self._only_error else "已切换为：显示全部")

    def action_toggle_pause(self) -> None:
        self._paused = not self._paused
        self.query_one("#live-log-view", RichLog).auto_scroll = not self._paused
        if not self._paused and self._watcher.consume():
            self.reload_data()
        else:
            self._update_live_log_chrome()
            self._update_top_chrome()
        self.notify("已暂停自动刷新与滚屏" if self._paused else "已恢复自动刷新与滚屏")

    def action_clear_live_logs(self) -> None:
        self._live_lines.clear()
        self.query_one("#live-log-view", RichLog).clear()
        self._update_live_log_chrome()
        self._update_top_chrome()
        self.notify("已清空实时日志缓冲")

    def action_manual_refresh(self) -> None:
        self.reload_data(force=True)
        self.notify("已刷新")

    def action_copy_detail(self) -> None:
        tab = self._active_tab_id()
        if tab == "tab-logs":
            filtered = [
                strip_ansi(line)
                for line in self._live_lines
                if _line_matches_filter(line, keyword=self._keyword, only_error=self._only_error)
            ]
            if not filtered:
                self.notify("当前没有可复制的日志", severity="warning")
                return
            ok, msg = inspect_cli._copy_to_clipboard("\n".join(filtered[-200:]))
            self.notify(f"{msg}（最近 {min(len(filtered), 200)} 行）" if ok else msg, severity="information" if ok else "error")
            return

        if tab == "tab-tasks":
            if not (0 <= self._selected_task_idx < len(self._task_items)):
                self.notify("暂无可复制的任务", severity="warning")
                return
            payload = json.dumps(
                self._task_items[self._selected_task_idx],
                ensure_ascii=False,
                indent=2,
                default=str,
            )
            ok, msg = inspect_cli._copy_to_clipboard(payload)
            self.notify(msg, severity="information" if ok else "error")
            return

        if tab == "tab-audit":
            if not (0 <= self._selected_audit_idx < len(self._audit_items)):
                self.notify("暂无可复制的审计记录", severity="warning")
                return
            payload = json.dumps(
                self._audit_items[self._selected_audit_idx],
                ensure_ascii=False,
                indent=2,
                default=str,
            )
            ok, msg = inspect_cli._copy_to_clipboard(payload)
            self.notify(msg, severity="information" if ok else "error")
            return

        status = _read_tray_status(self._project_root, self._log_dir) or {}
        ok, msg = inspect_cli._copy_to_clipboard(json.dumps(status, ensure_ascii=False, indent=2))
        self.notify(msg, severity="information" if ok else "error")

    def action_open_source(self) -> None:
        tab = self._active_tab_id()
        if tab == "tab-logs":
            latest = _latest_server_log_file(self._log_dir)
            target = latest if latest is not None else self._log_dir
            ok, msg = _open_path_in_os(target)
            self.notify(msg, severity="information" if ok else "warning")
            return

        if tab == "tab-tasks":
            if 0 <= self._selected_task_idx < len(self._task_items):
                item = self._task_items[self._selected_task_idx]
                log_path = Path(str(item.get("log_path") or (self._task_dir / f"{item.get('task_id')}.log")))
                target = log_path if log_path.is_file() else self._task_dir
            else:
                target = self._task_dir
            ok, msg = _open_path_in_os(target)
            self.notify(msg, severity="information" if ok else "warning")
            return

        if tab == "tab-overview":
            ok, msg = _open_path_in_os(self._log_dir)
            self.notify(msg, severity="information" if ok else "warning")
            return

        target = self._audit_path if self._audit_path.is_file() else self._audit_path.parent
        ok, msg = _open_path_in_os(target)
        self.notify(msg, severity="information" if ok else "warning")

    def action_kill_selected_task(self) -> None:
        if self._active_tab_id() != "tab-tasks":
            self.action_show_tasks_tab()
        if not (0 <= self._selected_task_idx < len(self._task_items)):
            self.notify("请先在「后台任务」中选中一个运行中的任务", severity="warning")
            return
        item = self._task_items[self._selected_task_idx]
        if item.get("status") != "running":
            self.notify(f"任务 {item.get('task_id')} 当前状态为 {item.get('status')}，无需强杀", severity="warning")
            return

        def _after_confirm(confirmed: bool | None) -> None:
            if not confirmed:
                self.notify("已取消强杀")
                return
            ok, msg = inspect_cli._kill_task_by_record(item, task_dir=self._task_dir)
            self.reload_data()
            self.notify(msg, severity="information" if ok else "error")

        self.push_screen(KillConfirmScreen(item), _after_confirm)

    def action_quit_app(self) -> None:
        self.exit(0)


def run_tui(
    *,
    audit_path: Path = AUDIT_PATH,
    task_dir: Path = TASK_DIR,
    log_dir: Path = LOG_DIR,
    project_root: Path = PROJECT_ROOT,
    hub_file: Path | None = None,
    initial_tab: str = "logs",
    pid_file: str | None = None,
    refresh_interval: float = 2.0,
    audit_limit: int = 100,
    use_watchfiles: bool = True,
    connect_log_hub: bool = True,
) -> int:
    app = InspectApp(
        audit_path=audit_path,
        task_dir=task_dir,
        log_dir=log_dir,
        project_root=project_root,
        hub_file=hub_file,
        initial_tab=initial_tab,
        pid_file=pid_file,
        refresh_interval=refresh_interval,
        audit_limit=audit_limit,
        use_watchfiles=use_watchfiles,
        connect_log_hub=connect_log_hub,
    )
    rc = app.run()
    return int(rc) if isinstance(rc, int) else 0
