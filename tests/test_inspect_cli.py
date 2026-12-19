"""runtime 参数摘要脱敏 + inspect_cli 子命令与交互组件单元测试。"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path

import pytest
from rich.console import Console

from win_mcp import runtime
from win_mcp.guards.command_guard import CommandBlockedError
from win_mcp.guards.path_guard import PathGuardError
from win_mcp.ops import audit, inspect_cli, tasks


def test_summarize_tool_args_extracts_redacts_and_truncates():
    # 文件类单路径与多路径
    assert (
        runtime._summarize_tool_args("read_file", {"path": "dev:src/win_mcp/main.py", "max_lines": 200})
        == "path=dev:src/win_mcp/main.py"
    )
    batch_summary = runtime._summarize_tool_args(
        "read_file", {"paths": ["dev:a.py", "dev:b.py", "dev:c.py"]}
    )
    assert batch_summary == "paths=[3]dev:a.py"

    # manage_path 包含 operation + path + destination
    mv_summary = runtime._summarize_tool_args(
        "manage_path",
        {"operation": "move", "path": "dev:old.txt", "destination": "dev:new.txt"},
    )
    assert "operation=move" in mv_summary
    assert "path=dev:old.txt" in mv_summary
    assert "destination=dev:new.txt" in mv_summary

    # 搜索类 & Git 类
    assert (
        runtime._summarize_tool_args("search_content", {"query": "TOOL OK", "path": "dev:src"})
        == "query=TOOL OK path=dev:src"
    )
    assert (
        runtime._summarize_tool_args("git_inspect", {"action": "status", "path": "dev:repo"})
        == "action=status path=dev:repo"
    )

    # 命令类：脱敏密钥、单行化、截断
    cmd_summary = runtime._summarize_tool_args(
        "execute_command",
        {
            "command": "curl -H 'Authorization: Bearer secret_jwt_token_123456'\n" + ("x" * 160),
            "cwd": "dev:repo",
        },
        max_len=100,
    )
    assert "secret_jwt_token_123456" not in cmd_summary
    assert "Bearer ***" in cmd_summary
    assert "\n" not in cmd_summary
    assert len(cmd_summary) <= 100
    assert cmd_summary.endswith("…")

    # 敏感键与正文键在兜底路径中均脱敏
    secret_summary = runtime._summarize_tool_args(
        "custom_tool",
        {"api_key": "top_secret_val", "content": "very long body"},
    )
    assert "top_secret_val" not in secret_summary
    assert "very long body" not in secret_summary
    assert "api_key=<redacted>" in secret_summary


def test_audited_logs_include_summarized_args_across_outcomes(workspace, caplog, monkeypatch):
    monkeypatch.setattr(audit, "write_audit", lambda *a, **kw: None)

    @runtime.audited()
    def read_file(path: str) -> str:
        if path == "deny_path":
            raise PathGuardError("OUT_OF_ROOT", "blocked")
        if path == "deny_cmd":
            raise CommandBlockedError("rm -rf /", "rm -rf")
        if path == "recoverable":
            raise runtime.ToolError("NOT_FOUND", "missing file")
        if path == "boom":
            raise RuntimeError("unexpected boom")
        return runtime.ok_out(path=path)

    with caplog.at_level(logging.INFO, logger="win_mcp.tools"):
        read_file(path="dev:notes.md")
        read_file(path="recoverable")
        with pytest.raises(Exception):
            read_file(path="deny_path")
        with pytest.raises(Exception):
            read_file(path="deny_cmd")
        with pytest.raises(Exception):
            read_file(path="boom")

    msgs = [r.getMessage() for r in caplog.records if r.name == "win_mcp.tools"]
    assert any('TOOL OK: tool=read_file' in m and 'args="path=dev:notes.md"' in m for m in msgs)
    assert any('TOOL RECOVERABLE: tool=read_file' in m and 'args="path=recoverable"' in m for m in msgs)
    assert any('TOOL DENY: tool=read_file' in m and 'args="path=deny_path"' in m for m in msgs)
    assert any('TOOL DENY: tool=read_file' in m and 'args="path=deny_cmd"' in m for m in msgs)
    assert any('TOOL ERROR: tool=read_file' in m and 'args="path=boom"' in m for m in msgs)


def test_inspect_cli_audit_subcommand_filters_and_req_detail(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "120")
    audit_file = tmp_path / "audit.jsonl"
    audit.write_audit(
        "tool_call",
        tool="read_file",
        decision="allow",
        duration_ms=12.5,
        request_id="req_allow_1",
        args={"path": "dev:README.md"},
        path=audit_file,
    )
    audit.write_audit(
        "tool_call",
        tool="execute_command",
        decision="deny",
        error_code="-32302",
        duration_ms=5.1,
        request_id="req_deny_2",
        args={"command": "Remove-Item -Recurse C:\\"},
        extra={"reason": "blocked"},
        path=audit_file,
    )
    audit.write_audit(
        "tool_call",
        tool="write_file",
        decision="error",
        error_code="-32400",
        duration_ms=1500.0,
        request_id="req_err_3",
        args={"path": "dev:out.txt", "content": "secret body"},
        path=audit_file,
    )

    # 1) --only-error --json 仅返回 deny/error
    rc = inspect_cli.main(
        ["--audit-path", str(audit_file), "audit", "-n", "10", "--only-error", "--json"]
    )
    assert rc == 0
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert [r["request_id"] for r in parsed] == ["req_err_3", "req_deny_2"]

    # 2) --req 精确查单条 JSON 详情
    rc_req = inspect_cli.main(
        ["--audit-path", str(audit_file), "audit", "--req", "req_deny_2", "--json"]
    )
    assert rc_req == 0
    detail = json.loads(capsys.readouterr().out)
    assert detail["tool"] == "execute_command"
    assert detail["decision"] == "deny"

    # 3) 不存在的 --req 返回非 0
    rc_miss = inspect_cli.main(
        ["--audit-path", str(audit_file), "audit", "--req", "req_missing"]
    )
    assert rc_miss == 1
    capsys.readouterr()

    # 4) 默认表格输出包含核心参数摘要
    rc_tbl = inspect_cli.main(["--audit-path", str(audit_file), "audit", "-n", "5"])
    assert rc_tbl == 0
    tbl_out = capsys.readouterr().out
    assert "read_file" in tbl_out
    assert "dev:README.md" in tbl_out


def test_inspect_cli_tasks_list_log_and_kill(tmp_path, monkeypatch, capsys):
    log_path = tmp_path / "task_demo_1.log"
    log_path.write_text("\x1b[32mhello task log\x1b[0m\nline2\n", encoding="utf-8")

    state_payload = {
        "version": 1,
        "updated_at": "2026-12-08T00:00:00Z",
        "tasks": [
            {
                "task_id": "task_demo_1",
                "command": "python -m http.server 8000",
                "cwd": str(tmp_path),
                "pid": 43210,
                "started_at": time.time() - 5,
                "started_at_iso": "2026-12-08T00:00:00Z",
                "ended_at": None,
                "status": "running",
                "exit_code": None,
                "killed_tree": False,
                "log_path": str(log_path),
            }
        ],
    }
    (tmp_path / "state.json").write_text(json.dumps(state_payload), encoding="utf-8")

    monkeypatch.setattr(tasks, "_proc_status", lambda pid: 0 if pid == 43210 else None)
    monkeypatch.setattr(tasks, "task_ports", lambda recs: {"task_demo_1": "127.0.0.1:8000"})

    # 1) tasks --json 输出校正后的任务列表与端口
    rc = inspect_cli.main(["--task-dir", str(tmp_path), "tasks", "--json"])
    assert rc == 0
    items = json.loads(capsys.readouterr().out)
    assert len(items) == 1
    assert items[0]["task_id"] == "task_demo_1"
    assert items[0]["port"] == "127.0.0.1:8000"

    # 2) tasks log <id> 输出剥离 ANSI 的日志内容
    rc_log = inspect_cli.main(["--task-dir", str(tmp_path), "tasks", "log", "task_demo_1"])
    assert rc_log == 0
    log_out = capsys.readouterr().out
    assert "hello task log" in log_out
    assert "\x1b[" not in log_out

    # 3) tasks kill <id> -y 调用 _kill_process_tree 并更新 state.json
    killed_pids: list[int] = []
    monkeypatch.setattr(tasks, "_kill_process_tree", lambda pid: killed_pids.append(pid) or True)
    rc_kill = inspect_cli.main(["--task-dir", str(tmp_path), "tasks", "kill", "task_demo_1", "-y"])
    assert rc_kill == 0
    assert killed_pids == [43210]
    capsys.readouterr()

    updated = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    assert updated["tasks"][0]["status"] == "killed"
    assert updated["tasks"][0]["killed_tree"] is True


def test_inspect_cli_pid_file_and_dashboard_render(tmp_path):
    pid_file = tmp_path / ".inspect_viewer.pid"
    inspect_cli._write_pid_file(str(pid_file))
    assert pid_file.read_text(encoding="utf-8").strip() == str(os.getpid())
    inspect_cli._cleanup_pid_file(str(pid_file))
    assert not pid_file.exists()

    # 渲染空面板与有数据面板不抛异常
    console = Console(record=True, width=120)
    group, displayed = inspect_cli._render_dashboard(
        [],
        [],
        filter_label="全部",
        paused=False,
        status_msg="",
        updated_str="12:00:00",
    )
    assert displayed == []
    console.print(group)
    rendered = console.export_text()
    assert "暂无后台任务" in rendered
    assert "暂无匹配的审计记录" in rendered

    # watch_active=True 时状态栏显示 watchfiles 实时监听
    console_w = Console(record=True, width=120)
    group_w, _ = inspect_cli._render_dashboard(
        [],
        [],
        filter_label="全部",
        paused=False,
        status_msg="",
        updated_str="12:00:00",
        watch_active=True,
    )
    console_w.print(group_w)
    assert "watchfiles 实时监听" in console_w.export_text()

    parsed_no_watch = inspect_cli.build_parser().parse_args(["--no-watch"])
    assert parsed_no_watch.no_watch is True


def test_file_change_watcher_detects_audit_and_state_updates(tmp_path):
    audit_dir = tmp_path / "audit"
    task_dir = tmp_path / "tasks"
    audit_dir.mkdir()
    task_dir.mkdir()
    audit_file = audit_dir / "audit.jsonl"
    state_file = task_dir / "state.json"

    watcher = inspect_cli._FileChangeWatcher(
        audit_path=audit_file,
        task_dir=task_dir,
        debounce_ms=60,
    )
    assert watcher._matches_target(None, str(audit_file)) is True
    assert watcher._matches_target(None, str(state_file)) is True
    assert watcher._matches_target(None, str(audit_dir / "unrelated.txt")) is False

    started = watcher.start()
    assert started is True
    assert watcher.active is True
    try:
        # 写入 audit.jsonl 应触发变更事件
        time.sleep(0.1)
        audit_file.write_text('{"event":"tool_call"}\n', encoding="utf-8")
        deadline = time.monotonic() + 3.0
        detected_audit = False
        while time.monotonic() < deadline:
            if watcher.consume():
                detected_audit = True
                break
            time.sleep(0.05)
        assert detected_audit is True

        # 写入 state.json 应再次触发变更事件
        state_file.write_text('{"version":1,"tasks":[]}', encoding="utf-8")
        deadline = time.monotonic() + 3.0
        detected_state = False
        while time.monotonic() < deadline:
            if watcher.consume():
                detected_state = True
                break
            time.sleep(0.05)
        assert detected_state is True
    finally:
        watcher.stop()
        assert watcher.active is False


def test_textual_tui_master_detail_filter_related_logs_and_kill_modal(tmp_path, monkeypatch):
    import asyncio
    from textual.geometry import Offset
    from textual.selection import Selection
    from textual.widgets import Button, DataTable, Input, RichLog, Static, TabbedContent
    from win_mcp.ops import inspect_tui, tray as tray_mod

    # 准备测试审计、服务端日志、托盘状态与任务快照
    audit_file = tmp_path / "audit" / "audit.jsonl"
    task_dir = tmp_path / "tasks"
    log_dir = tmp_path / "logs"
    (log_dir / "server").mkdir(parents=True, exist_ok=True)
    (log_dir / "tray").mkdir(parents=True, exist_ok=True)
    (tmp_path / "config").mkdir(parents=True, exist_ok=True)
    task_dir.mkdir(parents=True, exist_ok=True)

    (tmp_path / "config" / "policy.yaml").write_text(
        "roots:\n  - alias: dev\n    path: C:/demo/dev\n",
        encoding="utf-8",
    )

    audit.write_audit(
        "tool_call",
        tool="read_file",
        decision="allow",
        duration_ms=8.5,
        request_id="req_tui_ok",
        args={"path": "dev:src/win_mcp/runtime.py"},
        path=audit_file,
    )
    audit.write_audit(
        "tool_call",
        tool="execute_command",
        decision="deny",
        error_code="-32302",
        duration_ms=4.2,
        request_id="req_tui_deny",
        args={"command": "Remove-Item -Recurse C:\\"},
        extra={"reason": "blocked_by_guard"},
        path=audit_file,
    )
    (log_dir / "server" / "server-2026-12-11.log").write_text(
        "2026-12-11 11:00:00.000 | WARN | TOOL DENY: tool=execute_command req=req_tui_deny guard=DANGEROUS_COMMAND\n"
        "2026-12-11 11:00:01.000 | INFO | TOOL OK: tool=read_file req=req_tui_ok\n",
        encoding="utf-8",
    )

    task_log = task_dir / "task_tui_1.log"
    task_log.write_text("\x1b[32mSERVER_STARTED_PORT_8080\x1b[0m\nready\n", encoding="utf-8")
    state_file = task_dir / "state.json"
    state_file.write_text(
        json.dumps(
            {
                "version": 1,
                "updated_at": "2026-12-11T00:00:00Z",
                "tasks": [
                    {
                        "task_id": "task_tui_1",
                        "command": "python -m http.server 8080 --directory C:\\very\\long\\path\\demo",
                        "cwd": str(tmp_path),
                        "pid": 62001,
                        "started_at": time.time() - 5,
                        "started_at_iso": "2026-12-11T00:00:00Z",
                        "ended_at": None,
                        "status": "running",
                        "exit_code": None,
                        "killed_tree": False,
                        "log_path": str(task_log),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    # 启动真实 LogHub 验证 Tab 1 实时日志流与 Tab 4 重启服务控制指令
    hub_cmds: list[str] = []
    hub = tray_mod.LogHub(
        max_lines=50,
        on_command=lambda cmd: (hub_cmds.append(cmd), (True, f"triggered:{cmd}"))[1],
    )
    hub.start()
    hub.publish(b"\x1b[32mINFO\x1b[0m server ready\r\n")
    hub.publish(b"\x1b[31mERROR\x1b[0m something failed\r\n")
    hub_file = log_dir / "tray" / ".log_hub.json"
    hub_file.write_text(
        json.dumps({"host": "127.0.0.1", "port": hub.port, "token": hub.token, "pid": os.getpid()}),
        encoding="utf-8",
    )
    (log_dir / "tray" / ".tray_status.json").write_text(
        json.dumps(
            {
                "tray_pid": os.getpid(),
                "admin": False,
                "server_state": "running",
                "server_pid": 98765,
                "bind_host": "127.0.0.1",
                "bind_port": 54319,
                "log_hub_port": hub.port,
                "started_at": time.time() - 30,
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(tasks, "_proc_status", lambda pid: 0 if pid == 62001 else None)
    monkeypatch.setattr(tasks, "task_ports", lambda recs: {"task_tui_1": "127.0.0.1:8080"})

    copied: list[str] = []
    opened: list[Path] = []
    killed: list[int] = []
    monkeypatch.setattr(inspect_cli, "_copy_to_clipboard", lambda text: (copied.append(text), (True, "ok"))[1])
    monkeypatch.setattr(inspect_tui, "_open_path_in_os", lambda path: (opened.append(path), (True, "ok"))[1])
    monkeypatch.setattr(tasks, "_kill_process_tree", lambda pid: (killed.append(pid), True)[1])

    def _log_plain_text(app: inspect_tui.InspectApp, widget_id: str) -> str:
        log = app.query_one(widget_id, RichLog)
        return "\n".join(strip.text for strip in log.lines)

    async def _run_scenario() -> None:
        app = inspect_tui.InspectApp(
            audit_path=audit_file,
            task_dir=task_dir,
            log_dir=log_dir,
            project_root=tmp_path,
            hub_file=hub_file,
            initial_tab="logs",
            use_watchfiles=False,
            connect_log_hub=True,
        )
        async with app.run_test(size=(120, 36)) as pilot:
            # 1) Tab 1 实时日志直连 LogHub 收到彩色日志行
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                await pilot.pause(0.1)
                if "something failed" in _log_plain_text(app, "#live-log-view"):
                    break
            live_text = _log_plain_text(app, "#live-log-view")
            assert "server ready" in live_text
            assert "something failed" in live_text

            # 按 e 仅看异常：过滤掉普通 INFO，保留 ERROR
            await pilot.press("e")
            await pilot.pause()
            err_live_text = _log_plain_text(app, "#live-log-view")
            assert "something failed" in err_live_text
            assert "server ready" not in err_live_text
            await pilot.press("e")
            await pilot.pause()

            # 2) 按 2 切到审计 Tab：主从联动展示完整 JSON 与关联服务端日志
            await pilot.press("2")
            await pilot.pause()
            assert app.query_one("#main-tabs", TabbedContent).active == "tab-audit"
            audit_table = app.query_one("#audit-table", DataTable)
            assert audit_table.row_count == 2
            detail_text = _log_plain_text(app, "#audit-detail-log")
            assert "req_tui_deny" in detail_text
            assert "blocked_by_guard" in detail_text
            assert "关联服务端日志" in detail_text
            assert "guard=DANGEROUS_COMMAND" in detail_text

            # 按 c 复制完整 JSON，按 o 打开 audit.jsonl
            await pilot.press("c")
            await pilot.press("o")
            assert len(copied) == 1 and "req_tui_deny" in copied[0]
            assert opened[-1] == audit_file

            # 按 / 聚焦搜索框输入关键字实时过滤，Esc 回到列表
            await pilot.press("slash")
            filter_input = app.query_one("#filter-input", Input)
            filter_input.value = "runtime.py"
            await pilot.pause()
            assert audit_table.row_count == 1
            assert "req_tui_ok" in _log_plain_text(app, "#audit-detail-log")
            filter_input.value = ""
            await pilot.press("escape")
            await pilot.pause()

            # 3) 按 3 切到后台任务 Tab，下方展开完整命令 + 剥离 ANSI 后的任务日志
            await pilot.press("3")
            await pilot.pause()
            assert app.query_one("#main-tabs", TabbedContent).active == "tab-tasks"
            task_detail = _log_plain_text(app, "#task-detail-log")
            assert "python -m http.server 8080 --directory" in task_detail
            assert "SERVER_STARTED_PORT_8080" in task_detail
            assert "\x1b[" not in task_detail

            # 在任务 Tab 按 o 打开 task_tui_1.log
            await pilot.press("o")
            assert opened[-1] == task_log

            # 按 k 弹出模态二次确认框，按 y 确认强杀并更新 state.json
            await pilot.press("k")
            await pilot.pause()
            await pilot.press("y")
            await pilot.pause()
            assert killed == [62001]
            saved = json.loads(state_file.read_text(encoding="utf-8"))
            assert saved["tasks"][0]["status"] == "killed"
            assert "task_tui_1" in str(app.query_one("#task-detail-log", RichLog).border_title)

            # 4) 按 4 切到服务概览 Tab，验证双栏卡片（托盘状态 + 白名单目录）与重启按钮触发 LogHub 命令
            await pilot.press("4")
            await pilot.pause()
            assert app.query_one("#main-tabs", TabbedContent).active == "tab-overview"
            assert "C:/demo/dev" in _log_plain_text(app, "#overview-env-log")
            app.query_one("#btn-srv-restart", Button).press()
            await pilot.pause()
            assert hub_cmds == ["restart"]

    try:
        asyncio.run(_run_scenario())
    finally:
        hub.close()


def test_tui_read_policy_summary_supports_workspace_roots_and_legacy_roots(tmp_path):
    from win_mcp.ops import inspect_tui

    # 文件不存在时返回空结构
    empty = inspect_tui._read_policy_summary(tmp_path)
    assert empty["roots"] == []
    assert empty["access_mode"] is None

    # 标准 config/policy.yaml 使用 workspace_roots 与 self_directory_access
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    policy_file = cfg_dir / "policy.yaml"
    policy_file.write_text(
        "self_directory_access: unrestricted\n"
        "workspace_roots:\n"
        "  - alias: dev\n"
        "    path: 'C:\\Users\\demo\\dev'\n"
        "  - alias: notes\n"
        "    path: 'D:\\notes'\n",
        encoding="utf-8",
    )
    summary = inspect_tui._read_policy_summary(tmp_path)
    assert summary["access_mode"] == "unrestricted"
    assert summary["roots"] == [
        ("dev", "C:\\Users\\demo\\dev"),
        ("notes", "D:\\notes"),
    ]
    assert inspect_tui._read_policy_roots(tmp_path) == summary["roots"]

    # 兼容旧键名 roots
    policy_file.write_text(
        "self_directory_access: data_only\n"
        "roots:\n"
        "  - alias: legacy\n"
        "    path: 'E:\\legacy'\n",
        encoding="utf-8",
    )
    legacy = inspect_tui._read_policy_summary(tmp_path)
    assert legacy["access_mode"] == "data_only"
    assert legacy["roots"] == [("legacy", "E:\\legacy")]


def test_tui_responsive_split_toggle_and_overview_buttons_visibility(tmp_path):
    import asyncio
    from textual.containers import Container, Horizontal
    from textual.widgets import Button, DataTable, RichLog, Static
    from win_mcp.ops import inspect_tui

    audit_file = tmp_path / "audit" / "audit.jsonl"
    task_dir = tmp_path / "tasks"
    log_dir = tmp_path / "logs"
    (log_dir / "server").mkdir(parents=True, exist_ok=True)
    (log_dir / "tray").mkdir(parents=True, exist_ok=True)
    (tmp_path / "config").mkdir(parents=True, exist_ok=True)
    task_dir.mkdir(parents=True, exist_ok=True)

    (tmp_path / "config" / "policy.yaml").write_text(
        "self_directory_access: data_only\n"
        "workspace_roots:\n"
        "  - alias: dev\n"
        "    path: 'C:\\Users\\demo\\workspace'\n"
        "  - alias: scripts\n"
        "    path: 'D:\\demo\\scripts'\n",
        encoding="utf-8",
    )
    audit.write_audit(
        "tool_call",
        tool="read_file",
        decision="allow",
        duration_ms=3.2,
        request_id="req_layout_1",
        args={"path": "dev:src/win_mcp/ops/inspect_tui.py"},
        path=audit_file,
    )

    def _log_plain_text(app: inspect_tui.InspectApp, widget_id: str) -> str:
        log = app.query_one(widget_id, RichLog)
        return "\n".join(strip.text for strip in log.lines)

    async def _verify_wide_and_narrow() -> None:
        # 1) 宽屏 (156x28)：默认左右主从分屏，v 键切换上下/左右，零多余横向滚动条，概览按钮完整可见
        wide_app = inspect_tui.InspectApp(
            audit_path=audit_file,
            task_dir=task_dir,
            log_dir=log_dir,
            project_root=tmp_path,
            initial_tab="audit",
            use_watchfiles=False,
            connect_log_hub=False,
        )
        async with wide_app.run_test(size=(156, 28)) as pilot:
            await pilot.pause(0.1)
            audit_split = wide_app.query_one("#audit-split", Container)
            tasks_split = wide_app.query_one("#tasks-split", Container)
            master = wide_app.query_one("#audit-table", DataTable)
            detail = wide_app.query_one("#audit-detail-log", RichLog)

            assert wide_app.effective_split_mode == "side"
            assert audit_split.has_class("split-side")
            assert tasks_split.has_class("split-side")
            assert detail.region.x > master.region.x
            assert master.max_scroll_x == 0
            assert wide_app._wrap_lines is True
            assert detail.max_scroll_x == 0

            # 按 v 切到上下分屏
            await pilot.press("v")
            await pilot.pause(0.1)
            assert wide_app.effective_split_mode == "stack"
            assert not audit_split.has_class("split-side")
            assert detail.region.y > master.region.y

            # 再按 v 切回左右分屏
            await pilot.press("v")
            await pilot.pause(0.1)
            assert wide_app.effective_split_mode == "side"
            assert audit_split.has_class("split-side")
            assert detail.region.x > master.region.x

            # 切到概览页：过滤条自动隐藏、workspace_roots 与权限模式可见、KPI 卡片与 4 个控制按钮完整落在父容器内
            await pilot.press("4")
            await pilot.pause(0.1)
            filter_bar = wide_app.query_one("#filter-bar", Horizontal)
            assert filter_bar.has_class("hidden")
            assert filter_bar.region.height == 0

            env_text = _log_plain_text(wide_app, "#overview-env-log")
            status_text = _log_plain_text(wide_app, "#overview-status-log")
            assert "C:\\Users\\demo\\workspace" in env_text
            assert "D:\\demo\\scripts" in env_text
            assert "data_only" in status_text
            assert wide_app.query_one("#kpi-service", Static).region.height == 4
            assert wide_app.query_one("#overview-status-log", RichLog).max_scroll_x == 0
            assert wide_app.query_one("#overview-env-log", RichLog).max_scroll_x == 0

            # 按 w 切换不换行再切回自动换行
            await pilot.press("w")
            await pilot.pause(0.1)
            assert wide_app._wrap_lines is False
            await pilot.press("w")
            await pilot.pause(0.1)
            assert wide_app._wrap_lines is True

            actions = wide_app.query_one("#overview-actions", Horizontal)
            assert actions.region.height >= 3
            for btn_id in ("#btn-srv-restart", "#btn-srv-stop", "#btn-srv-start", "#btn-srv-refresh"):
                btn = wide_app.query_one(btn_id, Button)
                assert btn.visible is True
                assert btn.region.height >= 1
                assert btn.region.width >= 8
                assert btn.region.right <= actions.content_region.right
                assert btn.region.bottom <= actions.content_region.bottom

        # 2) 窄屏 (116x26)：默认上下分屏，v 键可切换左右，且概览页 4 个按钮依然全部不被裁切
        narrow_app = inspect_tui.InspectApp(
            audit_path=audit_file,
            task_dir=task_dir,
            log_dir=log_dir,
            project_root=tmp_path,
            initial_tab="audit",
            use_watchfiles=False,
            connect_log_hub=False,
        )
        async with narrow_app.run_test(size=(116, 26)) as pilot:
            await pilot.pause(0.1)
            assert narrow_app.effective_split_mode == "stack"
            assert not narrow_app.query_one("#audit-split", Container).has_class("split-side")

            await pilot.press("v")
            await pilot.pause(0.1)
            assert narrow_app.effective_split_mode == "side"
            assert narrow_app.query_one("#audit-split", Container).has_class("split-side")

            await pilot.press("4")
            await pilot.pause(0.1)
            actions = narrow_app.query_one("#overview-actions", Horizontal)
            for btn_id in ("#btn-srv-restart", "#btn-srv-stop", "#btn-srv-start", "#btn-srv-refresh"):
                btn = narrow_app.query_one(btn_id, Button)
                assert btn.visible is True
                assert btn.region.height >= 1
                assert btn.region.right <= actions.content_region.right
                assert btn.region.bottom <= actions.content_region.bottom

    asyncio.run(_verify_wide_and_narrow())


def test_tui_filter_bar_default_hidden_and_scroll_preserved_on_refresh(tmp_path, monkeypatch):
    import asyncio
    from textual.containers import Horizontal
    from textual.geometry import Offset
    from textual.selection import Selection
    from textual.widgets import DataTable, Input, RichLog
    from win_mcp.ops import inspect_tui

    audit_file = tmp_path / "audit" / "audit.jsonl"
    task_dir = tmp_path / "tasks"
    log_dir = tmp_path / "logs"
    (log_dir / "server").mkdir(parents=True, exist_ok=True)
    (log_dir / "tray").mkdir(parents=True, exist_ok=True)
    (tmp_path / "config").mkdir(parents=True, exist_ok=True)
    task_dir.mkdir(parents=True, exist_ok=True)

    # 写入 45 条审计记录（含 1 条超长参数的 deny 记录），验证常驻异常计数、去黑底、不换行水平滚动与滚动保持
    for i in range(45):
        audit.write_audit(
            "tool_call",
            tool="read_file",
            decision="deny" if i == 44 else "allow",
            error_code="OUT_OF_ROOT" if i == 44 else None,
            duration_ms=float(i + 1),
            request_id=f"req_scroll_{i:02d}",
            args={
                "path": f"dev:file_{i:02d}_" + ("segment_" * 14) + ".py",
                "extra_lines": {f"k{j}": f"value_{i}_{j}" for j in range(18)},
            },
            path=audit_file,
        )

    # 写入 25 个任务（其中最新任务有超长输出行），确保任务表和任务详情均可纵/横向滚动
    copied: list[str] = []
    inspect_cli._copy_to_clipboard = lambda text: (copied.append(text), (True, "ok"))[1]  # type: ignore[assignment]
    task_records = []
    for i in range(25):
        tid = f"task_scroll_{i:02d}"
        tlog = task_dir / f"{tid}.log"
        long_suffix = "X" * 110
        tlog.write_text(
            "\n".join(f"task {tid} line {ln} {long_suffix if ln == 0 else ''}" for ln in range(60)) + "\n",
            encoding="utf-8",
        )
        task_records.append(
            {
                "task_id": tid,
                "command": f"python worker.py --idx {i}",
                "cwd": str(tmp_path),
                "pid": 50000 + i,
                "started_at": time.time() - 100 - i,
                "started_at_iso": "2026-12-11T00:00:00Z",
                "ended_at": time.time() - 50 - i,
                "status": "exited",
                "exit_code": 0,
                "killed_tree": False,
                "log_path": str(tlog),
            }
        )
    (task_dir / "state.json").write_text(
        json.dumps({"version": 1, "updated_at": "2026-12-11T00:00:00Z", "tasks": task_records}),
        encoding="utf-8",
    )

    async def _run_checks() -> None:
        app = inspect_tui.InspectApp(
            audit_path=audit_file,
            task_dir=task_dir,
            log_dir=log_dir,
            project_root=tmp_path,
            initial_tab="logs",
            use_watchfiles=False,
            connect_log_hub=False,
        )
        async with app.run_test(size=(156, 26)) as pilot:
            await pilot.pause(0.1)

            # 1) 过滤栏默认隐藏；非审计页顶栏不展示审计异常计数，也不显示换行/分屏状态
            from textual.widgets import Static

            filter_bar = app.query_one("#filter-bar", Horizontal)
            filter_input = app.query_one("#filter-input", Input)
            assert filter_bar.has_class("hidden")
            error_pill = app.query_one("#error-pill", Static)
            assert error_pill.has_class("hidden")
            top_status_text = str(app.query_one("#status-pill", Static).render())
            assert "异常" not in top_status_text
            assert "换行:" not in top_status_text
            assert "实时监听" not in top_status_text
            assert "LogHub" not in top_status_text

            await pilot.press("slash")
            await pilot.pause(0.1)
            assert not filter_bar.has_class("hidden")
            filter_input.value = "file_05"
            await pilot.pause(0.05)
            filter_input.value = ""
            await pilot.press("escape")
            await pilot.pause(0.05)
            assert filter_bar.has_class("hidden")
            assert filter_bar.region.height == 0

            # 2) Tab 1 实时日志：用户手动上滚后，新日志到达不再强行拉回底部
            live_view = app.query_one("#live-log-view", RichLog)
            for idx in range(60):
                app._log_client._enqueue(f"INFO initial line {idx}")
            app._drain_live_logs()
            await pilot.pause(0.05)
            assert live_view.max_scroll_y > 10
            live_view.scroll_to(y=5, animate=False, immediate=True)
            await pilot.pause(0.05)
            assert live_view.scroll_y == 5
            app._log_client._enqueue("INFO incoming while scrolled up")
            app._drain_live_logs()
            await pilot.pause(0.05)
            # 3) Tab 2 审计表与审计详情：最新记录在最下（旧在上、新在下），JSON 无黑底、默认自动换行、w 切换不换行支持水平滚动、刷新保持滚动偏移
            await pilot.press("2")
            await pilot.pause(0.1)
            audit_table = app.query_one("#audit-table", DataTable)
            audit_detail = app.query_one("#audit-detail-log", RichLog)
            assert audit_table.max_scroll_x == 0
            assert audit_table.max_scroll_y > 15
            assert audit_detail.max_scroll_y > 5
            assert app._wrap_lines is True
            assert audit_detail.max_scroll_x == 0
            audit_error_pill_text = str(app.query_one("#error-pill", Static).render())
            audit_top_status = str(app.query_one("#status-pill", Static).render())
            assert not app.query_one("#error-pill", Static).has_class("hidden")
            assert "1 异常" in audit_error_pill_text
            assert "分屏:" not in audit_top_status
            assert "换行:" not in audit_top_status
            # 列表时间最新的行放最上面：第 0 行为最新记录，最后一行（索引 -1）为较旧记录
            assert "file_44_" in str(audit_table.get_row_at(0)[5])
            assert "file_00_" in str(audit_table.get_row_at(len(app._audit_items) - 1)[5])

            # JSON 高亮片段不应携带任何背景色（已彻底移除 Syntax 黑底）
            json_bgs = {
                str(seg.style.bgcolor)
                for strip in audit_detail.lines[3:]
                for seg in strip._segments
                if seg.style and seg.style.bgcolor is not None
            }
            assert json_bgs == set()

            # 按 w 关闭自动换行后支持水平滚动，再按 w 恢复默认自动换行
            await pilot.press("w")
            await pilot.pause(0.05)
            assert app._wrap_lines is False
            assert audit_detail.max_scroll_x > 0
            await pilot.press("w")
            await pilot.pause(0.05)
            assert app._wrap_lines is True
            assert audit_detail.max_scroll_x == 0

            audit_table.scroll_to(y=12, animate=False, immediate=True)
            audit_detail.scroll_to(y=6, animate=False, immediate=True)
            await pilot.pause(0.05)
            app.reload_data()
            await pilot.pause(0.05)
            assert audit_table.scroll_y == 12
            assert audit_detail.scroll_y == 6

            # 追加 1 条最新审计记录（排在列表最上面）：原选中行下移 1 行，视口同步顺移 1 行以保持当前阅读项不动
            audit.write_audit(
                "tool_call",
                tool="write_file",
                decision="allow",
                duration_ms=2.0,
                request_id="req_scroll_new",
                args={"path": "dev:new.py"},
                path=audit_file,
            )
            app.reload_data()
            await pilot.pause(0.1)
            assert "dev:new.py" in str(audit_table.get_row_at(0)[5])
            assert audit_table.scroll_y == 13
            assert audit_detail.scroll_y == 6

            # 4) Tab 3 任务表与任务详情：周期 reload_data 保留滚动位置；默认自动换行，w 切不换行支持水平滚动
            await pilot.press("3")
            await pilot.pause(0.1)
            assert app.query_one("#error-pill", Static).has_class("hidden")
            assert "异常" not in str(app.query_one("#status-pill", Static).render())
            tasks_table = app.query_one("#tasks-table", DataTable)
            task_detail = app.query_one("#task-detail-log", RichLog)
            assert tasks_table.max_scroll_x == 0
            assert task_detail.max_scroll_x == 0
            assert tasks_table.max_scroll_y > 5
            assert task_detail.max_scroll_y > 10
            # 验证后台任务按创建时间倒序排序（最新创建时间放最上面），第一列为 #、第二列为精确到秒的东八区时间
            assert [t["task_id"] for t in app._task_items] == [f"task_scroll_{i:02d}" for i in range(25)]
            expected_created_0 = inspect_cli.format_cn_datetime(app._task_items[0]["created_at"], fmt="%H:%M:%S", fallback="-")
            assert str(tasks_table.ordered_columns[1].label) == "时间"
            assert str(tasks_table.get_row_at(0)[0]) == "1"
            assert str(tasks_table.get_row_at(0)[1]) == expected_created_0
            assert str(tasks_table.get_row_at(0)[2]) == "task_scroll_00"
            assert len(tasks_table.ordered_columns) == 9
            assert inspect_cli.format_cn_datetime("2026-12-11T00:00:00Z", fmt="%Y-%m-%d %H:%M:%S") == "2026-12-11 08:00:00"

            # 验证文本展示区支持选区提取与鼠标右键复制
            app.clear_selection()
            app.screen.selections = {
                task_detail: Selection(Offset(0, 0), Offset(18, 0))
            }
            selected_preview = task_detail.get_selection(Selection(Offset(0, 0), Offset(18, 0)))
            assert selected_preview is not None and "状态" in selected_preview[0]
            copied.clear()
            await pilot.click("#task-detail-log", offset=(5, 2), button=3)
            await pilot.pause(0.05)
            assert len(copied) == 1
            assert "状态" in copied[0]

            # 非允许面板（如服务概览状态区）不可选中，右键不会误复制
            overview_status = app.query_one("#overview-status-log", RichLog)
            app.clear_selection()
            app.screen.selections = {overview_status: Selection(Offset(0, 0), Offset(12, 0))}
            app._prune_disallowed_selections()
            assert overview_status not in app.screen.selections
            copied.clear()
            await pilot.press("4")
            await pilot.pause(0.05)
            await pilot.click("#overview-status-log", offset=(4, 1), button=3)
            await pilot.pause(0.05)
            assert copied == []
            await pilot.press("3")
            await pilot.pause(0.05)
            await pilot.press("w")
            await pilot.pause(0.05)
            assert task_detail.max_scroll_x > 0
            await pilot.press("w")
            await pilot.pause(0.05)
            assert task_detail.max_scroll_x == 0

            tasks_table.scroll_to(y=6, animate=False, immediate=True)
            task_detail.scroll_to(y=12, animate=False, immediate=True)
            await pilot.pause(0.05)
            app.reload_data()
            await pilot.pause(0.1)
            assert tasks_table.scroll_y == 6
            assert task_detail.scroll_y == 12

    asyncio.run(_run_checks())


def test_tui_selection_highlight_right_click_copy_and_no_panel_focus(tmp_path, monkeypatch):
    import asyncio
    from textual.widgets import DataTable, RichLog, Static
    from win_mcp.ops import inspect_tui

    audit_file = tmp_path / "audit" / "audit.jsonl"
    task_dir = tmp_path / "tasks"
    log_dir = tmp_path / "logs"
    (log_dir / "server").mkdir(parents=True, exist_ok=True)
    (log_dir / "tray").mkdir(parents=True, exist_ok=True)
    (tmp_path / "config").mkdir(parents=True, exist_ok=True)
    task_dir.mkdir(parents=True, exist_ok=True)

    audit.write_audit(
        "tool_call",
        tool="read_file",
        decision="allow",
        duration_ms=5.2,
        request_id="req_sel_01",
        args={"path": "dev:中文路径/hello_world.py"},
        path=audit_file,
    )
    tlog = task_dir / "task_sel_01.log"
    tlog.write_text("中文输出_ALPHA_1234567890_BETA_TAIL\nsecond line\n", encoding="utf-8")
    (task_dir / "state.json").write_text(
        json.dumps(
            {
                "version": 1,
                "updated_at": "2026-12-13T00:00:00Z",
                "tasks": [
                    {
                        "task_id": "task_sel_01",
                        "command": "python demo.py --name 测试任务",
                        "cwd": str(tmp_path),
                        "pid": 61234,
                        "started_at": time.time() - 10,
                        "ended_at": time.time() - 5,
                        "status": "exited",
                        "exit_code": 0,
                        "killed_tree": False,
                        "log_path": str(tlog),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    copied: list[str] = []
    monkeypatch.setattr(
        inspect_cli,
        "_copy_to_clipboard",
        lambda text: (copied.append(text), (True, "ok"))[1],
    )

    async def _drag_in_widget(pilot, widget, start_content_xy: tuple[int, int], end_content_xy: tuple[int, int]) -> None:
        dx = widget.content_region.x - widget.region.x
        dy = widget.content_region.y - widget.region.y
        sx, sy = dx + start_content_xy[0], dy + start_content_xy[1]
        ex, ey = dx + end_content_xy[0], dy + end_content_xy[1]
        await pilot.mouse_down(widget, offset=(sx, sy), button=1)
        await pilot.hover(widget, offset=(ex, ey))
        await pilot.mouse_up(widget, offset=(ex, ey))
        await pilot.pause(0.05)

    def _has_selection_highlight(widget, line_y: int) -> bool:
        strip = widget.render_line(line_y)
        sel_bg = widget.screen.selection_style.bgcolor
        assert sel_bg is not None
        return any(
            seg.style is not None and seg.style.bgcolor == sel_bg
            for seg in strip._segments
            if seg.text
        )

    async def _run() -> None:
        app = inspect_tui.InspectApp(
            audit_path=audit_file,
            task_dir=task_dir,
            log_dir=log_dir,
            project_root=tmp_path,
            initial_tab="logs",
            use_watchfiles=False,
            connect_log_hub=False,
        )
        async with app.run_test(size=(156, 28)) as pilot:
            await pilot.pause(0.1)

            # 1) Tab 1 实时日志：支持真实拖选高亮与右键复制，无选区右键不误复制
            live_view = app.query_one("#live-log-view", RichLog)
            app._log_client._enqueue("2026-12-13 10:00:00 | INFO | 中文日志 LiveToken_9981")
            app._drain_live_logs()
            await pilot.pause(0.05)

            await _drag_in_widget(pilot, live_view, (0, 0), (35, 0))
            assert live_view in app.screen.selections
            assert _has_selection_highlight(live_view, 0) is True

            copied.clear()
            await pilot.click(live_view, offset=(5, 1), button=3)
            await pilot.pause(0.05)
            assert len(copied) == 1
            assert "2026-12-13" in copied[0]
            assert "中文" in copied[0]
            assert app.screen.selections == {}

            # 无选区直接右键不复制
            copied.clear()
            await pilot.click(live_view, offset=(5, 1), button=3)
            await pilot.pause(0.05)
            assert copied == []

            # 2) Tab 2 审计详情：真实拖选高亮 + 右键复制 + 点击详情面板不抢焦点、无点击选中边框变化
            await pilot.press("2")
            await pilot.pause(0.1)
            audit_table = app.query_one("#audit-table", DataTable)
            audit_detail = app.query_one("#audit-detail-log", RichLog)
            assert app.focused is audit_table
            # 面板聚焦时无边框高亮色与背景泛白
            assert str(audit_table.styles.border_top[1].hex).lower() == "#3b4261"
            assert audit_table.styles.background_tint.a == 0

            await _drag_in_widget(pilot, audit_detail, (0, 0), (24, 0))
            assert app.focused is audit_table  # 点击/拖选详情面板不抢占焦点
            assert list(app.screen.selections.keys()) == [audit_detail]
            assert _has_selection_highlight(audit_detail, 0) is True

            copied.clear()
            await pilot.click(audit_detail, offset=(6, 1), button=3)
            await pilot.pause(0.05)
            assert len(copied) == 1
            assert "ALLOW" in copied[0] or "read_file" in copied[0]
            assert app.screen.selections == {}

            # 从审计详情拖选跨出到审计表格时，不会扩散到非白名单控件
            await pilot.mouse_down(
                audit_detail,
                offset=(audit_detail.content_region.x - audit_detail.region.x + 1, 1),
                button=1,
            )
            await pilot.hover(audit_table, offset=(4, 2))
            await pilot.mouse_up(audit_table, offset=(4, 2))
            await pilot.pause(0.05)
            assert set(app.screen.selections.keys()).issubset({audit_detail})
            app.screen.clear_selection()

            # 审计表格与顶栏/底栏不可选中复制
            for disallowed_sel in ("#audit-table", "#brand", "#footer-bar"):
                w = app.query_one(disallowed_sel)
                assert w.ALLOW_SELECT is False
                await pilot.mouse_down(w, offset=(1, 0), button=1)
                await pilot.hover(w, offset=(8, 0))
                await pilot.mouse_up(w, offset=(8, 0))
                await pilot.pause(0.03)
                assert app.screen.selections == {}
                copied.clear()
                await pilot.click(w, offset=(2, 0), button=3)
                await pilot.pause(0.03)
                assert copied == []

            # 3) Tab 3 任务详情：中文宽字符拖选高亮 + 右键复制 + 点击不抢焦点
            await pilot.press("3")
            await pilot.pause(0.1)
            tasks_table = app.query_one("#tasks-table", DataTable)
            task_detail = app.query_one("#task-detail-log", RichLog)
            assert app.focused is tasks_table

            await _drag_in_widget(pilot, task_detail, (0, 0), (14, 0))
            assert app.focused is tasks_table
            assert list(app.screen.selections.keys()) == [task_detail]
            assert _has_selection_highlight(task_detail, 0) is True

            copied.clear()
            await pilot.click(task_detail, offset=(5, 1), button=3)
            await pilot.pause(0.05)
            assert len(copied) == 1
            assert "状态" in copied[0]
            assert app.screen.selections == {}

            # 4) Tab 4 服务概览：全部区域不可选中复制，点击概览面板无聚焦边框变化
            await pilot.press("4")
            await pilot.pause(0.1)
            for overview_id in ("#kpi-service", "#overview-status-log", "#overview-env-log"):
                w = app.query_one(overview_id)
                assert w.ALLOW_SELECT is False
                await pilot.mouse_down(w, offset=(2, 1), button=1)
                await pilot.hover(w, offset=(12, 1))
                await pilot.mouse_up(w, offset=(12, 1))
                await pilot.pause(0.03)
                assert app.screen.selections == {}
                copied.clear()
                await pilot.click(w, offset=(4, 1), button=3)
                await pilot.pause(0.03)
                assert copied == []

            # 全树校验：仅 3 个白名单面板允许选中
            selectable_ids = {
                getattr(w, "id", None)
                for w in app.query("*")
                if getattr(w, "ALLOW_SELECT", False)
            }
            assert selectable_ids == {"live-log-view", "audit-detail-log", "task-detail-log"}

    asyncio.run(_run())


def test_tui_terminal_style_selection_double_triple_click_and_real_right_click(tmp_path, monkeypatch):
    import asyncio
    from textual.events import MouseDown, MouseMove, MouseUp
    from textual.widgets import DataTable, RichLog
    from win_mcp.ops import inspect_tui

    audit_file = tmp_path / "audit" / "audit.jsonl"
    task_dir = tmp_path / "tasks"
    log_dir = tmp_path / "logs"
    (log_dir / "server").mkdir(parents=True, exist_ok=True)
    (log_dir / "tray").mkdir(parents=True, exist_ok=True)
    (tmp_path / "config").mkdir(parents=True, exist_ok=True)
    task_dir.mkdir(parents=True, exist_ok=True)

    audit.write_audit(
        "tool_call",
        tool="read_file",
        decision="allow",
        duration_ms=3.5,
        request_id="req_term_99",
        args={"path": "dev:中文目录/sample_mod.py"},
        path=audit_file,
    )
    tlog = task_dir / "task_term_01.log"
    tlog.write_text("ALPHA_WORD 中文词组 BETA_END\nsecond_task_line\n", encoding="utf-8")
    (task_dir / "state.json").write_text(
        json.dumps(
            {
                "version": 1,
                "updated_at": "2026-12-13T00:00:00Z",
                "tasks": [
                    {
                        "task_id": "task_term_01",
                        "command": "python runner.py --tag demo",
                        "cwd": str(tmp_path),
                        "pid": 61999,
                        "started_at": time.time() - 10,
                        "ended_at": time.time() - 5,
                        "status": "exited",
                        "exit_code": 0,
                        "killed_tree": False,
                        "log_path": str(tlog),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    copied: list[str] = []
    monkeypatch.setattr(
        inspect_cli,
        "_copy_to_clipboard",
        lambda text: (copied.append(text), (True, "ok"))[1],
    )

    async def _send_raw_click(app, pilot, x: int, y: int, *, button: int, count: int = 1) -> None:
        """发送与真实终端 XTermParser 一致的 widget=None MouseDown/MouseUp 事件流。"""
        for _ in range(count):
            app.post_message(MouseDown(None, x, y, 0, 0, button, False, False, False, screen_x=x, screen_y=y))
            app.post_message(MouseUp(None, x, y, 0, 0, button, False, False, False, screen_x=x, screen_y=y))
        await pilot.pause(0.08)

    async def _send_raw_drag(app, pilot, sx: int, sy: int, ex: int, ey: int) -> None:
        app.post_message(MouseDown(None, sx, sy, 0, 0, 1, False, False, False, screen_x=sx, screen_y=sy))
        app.post_message(
            MouseMove(None, ex, ey, ex - sx, ey - sy, 1, False, False, False, screen_x=ex, screen_y=ey)
        )
        app.post_message(MouseUp(None, ex, ey, 0, 0, 1, False, False, False, screen_x=ex, screen_y=ey))
        await pilot.pause(0.08)

    async def _run() -> None:
        app = inspect_tui.InspectApp(
            audit_path=audit_file,
            task_dir=task_dir,
            log_dir=log_dir,
            project_root=tmp_path,
            initial_tab="logs",
            use_watchfiles=False,
            connect_log_hub=False,
        )
        async with app.run_test(size=(156, 28)) as pilot:
            await pilot.pause(0.1)

            live_view = app.query_one("#live-log-view", RichLog)
            app._log_client._enqueue("INFO 中文日志 LiveToken_9981 tail_end")
            app._log_client._enqueue("SECOND LINE SHOULD NOT BE SELECTED")
            app._drain_live_logs()
            await pilot.pause(0.05)

            reg = live_view.content_region

            # 1) 真实终端 widget=None 拖选 + 右键单击复制（不丢选区、准确复制）
            await _send_raw_drag(app, pilot, reg.x, reg.y, reg.x + 12, reg.y)
            assert live_view in app.screen.selections
            copied.clear()
            await _send_raw_click(app, pilot, reg.x + 4, reg.y, button=3, count=1)
            assert len(copied) == 1
            assert copied[0].startswith("INFO 中文")
            assert app.screen.selections == {}

            # 2) 右键双击 / 三击：绝不触发全选，且无选区时不误复制
            copied.clear()
            await _send_raw_click(app, pilot, reg.x + 6, reg.y, button=3, count=2)
            assert app.screen.selections == {}
            assert copied == []
            await _send_raw_click(app, pilot, reg.x + 6, reg.y, button=3, count=3)
            assert app.screen.selections == {}
            assert copied == []

            # 3) 左键双击 ASCII 词元：仅选中该词，绝不全选整个面板，随后右键复制该词
            # "INFO " (5 cells) + "中文日志" (8 cells) + " " (1 cell) => LiveToken_9981 从第 14 列开始
            word_x = reg.x + 16
            await _send_raw_click(app, pilot, word_x, reg.y, button=1, count=2)
            assert app.screen.get_selected_text() == "LiveToken_9981"
            copied.clear()
            await _send_raw_click(app, pilot, word_x, reg.y, button=3, count=1)
            assert copied == ["LiveToken_9981"]
            assert app.screen.selections == {}

            # 4) 左键双击中文词段：仅选中中文词段 "中文日志"
            cjk_x = reg.x + 7
            await _send_raw_click(app, pilot, cjk_x, reg.y, button=1, count=2)
            assert app.screen.get_selected_text() == "中文日志"

            # 5) 左键三击：仅选中当前整行（不含第二行），并支持 Ctrl+C 复制后清空选区
            await _send_raw_click(app, pilot, reg.x + 2, reg.y, button=1, count=3)
            selected_line = app.screen.get_selected_text()
            assert selected_line == "INFO 中文日志 LiveToken_9981 tail_end"
            assert "SECOND LINE" not in selected_line
            copied.clear()
            await pilot.press("ctrl+c")
            await pilot.pause(0.05)
            assert copied == ["INFO 中文日志 LiveToken_9981 tail_end"]
            assert app.screen.selections == {}

            # 5.5) 左键拖选后紧接着在终点左键单击：应取消选区，绝不误触发双击选词
            await _send_raw_drag(app, pilot, reg.x + 5, reg.y, reg.x + 18, reg.y)
            assert app.screen.get_selected_text()
            await _send_raw_click(app, pilot, reg.x + 18, reg.y, button=1, count=1)
            assert app.screen.selections == {}

            # 6) Tab 2 审计详情：拖出面板左侧进入审计表格时，选区被夹紧在详情面板内且不泄漏到表格
            await pilot.press("2")
            await pilot.pause(0.1)
            audit_table = app.query_one("#audit-table", DataTable)
            audit_detail = app.query_one("#audit-detail-log", RichLog)
            dreg = audit_detail.content_region
            treg = audit_table.content_region

            await _send_raw_drag(app, pilot, dreg.x + 12, dreg.y, treg.x + 2, dreg.y)
            assert list(app.screen.selections.keys()) == [audit_detail]
            clamped_text = app.screen.get_selected_text()
            assert clamped_text and "ALLOW" in clamped_text
            copied.clear()
            await _send_raw_click(app, pilot, dreg.x + 3, dreg.y, button=3, count=1)
            assert copied == [clamped_text]
            assert app.screen.selections == {}

            # 在审计表格和顶栏双击/三击：绝不触发全选或选区
            await _send_raw_click(app, pilot, treg.x + 2, treg.y + 1, button=1, count=2)
            assert app.screen.selections == {}
            await _send_raw_click(app, pilot, treg.x + 2, treg.y + 1, button=1, count=3)
            assert app.screen.selections == {}

            # 7) Tab 3 任务详情：真实终端右键复制 + 双击选词
            await pilot.press("3")
            await pilot.pause(0.1)
            task_detail = app.query_one("#task-detail-log", RichLog)
            kreg = task_detail.content_region
            await _send_raw_click(app, pilot, kreg.x + 1, kreg.y, button=1, count=2)
            assert app.screen.get_selected_text() == "状态"
            copied.clear()
            await _send_raw_click(app, pilot, kreg.x + 1, kreg.y, button=3, count=1)
            assert copied == ["状态"]
            assert app.screen.selections == {}

    asyncio.run(_run())


def test_tui_loghub_session_reset_button_focus_and_clickable_error_pills(tmp_path, monkeypatch):
    import asyncio
    from textual.widgets import Button, DataTable, RichLog, Static
    from win_mcp.ops import inspect_tui, tray as tray_mod

    audit_file = tmp_path / "audit" / "audit.jsonl"
    task_dir = tmp_path / "tasks"
    log_dir = tmp_path / "logs"
    (log_dir / "server").mkdir(parents=True, exist_ok=True)
    (log_dir / "tray").mkdir(parents=True, exist_ok=True)
    (tmp_path / "config").mkdir(parents=True, exist_ok=True)
    task_dir.mkdir(parents=True, exist_ok=True)

    # 2 条审计记录：1 条正常 + 1 条异常
    audit.write_audit(
        "tool_call",
        tool="read_file",
        decision="allow",
        duration_ms=4.0,
        request_id="req_pill_ok",
        args={"path": "dev:ok.py"},
        path=audit_file,
    )
    audit.write_audit(
        "tool_call",
        tool="manage_path",
        decision="deny",
        error_code="NOT_FOUND",
        duration_ms=1.0,
        request_id="req_pill_deny",
        args={"operation": "delete", "path": "dev:missing.py"},
        path=audit_file,
    )

    # 4 条后台任务：running(正常)、exited/0(正常)、failed/1(异常)、killed(异常)
    now = time.time()
    task_entries = [
        ("task_ok_run", "running", None, 63001),
        ("task_ok_done", "exited", 0, 63002),
        ("task_err_fail", "failed", 1, 63003),
        ("task_err_kill", "killed", -1, 63004),
    ]
    records = []
    for idx, (tid, st, code, pid) in enumerate(task_entries):
        tlog = task_dir / f"{tid}.log"
        tlog.write_text(f"{tid} log\n", encoding="utf-8")
        records.append(
            {
                "task_id": tid,
                "command": f"python {tid}.py",
                "cwd": str(tmp_path),
                "pid": pid,
                "started_at": now - 40 + idx,
                "ended_at": None if st == "running" else (now - 10 + idx),
                "status": st,
                "exit_code": code,
                "killed_tree": st == "killed",
                "log_path": str(tlog),
            }
        )
    (task_dir / "state.json").write_text(
        json.dumps({"version": 1, "updated_at": "2026-12-13T00:00:00Z", "tasks": records}),
        encoding="utf-8",
    )
    monkeypatch.setattr(tasks, "_proc_status", lambda pid: 0 if pid == 63001 else None)
    monkeypatch.setattr(tasks, "task_ports", lambda recs: {})

    # 模拟管理员托盘 hub1 -> 切换普通权限托盘 hub2
    hub_cmds: list[str] = []
    hub1 = tray_mod.LogHub(max_lines=50)
    hub1.start()
    hub1.publish("20:35:28.313 WARN tools [管理员] TOOL DENY: old admin session\r\n".encode("utf-8"))

    hub_file = log_dir / "tray" / ".log_hub.json"
    hub_file.write_text(
        json.dumps({"host": "127.0.0.1", "port": hub1.port, "token": hub1.token, "pid": os.getpid()}),
        encoding="utf-8",
    )
    hub2 = tray_mod.LogHub(
        max_lines=50,
        on_command=lambda cmd: (hub_cmds.append(cmd), (True, f"ok:{cmd}"))[1],
    )

    def _live_plain(app: inspect_tui.InspectApp) -> str:
        log = app.query_one("#live-log-view", RichLog)
        return "\n".join(strip.text for strip in log.lines)

    async def _run() -> None:
        app = inspect_tui.InspectApp(
            audit_path=audit_file,
            task_dir=task_dir,
            log_dir=log_dir,
            project_root=tmp_path,
            hub_file=hub_file,
            initial_tab="logs",
            use_watchfiles=False,
            connect_log_hub=True,
        )
        # 加快测试内重连节奏
        app._log_client._reconnect_interval = 0.2
        async with app.run_test(size=(140, 30)) as pilot:
            # 1) 初始连上管理员 hub1，能看到 [管理员] 日志
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                await pilot.pause(0.1)
                if "old admin session" in _live_plain(app):
                    break
            assert "[管理员]" in _live_plain(app)

            # 切换为普通权限新托盘 hub2（新端口与新 token）
            hub2.start()
            hub2.publish(b"20:54:49.874 WARN tools TOOL DENY: normal user session\r\n")
            hub_file.write_text(
                json.dumps({"host": "127.0.0.1", "port": hub2.port, "token": hub2.token, "pid": os.getpid()}),
                encoding="utf-8",
            )
            hub1.close()

            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                await pilot.pause(0.1)
                if "normal user session" in _live_plain(app):
                    break
            new_live = _live_plain(app)
            assert "normal user session" in new_live
            assert "[管理员]" not in new_live
            assert "old admin session" not in new_live

            # 2) Tab 2 审计页：点击顶栏异常数徽章筛选异常行，再次点击退出筛选
            await pilot.press("2")
            await pilot.pause(0.1)
            audit_table = app.query_one("#audit-table", DataTable)
            error_pill = app.query_one("#error-pill", Static)
            assert audit_table.row_count == 2
            assert "1 异常" in str(error_pill.render())
            assert app._only_error is False

            await pilot.click("#error-pill")
            await pilot.pause(0.1)
            assert app._only_error is True
            assert audit_table.row_count == 1
            assert "✓ 1 异常" in str(error_pill.render())
            assert "deny" in str(audit_table.get_row_at(0)[3]).lower()

            await pilot.click("#error-pill")
            await pilot.pause(0.1)
            assert app._only_error is False
            assert audit_table.row_count == 2
            assert "✓" not in str(error_pill.render())

            # 3) Tab 3 后台任务页：不展示异常徽章
            await pilot.press("3")
            await pilot.pause(0.1)
            assert error_pill.has_class("hidden")

            # 4) Tab 4 服务概览：服务控制按钮点击后自动失焦复归，且聚焦态无 reverse 反色缺口
            await pilot.press("4")
            await pilot.pause(0.1)
            assert error_pill.has_class("hidden")
            restart_btn = app.query_one("#btn-srv-restart", Button)
            await pilot.click("#btn-srv-restart")
            await pilot.pause(0.1)
            assert hub_cmds == ["restart"]
            assert app.focused is not restart_btn
            assert app.focused is app.query_one("#overview-status-log", RichLog)

            # 即使手动键盘聚焦按钮，也不使用 reverse 反色样式导致中间缺背景色
            restart_btn.focus()
            await pilot.pause(0.05)
            assert not bool(restart_btn.styles.text_style.reverse)

    try:
        asyncio.run(_run())
    finally:
        hub1.close()
        hub2.close()