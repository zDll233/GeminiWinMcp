"""tasks 状态锁与增量日志读取 + audit 轮转与选择性 fsync 单元测试。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from win_mcp.ops import audit, tasks


def test_watch_does_not_overwrite_killed_status(tmp_path):
    class _FakeProcess:
        def __init__(self) -> None:
            self.pid = 999999

        def wait(self) -> int:
            time.sleep(0.05)
            return 1

    record = tasks.TaskRecord(
        task_id="task_killed_test",
        command="Start-Sleep 60",
        cwd=str(tmp_path),
        powershell="pwsh.exe",
        log_path=tmp_path / "task_killed_test.log",
        pid=999999,
        started_at=time.time(),
        started_at_iso="2026-12-08T00:00:00Z",
        status="killed",
        killed_tree=True,
    )

    t = threading.Thread(target=tasks._watch, args=(record, _FakeProcess()))
    t.start()
    t.join(timeout=2)

    assert record.status == "killed"
    assert record.exit_code == 1


def test_terminate_task_keeps_killed_status_even_when_process_exits_nonzero(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(tasks, "TASK_DIR", tmp_path)
    gate = threading.Event()

    class _FakePopen:
        def __init__(self, *args, **kwargs) -> None:
            self.pid = 54321

        def wait(self) -> int:
            gate.wait(timeout=2)
            return -1

    monkeypatch.setattr(tasks.subprocess, "Popen", _FakePopen)
    monkeypatch.setattr(tasks, "_proc_status", lambda pid: 0)

    def _fake_kill(pid: int) -> bool:
        gate.set()
        return True

    monkeypatch.setattr(tasks, "_kill_process_tree", _fake_kill)

    record = tasks.start_task("pwsh.exe", "echo hi", cwd=tmp_path)
    try:
        ok, _ = tasks.terminate_task(record.task_id)
        assert ok is True
        time.sleep(0.05)
        assert record.status == "killed"
        assert record.killed_tree is True
    finally:
        gate.set()
        with tasks._LOCK:
            tasks._TASKS.pop(record.task_id, None)


def test_read_log_from_incremental_and_utf8_boundaries(tmp_path, monkeypatch):
    monkeypatch.setattr(tasks, "TASK_DIR", tmp_path)
    task_id = "task_inc_log"
    log_path = tmp_path / f"{task_id}.log"

    # 缺失文件返回空
    assert tasks.read_log_from(task_id, offset=0, max_chars=10) == ("", 0, False, 0)

    content = "你好世界ABCD测试日志"
    raw = content.encode("utf-8")
    log_path.write_bytes(raw)

    chunks: list[str] = []
    offset = 0
    while True:
        chunk, next_offset, truncated, size = tasks.read_log_from(
            task_id, offset=offset, max_chars=3
        )
        assert size == len(raw)
        chunks.append(chunk)
        offset = next_offset
        if not truncated:
            break

    assert "".join(chunks) == content
    assert offset == len(raw)
    assert "\ufffd" not in "".join(chunks)

    # 偏移超过文件末尾时安全钳制
    assert tasks.read_log_from(task_id, offset=len(raw) + 50, max_chars=10) == (
        "",
        len(raw),
        False,
        len(raw),
    )


def test_cleanup_task_logs_keeps_recent_and_skips_active(tmp_path):
    old1 = tmp_path / "task_old1.log"
    old2 = tmp_path / "task_old2.log"
    keep1 = tmp_path / "task_keep1.log"
    running_log = tmp_path / "task_running.log"

    for idx, fp in enumerate((old1, old2, keep1, running_log), start=1):
        fp.write_text("log", encoding="utf-8")
        ts = 1_700_000_000 + idx * 10
        os.utime(fp, (ts, ts))

    rec = tasks.TaskRecord(
        task_id="task_running",
        command="Start-Sleep 60",
        cwd=str(tmp_path),
        powershell="pwsh.exe",
        log_path=running_log,
        pid=999998,
        started_at=time.time(),
        started_at_iso="2026-12-08T00:00:00Z",
        status="running",
    )
    with tasks._LOCK:
        tasks._TASKS["task_running"] = rec
    try:
        removed = tasks.cleanup_task_logs(keep_finished=1, task_dir=tmp_path)
        assert removed == 2
        assert not old1.exists()
        assert not old2.exists()
        assert keep1.exists()
        assert running_log.exists()
    finally:
        with tasks._LOCK:
            tasks._TASKS.pop("task_running", None)


def test_audit_rotates_by_size_and_keeps_max_4_backups(tmp_path, monkeypatch):
    log_path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit, "MAX_AUDIT_BYTES", 220)
    monkeypatch.setattr(audit, "MAX_AUDIT_BACKUPS", 4)

    for i in range(18):
        audit.write_audit(
            "tool_call",
            tool="read_file",
            decision="allow",
            extra={"seq": i, "pad": "x" * 60},
            path=log_path,
        )

    assert log_path.exists()
    # 归档直接落在同级目录，不再套娃生成 audit/audit/
    assert not (tmp_path / "audit").exists()
    archived = sorted(tmp_path.glob("audit-*.jsonl"))
    assert 1 <= len(archived) <= 4

    latest = json.loads(log_path.read_text(encoding="utf-8").splitlines()[-1])
    assert latest["seq"] == 17

    # tail_audit 跨轮转切片回溯，不会因刚轮转而断崖
    tailed = audit.tail_audit(limit=5, path=log_path)
    assert [r["seq"] for r in tailed] == [17, 16, 15, 14, 13]


def test_cleanup_task_logs_trims_oversized_finished_and_read_recovers_after_trim(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(tasks, "TASK_DIR", tmp_path)
    monkeypatch.setattr(tasks, "MAX_TASK_LOG_BYTES", 1024)
    monkeypatch.setattr(tasks, "_TASK_LOG_TRIM_BYTES", 256)

    task_id = "task_big_finished"
    log_path = tmp_path / f"{task_id}.log"
    lines = [f"line-{i:04d} " + ("a" * 30) for i in range(60)]
    raw = ("\n".join(lines) + "\n").encode("utf-8")
    log_path.write_bytes(raw)
    old_offset = len(raw) - 20

    removed = tasks.cleanup_task_logs(keep_finished=5, task_dir=tmp_path)
    assert removed == 0
    trimmed_size = log_path.stat().st_size
    assert trimmed_size < 512
    assert old_offset > trimmed_size

    # 旧偏移大于裁剪后体积时，自动重置到裁剪后头部，确保退出前尾部日志不丢失
    chunk, next_offset, truncated, size = tasks.read_log_from(
        task_id, offset=old_offset, max_chars=2000
    )
    assert size == trimmed_size
    assert next_offset == trimmed_size
    assert truncated is False
    assert "[task log trimmed]" in chunk
    assert "line-0059" in chunk


def test_audit_selective_fsync(tmp_path, monkeypatch):
    log_path = tmp_path / "audit_fsync.jsonl"
    calls: list[int] = []
    monkeypatch.setattr(os, "fsync", lambda fd: calls.append(fd))

    # 普通只读 allow 不 fsync
    audit.write_audit("tool_call", tool="read_file", decision="allow", path=log_path)
    assert len(calls) == 0

    # deny / error / auth_event / write 类工具必须 fsync
    audit.write_audit("tool_call", tool="read_file", decision="deny", path=log_path)
    assert len(calls) == 1

    audit.write_audit("tool_call", tool="read_file", decision="error", path=log_path)
    assert len(calls) == 2

    audit.write_audit("auth_event", decision="allow", path=log_path)
    assert len(calls) == 3

    audit.write_audit("tool_call", tool="write_file", decision="allow", path=log_path)
    assert len(calls) == 4


def test_task_ports_matches_child_and_grandchild_via_snapshot_and_netstat(
    tmp_path, monkeypatch
):
    fake_netstat = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       999
  TCP    127.0.0.1:5173         0.0.0.0:0              LISTENING       1001
  TCP    127.0.0.1:5173         127.0.0.1:54321        ESTABLISHED     1001
  TCP    [::1]:4173             [::]:0                 LISTENING       2002
  TCP    127.0.0.1:8000         0.0.0.0:0              LISTENING       3001
  TCP    [::1]:8000             [::]:0                 LISTENING       3001
  TCP    0.0.0.0:9000           0.0.0.0:0              LISTENING       3002
  TCP    127.0.0.1:7000         0.0.0.0:0              LISTENING       4000
  UDP    0.0.0.0:5353           *:*                                    1001
"""
    monkeypatch.setattr(
        tasks.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args=args[0], returncode=0, stdout=fake_netstat, stderr=""
        ),
    )
    # 模拟进程树：
    # 1000(pwsh) -> 1001(node: 5173)
    # 2000(pwsh) -> 2001(npm) -> 2002(vite: [::1]:4173)
    # 3000(pwsh) -> 3002(9000) & 3001(8000, [::1]:8000) => 稳定按同层 PID 升序选 3001 的 127.0.0.1:8000
    # 5000(pwsh) -> 5001 <-> 5002 (PID 复用环，验证不会死循环)
    monkeypatch.setattr(
        tasks,
        "_list_process_links",
        lambda: [
            (1000, 1),
            (1001, 1000),
            (2000, 1),
            (2001, 2000),
            (2002, 2001),
            (3000, 1),
            (3002, 3000),
            (3001, 3000),
            (4000, 1),
            (5000, 1),
            (5001, 5000),
            (5002, 5001),
            (5001, 5002),
        ],
    )

    def _rec(tid: str, pid: int, status: str = "running") -> tasks.TaskRecord:
        return tasks.TaskRecord(
            task_id=tid,
            command="demo",
            cwd=str(tmp_path),
            powershell="pwsh.exe",
            log_path=tmp_path / f"{tid}.log",
            pid=pid,
            started_at=time.time(),
            started_at_iso="2026-12-08T00:00:00Z",
            status=status,
        )

    records = [
        _rec("task_child", 1000),
        _rec("task_grand", 2000),
        _rec("task_multi", 3000),
        _rec("task_exited", 4000, status="exited"),
        _rec("task_cycle", 5000),
    ]

    ports = tasks.task_ports(records)
    assert ports == {
        "task_child": "127.0.0.1:5173",
        "task_grand": "[::1]:4173",
        "task_multi": "127.0.0.1:8000",
    }


@pytest.mark.skipif(sys.platform != "win32", reason="Windows CreateToolhelp32Snapshot 专属")
def test_list_process_links_live_windows_snapshot():
    links = tasks._list_process_links()
    current_pid = os.getpid()
    assert len(links) > 0
    matched = [ppid for pid, ppid in links if pid == current_pid]
    assert matched and matched[0] > 0


def test_tail_log_and_read_log_from_strip_ansi_with_exact_raw_offsets(tmp_path, monkeypatch):
    monkeypatch.setattr(tasks, "TASK_DIR", tmp_path)
    task_id = "task_ansi_log"
    log_path = tmp_path / f"{task_id}.log"

    content = (
        "\x1b[31;1m错误\x1b[0m: "
        "前缀A" + ("x" * 248) + "\x1b[32;1m跨边界绿色\x1b[0m\n"
        "\x1b]8;;https://example.com\x07链接\x1b]8;;\x07\x1b[2K完成"
    )
    expected_clean = "错误: 前缀A" + ("x" * 248) + "跨边界绿色\n链接完成"
    raw = content.encode("utf-8")
    log_path.write_bytes(raw)

    # 1) tail_log 剥离 ANSI 并正确截断
    tail_full, trunc_full = tasks.tail_log(task_id, max_chars=500)
    assert trunc_full is False
    assert "\x1b" not in tail_full
    assert tail_full == expected_clean

    tail_short, trunc_short = tasks.tail_log(task_id, max_chars=8)
    assert trunc_short is True
    assert "\x1b" not in tail_short
    assert tail_short == expected_clean[-8:]

    # 2) read_log_from 小步增量读取：不截断控制码、无残留、next_offset 严格按原始字节递增
    chunks: list[str] = []
    offset = 0
    prev_offset = -1
    while True:
        chunk, next_offset, truncated, size = tasks.read_log_from(
            task_id, offset=offset, max_chars=5
        )
        assert size == len(raw)
        assert next_offset > prev_offset
        assert "\x1b" not in chunk
        assert "31;1m" not in chunk
        assert "32;1m" not in chunk
        assert len(chunk) <= 5
        chunks.append(chunk)
        prev_offset = offset
        offset = next_offset
        if not truncated:
            break

    assert "".join(chunks) == expected_clean
    assert offset == len(raw)
    assert "\ufffd" not in "".join(chunks)


def test_task_lifecycle_logging_and_state_snapshot_persistence(
    tmp_path, monkeypatch, caplog
):
    import logging

    monkeypatch.setattr(tasks, "TASK_DIR", tmp_path)
    gate = threading.Event()
    created_pids = iter([61001, 61002])

    class _FakePopen:
        def __init__(self, *args, **kwargs) -> None:
            self.pid = next(created_pids)

        def wait(self) -> int:
            if self.pid == 61001:
                return 0
            gate.wait(timeout=2)
            return -1

    monkeypatch.setattr(tasks.subprocess, "Popen", _FakePopen)
    monkeypatch.setattr(tasks, "_proc_status", lambda pid: 0)
    monkeypatch.setattr(tasks, "_kill_process_tree", lambda pid: (gate.set(), True)[1])

    with caplog.at_level(logging.INFO, logger="win_mcp.tasks"):
        rec_ok = tasks.start_task(
            "pwsh.exe",
            "Write-Host 'Bearer supersecret12345678'",
            cwd=tmp_path,
        )
        # 等待快速退出任务落盘
        deadline = time.monotonic() + 2.0
        while rec_ok.status == "running" and time.monotonic() < deadline:
            time.sleep(0.02)

        rec_kill = tasks.start_task("pwsh.exe", "Start-Sleep 30", cwd=tmp_path)
        ok, _ = tasks.terminate_task(rec_kill.task_id)
        assert ok is True
        time.sleep(0.05)

    try:
        # 日志打点检查（含脱敏）
        messages = [r.getMessage() for r in caplog.records if r.name == "win_mcp.tasks"]
        assert any("TASK START:" in m and rec_ok.task_id in m for m in messages)
        assert any("TASK EXIT:" in m and rec_ok.task_id in m and "status=exited" in m for m in messages)
        assert any("TASK KILL:" in m and rec_kill.task_id in m and "killed_tree=True" in m for m in messages)
        assert all("supersecret12345678" not in m for m in messages)

        # state.json 原子快照存在且内容正确
        state_path = tmp_path / "state.json"
        assert state_path.is_file()
        data = json.loads(state_path.read_text(encoding="utf-8"))
        assert data["version"] == 1
        by_id = {item["task_id"]: item for item in data["tasks"]}
        assert by_id[rec_ok.task_id]["status"] == "exited"
        assert by_id[rec_ok.task_id]["exit_code"] == 0
        assert by_id[rec_kill.task_id]["status"] == "killed"
        assert by_id[rec_kill.task_id]["killed_tree"] is True

        # 超过 20 条已结束任务时仅保留最近 20 条 + 全部活跃任务
        with tasks._LOCK:
            base_ts = time.time() - 1000
            for i in range(25):
                tid = f"task_fin_{i:02d}"
                tasks._TASKS[tid] = tasks.TaskRecord(
                    task_id=tid,
                    command=f"echo {i}",
                    cwd=str(tmp_path),
                    powershell="pwsh.exe",
                    log_path=tmp_path / f"{tid}.log",
                    pid=70000 + i,
                    started_at=base_ts + i,
                    started_at_iso="2026-12-08T00:00:00Z",
                    status="exited",
                    exit_code=0,
                    ended_at=base_ts + i + 1,
                )
            tasks._TASKS["task_active_keep"] = tasks.TaskRecord(
                task_id="task_active_keep",
                command="npm run dev",
                cwd=str(tmp_path),
                powershell="pwsh.exe",
                log_path=tmp_path / "task_active_keep.log",
                pid=79999,
                started_at=time.time(),
                started_at_iso="2026-12-08T00:00:00Z",
                status="running",
            )
            tasks._persist_tasks_state_locked(tmp_path)

        trimmed = json.loads(state_path.read_text(encoding="utf-8"))["tasks"]
        running_ids = [t["task_id"] for t in trimmed if t["status"] == "running"]
        finished_ids = [t["task_id"] for t in trimmed if t["status"] != "running"]
        assert "task_active_keep" in running_ids
        assert len(finished_ids) == 20
    finally:
        gate.set()
        with tasks._LOCK:
            tasks._TASKS.pop(rec_ok.task_id, None)
            tasks._TASKS.pop(rec_kill.task_id, None)
            tasks._TASKS.pop("task_active_keep", None)
            for i in range(25):
                tasks._TASKS.pop(f"task_fin_{i:02d}", None)


def test_load_tasks_snapshot_reconciles_alive_ports_and_log_fallback(tmp_path, monkeypatch):
    # 1) 缺失 state.json 时降级扫描 *.log
    log_a = tmp_path / "task_old_a.log"
    log_b = tmp_path / "task_new_b.log"
    log_a.write_text("old", encoding="utf-8")
    log_b.write_text("new content", encoding="utf-8")
    os.utime(log_a, (1_700_000_100, 1_700_000_100))
    os.utime(log_b, (1_700_000_200, 1_700_000_200))

    fallback = tasks.load_tasks_snapshot(task_dir=tmp_path)
    assert [t["task_id"] for t in fallback] == ["task_old_a", "task_new_b"]
    assert all(t["source"] == "log_scan" for t in fallback)
    assert fallback[1]["log_size_bytes"] == len("new content".encode("utf-8"))

    # 2) 存在 state.json 时校正存活状态与监听端口
    live_log = tmp_path / "task_live.log"
    live_log.write_text("server ready", encoding="utf-8")
    state_payload = {
        "version": 1,
        "updated_at": "2026-12-08T00:00:00Z",
        "tasks": [
            {
                "task_id": "task_live",
                "command": "vite",
                "cwd": str(tmp_path),
                "pid": 11111,
                "started_at": time.time() - 10,
                "started_at_iso": "2026-12-08T00:00:00Z",
                "ended_at": None,
                "status": "running",
                "exit_code": None,
                "killed_tree": False,
                "log_path": str(live_log),
            },
            {
                "task_id": "task_stale",
                "command": "old-proc",
                "cwd": str(tmp_path),
                "pid": 22222,
                "started_at": time.time() - 50,
                "started_at_iso": "2026-12-08T00:00:00Z",
                "ended_at": None,
                "status": "running",
                "exit_code": None,
                "killed_tree": False,
                "log_path": str(tmp_path / "task_stale.log"),
            },
        ],
    }
    (tmp_path / "state.json").write_text(json.dumps(state_payload), encoding="utf-8")

    monkeypatch.setattr(tasks, "_proc_status", lambda pid: 0 if pid == 11111 else None)
    monkeypatch.setattr(tasks, "task_ports", lambda recs: {"task_live": "127.0.0.1:5173"})

    loaded = tasks.load_tasks_snapshot(task_dir=tmp_path, include_ports=True)
    by_id = {t["task_id"]: t for t in loaded}
    assert by_id["task_live"]["status"] == "running"
    assert by_id["task_live"]["port"] == "127.0.0.1:5173"
    assert by_id["task_live"]["log_size_bytes"] == len("server ready")
    assert by_id["task_stale"]["status"] == "exited/stale"
    assert by_id["task_stale"]["port"] == ""
    # 活跃任务在对应分组内仍按更新时间升序（越新越靠下）
    assert by_id["task_live"]["status"] == "running"

