"""文件写入 / 精确编辑 / 目录操作测试。"""

from __future__ import annotations

import hashlib
import json

import pytest

from win_mcp.runtime import ToolError
from win_mcp.tools.write_tools import (
    background_task,
    edit_file,
    execute_command,
    manage_path,
    write_file,
)


def _load(text: str) -> dict:
    return json.loads(text)


# --------------------------------------------------------------- write_file
def test_write_file_creates(workspace):
    out = _load(write_file(path="ws:new/deep/file.txt", content="你好\n世界\n"))
    assert out["ok"] is True
    assert out["action"] == "created"
    assert (workspace / "new" / "deep" / "file.txt").read_text(encoding="utf-8") == "你好\n世界\n"


def test_write_file_requires_overwrite(workspace):
    with pytest.raises(ToolError) as exc:
        write_file(path=str(workspace / "notes.md"), content="nope")
    assert exc.value.code == "FILE_EXISTS"


def test_write_file_overwrite_ok(workspace):
    out = _load(write_file(path=str(workspace / "notes.md"), content="replaced\n", overwrite=True))
    assert out["action"] == "overwritten"
    assert (workspace / "notes.md").read_text(encoding="utf-8") == "replaced\n"


def test_write_file_sha256_guard(workspace):
    target = workspace / "notes.md"
    good = hashlib.sha256(target.read_bytes()).hexdigest()
    out = _load(write_file(path=str(target), content="ok\n", overwrite=True, expected_sha256=good))
    assert out["ok"] is True

    with pytest.raises(ToolError) as exc:
        write_file(path=str(target), content="again\n", overwrite=True, expected_sha256=good)
    assert exc.value.code == "HASH_MISMATCH"


def test_write_file_size_limit(workspace):
    from win_mcp.runtime import get_runtime

    limit = get_runtime().policy.limits.max_write_bytes
    with pytest.raises(ToolError) as exc:
        write_file(path="ws:big.txt", content="x" * (limit + 10))
    assert exc.value.code == "CONTENT_TOO_LARGE"


def test_write_file_blocks_sensitive_target(workspace):
    from win_mcp.guards.path_guard import PathGuardError

    with pytest.raises(PathGuardError) as exc:
        write_file(path="ws:.env", content="SECRET=1")
    assert exc.value.code == "SENSITIVE_FILE"


def test_write_file_is_atomic_no_partial(workspace):
    target = workspace / "atomic.txt"
    write_file(path=str(target), content="a" * 1000)
    before = target.read_text(encoding="utf-8")
    write_file(path=str(target), content="b" * 2000, overwrite=True)
    after = target.read_text(encoding="utf-8")
    assert before != after
    assert len(after) == 2000
    # 目录里不应残留临时文件
    leftovers = [p.name for p in workspace.iterdir() if p.name.startswith(".win_mcp_")]
    assert leftovers == []


# --------------------------------------------------------------- edit_file
def test_edit_file_exact_block_replace(workspace):
    target = workspace / "sub" / "app.py"
    target.write_text("def main():\n    print('hi')\n    return 0\n", encoding="utf-8")

    out = _load(
        edit_file(path=str(target), old_text="    print('hi')", new_text="    print('hello')")
    )
    assert out["ok"] is True
    assert out["replaced_count"] == 1
    assert out["mode"] == "text_block"
    assert target.read_text(encoding="utf-8") == "def main():\n    print('hello')\n    return 0\n"


def test_edit_file_not_found(workspace):
    with pytest.raises(ToolError) as exc:
        edit_file(path="ws:notes.md", old_text="does-not-exist", new_text="x")
    assert exc.value.code == "TEXT_NOT_FOUND"


def test_edit_file_ambiguous_requires_flag(workspace):
    target = workspace / "dup.txt"
    target.write_text("aaa\naaa\n", encoding="utf-8")
    with pytest.raises(ToolError) as exc:
        edit_file(path=str(target), old_text="aaa", new_text="bbb")
    assert exc.value.code == "TEXT_AMBIGUOUS"

    out = _load(edit_file(path=str(target), old_text="aaa", new_text="bbb", replace_all=True))
    assert out["replaced_count"] == 2
    assert target.read_text(encoding="utf-8") == "bbb\nbbb\n"


def test_edit_file_line_range(workspace):
    target = workspace / "lines.txt"
    target.write_text("1\n2\n3\n4\n5\n", encoding="utf-8")

    out = _load(edit_file(path=str(target), start_line=2, end_line=4, new_text="X"))
    assert out["mode"] == "line_range"
    assert target.read_text(encoding="utf-8") == "1\nX\n5\n"


def test_edit_file_line_range_out_of_bounds(workspace):
    target = workspace / "short.txt"
    target.write_text("only\n", encoding="utf-8")
    with pytest.raises(ToolError) as exc:
        edit_file(path=str(target), start_line=99, end_line=100, new_text="x")
    assert exc.value.code == "RANGE_OUT_OF_RANGE"


def test_edit_file_preserves_crlf(workspace):
    target = workspace / "crlf.txt"
    target.write_bytes(b"one\r\ntwo\r\nthree\r\n")
    edit_file(path=str(target), old_text="two", new_text="TWO")
    assert target.read_bytes() == b"one\r\nTWO\r\nthree\r\n"


def test_edit_file_sha_guard(workspace):
    target = workspace / "guard.txt"
    target.write_text("alpha\n", encoding="utf-8")
    with pytest.raises(ToolError) as exc:
        edit_file(
            path=str(target),
            old_text="alpha",
            new_text="beta",
            expected_sha256="0" * 64,
        )
    assert exc.value.code == "HASH_MISMATCH"


# --------------------------------------------------------------- manage_path
def test_manage_path_create_dir(workspace):
    out = _load(manage_path(operation="create_dir", path="ws:made/nested"))
    assert out["created"] is True
    assert (workspace / "made" / "nested").is_dir()


def test_manage_path_move_and_copy(workspace):
    src = workspace / "notes.md"
    out = _load(manage_path(operation="copy", path=str(src), destination=str(workspace / "copy.md")))
    assert out["operation"] == "copy"
    assert (workspace / "copy.md").exists()

    out = _load(
        manage_path(operation="move", path=str(src), destination=str(workspace / "moved.md"))
    )
    assert out["operation"] == "move"
    assert (workspace / "moved.md").exists()
    assert not src.exists()


def test_manage_path_delete_requires_confirm(workspace):
    target = workspace / "notes.md"
    with pytest.raises(ToolError) as exc:
        manage_path(operation="delete", path=str(target))
    assert exc.value.code == "CONFIRM_REQUIRED"
    assert target.exists()


def test_manage_path_delete_file(workspace):
    target = workspace / "notes.md"
    out = _load(manage_path(operation="delete", path=str(target), confirm=True))
    assert out["deleted"] is True
    assert not target.exists()


def test_manage_path_delete_dir_requires_recursive(workspace):
    with pytest.raises(ToolError) as exc:
        manage_path(operation="delete_dir", path="ws:sub", confirm=True)
    assert exc.value.code == "RECURSIVE_REQUIRED"


def test_manage_path_delete_dir_recursive(workspace):
    out = _load(manage_path(operation="delete_dir", path="ws:sub", confirm=True, recursive=True))
    assert out["deleted"] is True
    assert not (workspace / "sub").exists()


def test_manage_path_blocks_escape(workspace):
    from win_mcp.guards.path_guard import PathGuardError

    with pytest.raises(PathGuardError):
        manage_path(operation="create_dir", path="ws:../escape")


# --------------------------------------------------------------- edit_file 阶段一增强
def test_edit_file_crlf_multiline_match_and_preserve(workspace):
    target = workspace / "crlf_multi.py"
    target.write_bytes(b"def f():\r\n    a = 1\r\n    b = 2\r\n")
    # 传入 \n 换行符也能命中并保留原文件 \r\n
    out = _load(
        edit_file(
            path=str(target),
            old_text="    a = 1\n    b = 2",
            new_text="    a = 10\n    b = 20",
        )
    )
    assert out["ok"] is True
    assert "limits_note" not in out
    assert "@@" in out["unified_diff"]
    assert target.read_bytes() == b"def f():\r\n    a = 10\r\n    b = 20\r\n"


def test_edit_file_strict_encoding_auto_gb18030_and_bom(workspace):
    gb_file = workspace / "gb.txt"
    gb_file.write_bytes("中文编码测试=1\n".encode("gb18030"))
    out = _load(edit_file(path=str(gb_file), old_text="测试=1", new_text="测试=2"))
    assert out["encoding"] == "gb18030"
    assert gb_file.read_bytes().decode("gb18030") == "中文编码测试=2\n"

    # 显式指定 utf-8 读取 GB18030 文件必须报错，不再静默替换为乱码
    with pytest.raises(ToolError) as exc_gb:
        edit_file(path=str(gb_file), old_text="测试", new_text="x", encoding="utf-8")
    assert exc_gb.value.code == "DECODE_ERROR"

    # 非法字节流在 auto 下也必须报 DECODE_ERROR
    bad_file = workspace / "bad.bin"
    bad_file.write_bytes(b"\xff\xfe\x80\x81\x82")
    with pytest.raises(ToolError) as exc_bad:
        edit_file(path=str(bad_file), old_text="x", new_text="y")
    assert exc_bad.value.code == "DECODE_ERROR"

    # UTF-8 BOM 保留
    bom_file = workspace / "bom.txt"
    bom_file.write_bytes("标题\n内容\n".encode("utf-8-sig"))
    out_bom = _load(edit_file(path=str(bom_file), old_text="内容", new_text="新内容"))
    assert out_bom["encoding"] == "utf-8-sig"
    assert bom_file.read_bytes().startswith(b"\xef\xbb\xbf")
    assert bom_file.read_bytes().decode("utf-8-sig") == "标题\n新内容\n"


def test_edit_file_line_range_empty_string_vs_none(workspace):
    target = workspace / "blank.txt"
    target.write_text("a\nb\nc\n", encoding="utf-8")

    # new_text="" 替换为空行
    _load(edit_file(path=str(target), start_line=2, end_line=2, new_text=""))
    assert target.read_text(encoding="utf-8") == "a\n\nc\n"

    # new_text=None 删除该行
    _load(edit_file(path=str(target), start_line=2, end_line=2, new_text=None))
    assert target.read_text(encoding="utf-8") == "a\nc\n"


def test_edit_file_expected_replacements(workspace):
    target = workspace / "counts.txt"
    target.write_text("item=1\nitem=1\nother=2\n", encoding="utf-8")

    with pytest.raises(ToolError) as exc:
        edit_file(path=str(target), old_text="item=1", new_text="item=9", expected_replacements=3)
    assert exc.value.code == "REPLACEMENT_COUNT_MISMATCH"
    assert target.read_text(encoding="utf-8") == "item=1\nitem=1\nother=2\n"

    out = _load(
        edit_file(path=str(target), old_text="item=1", new_text="item=9", expected_replacements=2)
    )
    assert out["replaced_count"] == 2
    assert target.read_text(encoding="utf-8") == "item=9\nitem=9\nother=2\n"


def test_edit_file_batch_edits_atomic(workspace):
    target = workspace / "batch.py"
    original = "x = 1\ny = 2\nz = 3\n"
    target.write_text(original, encoding="utf-8")

    # 第二条失败时整文件回滚，不写入磁盘
    with pytest.raises(ToolError) as exc:
        edit_file(
            path=str(target),
            edits=[
                {"old_text": "x = 1", "new_text": "x = 10"},
                {"old_text": "not_exist", "new_text": "z = 30"},
            ],
        )
    assert exc.value.code == "TEXT_NOT_FOUND"
    assert target.read_text(encoding="utf-8") == original

    out = _load(
        edit_file(
            path=str(target),
            edits=[
                {"old_text": "x = 1", "new_text": "x = 10"},
                {"old_text": "z = 3", "new_text": "z = 30", "expected_replacements": 1},
            ],
        )
    )
    assert out["mode"] == "batch_edits"
    assert out["replaced_count"] == 2
    assert target.read_text(encoding="utf-8") == "x = 10\ny = 2\nz = 30\n"


def test_edit_file_fuzzy_match_diagnostic_and_diff_truncation(workspace):
    target = workspace / "fuzzy.py"
    target.write_text("line1\ndef compute(alpha, beta):\n    return alpha + beta\n", encoding="utf-8")

    with pytest.raises(ToolError) as exc:
        edit_file(
            path=str(target),
            old_text="def compute(alpha, gama):\n    return alpha + beta",
            new_text="pass",
        )
    assert exc.value.code == "TEXT_NOT_FOUND"
    assert exc.value.hint is not None
    assert "第 2-3 行" in exc.value.hint
    assert "[-" in exc.value.hint and "[+" in exc.value.hint

    big = workspace / "big_diff.txt"
    big.write_text("\n".join(f"row_{i}_value" for i in range(400)) + "\n", encoding="utf-8")
    out = _load(
        edit_file(
            path=str(big),
            old_text="\n".join(f"row_{i}_value" for i in range(400)),
            new_text="\n".join(f"new_{i}_value" for i in range(400)),
        )
    )
    assert out["diff_truncated"] is True
    assert out["unified_diff"].endswith("...<diff truncated>")


# --------------------------------------------------------------- manage_path 防毁灭校验
def test_manage_path_destination_anti_destruction(workspace):
    from dataclasses import replace
    from win_mcp.guards.path_guard import PathGuardError
    from win_mcp.runtime import get_runtime, set_runtime

    # 1) 目标为白名单根目录本身（overwrite=True 也不允许）
    with pytest.raises(PathGuardError) as exc_root:
        manage_path(operation="move", path="ws:notes.md", destination="ws:", overwrite=True)
    assert exc_root.value.code == "PROTECTED_ROOT"

    # 2) 目标包含受保护 data/ 目录（overwrite=True 也不允许）
    holder = workspace / "app_holder"
    (holder / "data").mkdir(parents=True)
    (holder / "data" / "secret.txt").write_text("keep", encoding="utf-8")
    rt = get_runtime()
    set_runtime(replace(rt, policy=replace(rt.policy, self_dirs=((holder / "data").resolve(),))))

    with pytest.raises(PathGuardError) as exc_self:
        manage_path(operation="copy", path="ws:sub", destination="ws:app_holder", overwrite=True)
    assert exc_self.value.code == "SELF_DIRECTORY"
    assert (holder / "data" / "secret.txt").exists()

    # 3) 目标与源路径相同（含 Windows 大小写变体）
    with pytest.raises(ToolError) as exc_same:
        manage_path(operation="move", path="ws:notes.md", destination="ws:NOTES.MD", overwrite=True)
    assert exc_same.value.code == "SAME_PATH"
    assert (workspace / "notes.md").exists()

    # 4) 将目录复制/移动到自身子目录下
    with pytest.raises(ToolError) as exc_nested_copy:
        manage_path(operation="copy", path="ws:sub", destination="ws:sub/nested")
    assert exc_nested_copy.value.code == "INVALID_DESTINATION"

    with pytest.raises(ToolError) as exc_nested_move:
        manage_path(operation="move", path="ws:sub", destination="ws:sub/nested")
    assert exc_nested_move.value.code == "INVALID_DESTINATION"


# --------------------------------------------------------------- execute_command & background_task 阶段二
def test_execute_command_cwd_alias_and_background_on_timeout(workspace, tmp_path, monkeypatch):
    import os
    import win_mcp.ops.tasks as tasks_mod

    monkeypatch.setattr(tasks_mod, "TASK_DIR", tmp_path)

    # 1) cwd 支持 alias:rel
    out_cwd = _load(execute_command(command="(Get-Location).Path", cwd="ws:sub"))
    assert out_cwd["ok"] is True
    assert "powershell" not in out_cwd
    assert "timeout_seconds" not in out_cwd
    assert os.path.normcase(out_cwd["cwd"]) == os.path.normcase(str((workspace / "sub").resolve()))
    assert "sub" in out_cwd["stdout"].lower()

    # 2) background_on_timeout=True 且命令在超时前正常退出 -> 常规格式返回
    out_fast = _load(
        execute_command(
            command="Write-Output 'quick-done'",
            cwd="ws:sub",
            timeout_seconds=10,
            background_on_timeout=True,
        )
    )
    assert out_fast["ok"] is True
    assert out_fast["exit_code"] == 0
    assert "backgrounded" not in out_fast
    assert "timed_out" not in out_fast
    assert "quick-done" in out_fast["stdout"]

    # 3) background_on_timeout=True 且到达超时 -> 不杀进程，自动转后台
    out_bg = _load(
        execute_command(
            command="Write-Output 'phase1-out'; Start-Sleep -Seconds 30",
            cwd="ws:",
            timeout_seconds=1,
            background_on_timeout=True,
        )
    )
    assert out_bg["ok"] is True
    assert out_bg["timed_out"] is True
    assert out_bg["backgrounded"] is True
    task_id = out_bg["task_id"]
    assert task_id
    assert out_bg["pid"] > 0
    assert "background_task" in out_bg["hint"]

    try:
        inspected = _load(background_task(action="inspect", task_id=task_id))
        assert inspected["task"]["status"] == "running"
    finally:
        _load(background_task(action="stop", task_id=task_id))


def test_background_task_actions_and_log_offset_cursor(workspace, tmp_path, monkeypatch):
    import os
    import time
    import win_mcp.ops.tasks as tasks_mod

    monkeypatch.setattr(tasks_mod, "TASK_DIR", tmp_path)

    started = _load(
        background_task(
            action="start",
            command="Write-Output 'FIRST-LINE'; Start-Sleep -Seconds 1; Write-Output 'SECOND-LINE'; Start-Sleep -Seconds 30",
            cwd="ws:sub",
        )
    )
    assert started["ok"] is True
    assert started["action"] == "started"
    assert os.path.normcase(started["cwd"]) == os.path.normcase(str((workspace / "sub").resolve()))
    task_id = started["task_id"]

    try:
        listed = _load(background_task(action="list"))
        assert listed["ok"] is True
        assert any(item["task_id"] == task_id for item in listed["tasks"])

        # 等待第一行输出落盘后，用 log_offset=0 起步增量读取
        chunk1 = ""
        next_off = 0
        insp1: dict = {}
        for _ in range(25):
            insp1 = _load(background_task(action="inspect", task_id=task_id, log_offset=next_off))
            t1 = insp1["task"]
            chunk1 += t1["log_chunk"]
            next_off = t1["next_offset"]
            if "FIRST-LINE" in chunk1:
                break
            time.sleep(0.15)
        assert "FIRST-LINE" in chunk1
        assert "log_size_bytes" in insp1["task"]
        assert "log_truncated" not in insp1["task"]

        # 仅读取 next_off 之后新增的内容，不应重复包含 FIRST-LINE
        chunk2 = ""
        cur_off = next_off
        for _ in range(25):
            insp2 = _load(background_task(action="inspect", task_id=task_id, log_offset=cur_off))
            t2 = insp2["task"]
            chunk2 += t2["log_chunk"]
            cur_off = t2["next_offset"]
            if "SECOND-LINE" in chunk2:
                break
            time.sleep(0.15)
        assert "SECOND-LINE" in chunk2
        assert "FIRST-LINE" not in chunk2
    finally:
        stopped = _load(background_task(action="stop", task_id=task_id))
        assert stopped["ok"] is True
        assert stopped["action"] == "terminated"


def test_execute_command_timeout_error_appends_truncated_tail_output(workspace, monkeypatch):
    from fastmcp.exceptions import ToolError as FastMCPToolError
    from win_mcp.guards.command_guard import CommandResult
    import win_mcp.tools.write_tools as write_tools_mod

    # 1) 无实际输出（仅有 command_guard 兜底提示）时保持原简洁消息
    monkeypatch.setattr(
        write_tools_mod,
        "run_command",
        lambda *args, **kwargs: CommandResult(
            exit_code=None,
            stdout="",
            stderr="[timeout] 命令超过 5s，已强杀进程树 pid=1234",
            duration_ms=5000,
            timed_out=True,
            killed_tree=True,
            pid=1234,
        ),
    )
    with pytest.raises(FastMCPToolError) as exc_empty:
        execute_command(command="Start-Sleep 30", cwd="ws:", timeout_seconds=5)
    payload_empty = _load(str(exc_empty.value))
    assert payload_empty["code_name"] == "DEADLINE_EXCEEDED"
    assert "[stdout 尾部]" not in payload_empty["message"]
    assert "[stderr 尾部]" not in payload_empty["message"]

    # 2) 同时有超长 stdout 与 stderr 时，附带各自截断后的尾部
    monkeypatch.setattr(
        write_tools_mod,
        "run_command",
        lambda *args, **kwargs: CommandResult(
            exit_code=None,
            stdout=("A" * 2000) + "TAIL_STDOUT_MARKER",
            stderr=("E" * 2000) + "TAIL_STDERR_MARKER",
            duration_ms=5000,
            timed_out=True,
            killed_tree=True,
            pid=5678,
        ),
    )
    with pytest.raises(FastMCPToolError) as exc_both:
        execute_command(command="npm run build", cwd="ws:", timeout_seconds=5)
    payload_both = _load(str(exc_both.value))
    msg = payload_both["message"]
    assert payload_both["code_name"] == "DEADLINE_EXCEEDED"
    assert "[stdout 尾部]" in msg
    assert "TAIL_STDOUT_MARKER" in msg
    assert "[stderr 尾部]" in msg
    assert "TAIL_STDERR_MARKER" in msg
    assert "…<truncated" in msg
    assert ("A" * 1500) not in msg
    assert ("E" * 1500) not in msg


def test_execute_command_live_timeout_captures_tail_and_bg_strips_ansi(
    workspace, tmp_path, monkeypatch
):
    from fastmcp.exceptions import ToolError as FastMCPToolError
    import win_mcp.ops.tasks as tasks_mod

    monkeypatch.setattr(tasks_mod, "TASK_DIR", tmp_path)

    # 1) 真实超时命令的 stdout / stderr 尾部进入 DEADLINE_EXCEEDED 消息
    with pytest.raises(FastMCPToolError) as exc_live:
        execute_command(
            command=(
                "Write-Output 'BEFORE_HANG_OUT'; "
                "[Console]::Error.WriteLine('BEFORE_HANG_ERR'); "
                "Start-Sleep -Seconds 30"
            ),
            cwd="ws:",
            timeout_seconds=2,
            background_on_timeout=False,
        )
    payload = _load(str(exc_live.value))
    assert payload["code_name"] == "DEADLINE_EXCEEDED"
    assert "BEFORE_HANG_OUT" in payload["message"]
    assert "BEFORE_HANG_ERR" in payload["message"]

    # 2) 超时转后台的 output_preview 与 inspect 日志均无 ANSI 残留
    out_bg = _load(
        execute_command(
            command=(
                "Write-Output ([char]27 + '[32mBG_ANSI_CLEAN' + [char]27 + '[0m'); "
                "Start-Sleep -Seconds 30"
            ),
            cwd="ws:",
            timeout_seconds=2,
            background_on_timeout=True,
        )
    )
    task_id = out_bg["task_id"]
    try:
        assert "\x1b" not in out_bg.get("output_preview", "")
        insp = _load(background_task(action="inspect", task_id=task_id))
        tail = insp["task"].get("log_tail", "")
        assert "BG_ANSI_CLEAN" in tail
        assert "\x1b" not in tail
    finally:
        _load(background_task(action="stop", task_id=task_id))


def test_edit_file_multi_file_atomic_batch_and_rollback(workspace):
    f1 = workspace / "m1.py"
    f2 = workspace / "m2.py"
    f1.write_text("A = 1\nB = 2\n", encoding="utf-8")
    f2.write_text("C = 3\nD = 4\n", encoding="utf-8")

    # 1) 第二个文件失败时，第一个文件必须零改动（两阶段原子提交）
    with pytest.raises(ToolError) as exc:
        edit_file(
            files=[
                {"path": "ws:m1.py", "old_text": "A = 1", "new_text": "A = 100"},
                {"path": "ws:m2.py", "old_text": "MISSING", "new_text": "X"},
            ]
        )
    assert exc.value.code == "TEXT_NOT_FOUND"
    assert f1.read_text(encoding="utf-8") == "A = 1\nB = 2\n"
    assert f2.read_text(encoding="utf-8") == "C = 3\nD = 4\n"

    # 2) 重复路径拒绝
    with pytest.raises(ToolError) as exc_dup:
        edit_file(
            files=[
                {"path": "ws:m1.py", "old_text": "A = 1", "new_text": "A = 2"},
                {"path": str(f1), "old_text": "B = 2", "new_text": "B = 3"},
            ]
        )
    assert exc_dup.value.code == "DUPLICATE_PATH"

    # 3) 正常跨文件批量编辑（含 edits 与行范围混合 + include_diff=False）
    out = _load(
        edit_file(
            files=[
                {
                    "path": "ws:m1.py",
                    "edits": [
                        {"old_text": "A = 1", "new_text": "A = 10"},
                        {"old_text": "B = 2", "new_text": "B = 20"},
                    ],
                },
                {"path": "ws:m2.py", "start_line": 2, "end_line": 2, "new_text": "D = 40"},
            ],
            include_diff=False,
        )
    )
    assert out["ok"] is True
    assert out["mode"] == "multi_file_batch"
    assert out["count"] == 2
    assert out["replaced_count"] == 3
    assert all("unified_diff" not in item for item in out["files"])
    assert f1.read_text(encoding="utf-8") == "A = 10\nB = 20\n"
    assert f2.read_text(encoding="utf-8") == "C = 3\nD = 40\n"


def test_background_task_wait_seconds_long_poll(workspace, tmp_path, monkeypatch):
    import win_mcp.ops.tasks as tasks_mod

    monkeypatch.setattr(tasks_mod, "TASK_DIR", tmp_path)

    # 1) start + wait_seconds 直接等待短任务完成并附带 log_tail 与 exit_code
    started = _load(
        background_task(
            action="start",
            command="Start-Sleep -Milliseconds 300; Write-Output 'WAIT_DONE_OK'",
            cwd="ws:",
            wait_seconds=5,
        )
    )
    assert started["ok"] is True
    assert started["status"] == "exited"
    assert started["exit_code"] == 0
    assert "WAIT_DONE_OK" in started.get("log_tail", "")

    # 2) inspect + wait_seconds 长轮询等待正在运行的任务退出
    bg = _load(
        background_task(
            action="start",
            command="Start-Sleep -Milliseconds 800; Write-Output 'INSPECT_WAIT_OK'",
            cwd="ws:",
        )
    )
    tid = bg["task_id"]
    insp = _load(background_task(action="inspect", task_id=tid, wait_seconds=5, log_offset=0))
    assert insp["ok"] is True
    assert insp["task"]["status"] == "exited"
    assert insp["task"]["exit_code"] == 0
    assert "INSPECT_WAIT_OK" in insp["task"]["log_chunk"]
