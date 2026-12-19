"""托盘启动入口：供 pythonw.exe 无黑框直接启动。

用法：
    .venv\\Scripts\\pythonw.exe -X utf8 tray.py
"""

from __future__ import annotations

import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from win_mcp.ops.tray import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
