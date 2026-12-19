"""启动入口：无需设置 PYTHONPATH，直接 `python run.py`。

等价于 `python -m win_mcp.main`，只是把 <repo>/src 注入 sys.path。
"""

from __future__ import annotations

import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from win_mcp.main import main  # noqa: E402

if __name__ == "__main__":
    main()
