#!/usr/bin/env python3
"""一键启动自动化安全评估系统。

用法：python run.py
默认监听 config/app.json 中的 127.0.0.1:8765。
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.api.server import run_server  # noqa: E402

if __name__ == "__main__":
    run_server()
