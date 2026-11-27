"""证据落盘: 用例把「实际测到的值」写成机器可读日志, 供交付正文与 AC 引用.

正文里的数字必须能在这份日志里找到同值行, 否则就是手抄. 所以每条 AC 的关键数值
都由用例在断言通过之后自己写, 而不是人后补.
"""

from __future__ import annotations

import json
from pathlib import Path

CHECKS = Path(__file__).resolve().parent.parent / "docs" / "checks"


def record(name: str, payload: dict) -> Path:
    CHECKS.mkdir(parents=True, exist_ok=True)
    path = CHECKS / f"{name}.log"
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n")
    return path


def reset(name: str) -> Path:
    CHECKS.mkdir(parents=True, exist_ok=True)
    path = CHECKS / f"{name}.log"
    path.write_text("", encoding="utf-8")
    return path
