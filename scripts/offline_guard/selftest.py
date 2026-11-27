"""外层闸自检: 证明它真的在拦, 而不是「没触发所以看起来干净」.

跑法: python scripts/offline_guard/selftest.py
期望: 三次越界尝试全部被拒, 台账 3 条, 退出码 0.
"""

from __future__ import annotations

import json
import os
import socket
import sys


def attempt(label: str, fn) -> None:
    try:
        fn()
    except OSError as exc:
        print(f"{label}: BLOCKED -> {exc}")
        return
    print(f"{label}: NOT BLOCKED (guard failed)")
    raise SystemExit(1)


def main() -> int:
    attempt("connect 198.51.100.7:80", lambda: socket.socket().connect(("198.51.100.7", 80)))
    attempt("getaddrinfo example.com", lambda: socket.getaddrinfo("example.com", 443))
    attempt("gethostbyname example.com", lambda: socket.gethostbyname("example.com"))
    log = os.environ.get("OFFLINE_GUARD_LOG", "")
    if log and os.path.exists(log):
        data = json.load(open(log, encoding="utf-8"))
        print(f"ledger entries: {data['count']}")
        if data["count"] != 3:
            print("expected exactly 3 blocked attempts")
            return 2
    print("offline guard self-test: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
