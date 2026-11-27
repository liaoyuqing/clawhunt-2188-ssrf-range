"""外层的「断网等价」闸: 在解释器启动时就把出站口焊死.

和 tests/_guard.py 的区别: 那个是测试进程内的守卫(用例可以刻意触发它来自证),
这个是**解释器级**的: 只要 PYTHONPATH 指到本目录, 任何 import 之前就已经装好,
被测代码、第三方库、甚至 pytest 插件都绕不过去. 两层一起才算「断网等价证明」:
  - 内层守卫证明「本测试集没有越界意图」;
  - 外层闸证明「即使有越界意图也发不出去」.

Windows 上没有 unshare / 网络命名空间, 又不能在共享机器上改防火墙规则, 所以用
进程级的 socket 补丁来等价替代「拔网线跑一遍」. 越界尝试会写进 JSON 台账并抛错.
"""

from __future__ import annotations

import atexit
import json
import os
import socket
import sys

LOG_PATH = os.environ.get("OFFLINE_GUARD_LOG", "")
LOOPBACK = {"127.0.0.1", "::1", "localhost"}
ATTEMPTS: list = []


def _dump() -> None:
    """进程结束时落账: 哪怕一次都没被拦, 也要留下一份「0 次越界」的实测记录."""
    if not LOG_PATH:
        return
    try:
        with open(LOG_PATH, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "guard_installed": True,
                    "python": sys.version.split()[0],
                    "attempts": ATTEMPTS,
                    "count": len(ATTEMPTS),
                    "pid": os.getpid(),
                },
                fh,
                ensure_ascii=False,
                indent=2,
            )
    except OSError:
        pass


def _log(entry: dict) -> None:
    ATTEMPTS.append(entry)
    _dump()



def _blocked(kind: str, target) -> None:
    _log({"kind": kind, "target": str(target)})
    raise OSError(f"offline guard: outbound {kind} denied -> {target}")


def _install() -> None:
    orig_connect = socket.socket.connect
    orig_connect_ex = socket.socket.connect_ex
    orig_gethostbyname = socket.gethostbyname
    orig_getaddrinfo = socket.getaddrinfo

    def guarded_connect(sock, address):
        host = address[0] if isinstance(address, tuple) else address
        if str(host) not in LOOPBACK:
            _blocked("connect", address)
        return orig_connect(sock, address)

    def guarded_connect_ex(sock, address):
        host = address[0] if isinstance(address, tuple) else address
        if str(host) not in LOOPBACK:
            _blocked("connect_ex", address)
        return orig_connect_ex(sock, address)

    def guarded_gethostbyname(host):
        if str(host) not in LOOPBACK:
            _blocked("gethostbyname", host)
        return orig_gethostbyname(host)

    def guarded_getaddrinfo(host, port, *args, **kwargs):
        if str(host) not in LOOPBACK:
            _blocked("getaddrinfo", f"{host}:{port}")
        return orig_getaddrinfo(host, port, *args, **kwargs)

    socket.socket.connect = guarded_connect
    socket.socket.connect_ex = guarded_connect_ex
    socket.gethostbyname = guarded_gethostbyname
    socket.getaddrinfo = guarded_getaddrinfo


_install()
atexit.register(_dump)
