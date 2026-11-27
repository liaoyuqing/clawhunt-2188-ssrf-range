"""出站守卫: 把整个测试进程的发起点收成一处, 非靶场地址一律记违规并抛错.

守卫必须在 import socket 之前装好, 所以放在 conftest.py 最顶部, 用 pytest 的
「先加载插件再加载用例」顺序保证: 所有用例 import safe_fetch 时 socket 已经被包住.

两层:
  - connect / connect_ex: 只放行 127.0.0.1 / ::1 / localhost, 且端口必须是已登记的靶场端口;
  - getaddrinfo: 只放行回环名, 其余域名一律记违规并抛错 —— 证明整个测试过程没有真 DNS 查询.
这样「不联网」不是靠人声明, 而是由进程内的系统调用入口强制, 越界即失败.
"""

from __future__ import annotations

import socket
import threading
from contextlib import contextmanager


class OutboundGuard:
    """记录并阻断一切指向「非回环、非已登记靶场」的连接与解析尝试."""

    def __init__(self) -> None:
        self.allowed_hosts = {"127.0.0.1", "::1", "localhost"}
        self.allowed_ports: set = set()
        self.violations: list = []
        self.allowed_hits: list = []
        self.intentional_blocks: list = []
        self._expecting = 0
        self._lock = threading.Lock()
        self._installed = False
        self._orig_connect = None
        self._orig_connect_ex = None
        self._orig_getaddrinfo = None

    def install(self) -> None:
        if self._installed:
            return
        self._orig_connect = socket.socket.connect
        self._orig_connect_ex = socket.socket.connect_ex
        self._orig_getaddrinfo = socket.getaddrinfo
        guard = self

        def guarded_connect(sock_self, address):
            guard._check_connect(address, "connect")
            return guard._orig_connect(sock_self, address)

        def guarded_connect_ex(sock_self, address):
            guard._check_connect(address, "connect_ex")
            return guard._orig_connect_ex(sock_self, address)

        def guarded_getaddrinfo(host, port, *args, **kwargs):
            guard._check_resolve(host, port)
            return guard._orig_getaddrinfo(host, port, *args, **kwargs)

        socket.socket.connect = guarded_connect
        socket.socket.connect_ex = guarded_connect_ex
        socket.getaddrinfo = guarded_getaddrinfo
        self._installed = True

    def uninstall(self) -> None:
        if not self._installed:
            return
        socket.socket.connect = self._orig_connect
        socket.socket.connect_ex = self._orig_connect_ex
        socket.getaddrinfo = self._orig_getaddrinfo
        self._installed = False

    def allow_port(self, port: int) -> None:
        self.allowed_ports.add(int(port))

    @contextmanager
    def expect_block(self):
        """标记「接下来这一次越界是故意的」: 仍会抛错, 但不计入真实违规."""
        with self._lock:
            self._expecting += 1
        try:
            yield
        finally:
            with self._lock:
                self._expecting -= 1

    def _record(self, kind: str, host: str, port, reason: str) -> None:
        entry = {"kind": kind, "host": host, "port": port, "reason": reason}
        with self._lock:
            if self._expecting:
                self.intentional_blocks.append(entry)
            else:
                self.violations.append(entry)

    def _check_connect(self, address, op: str) -> None:
        host, port = self._split(address)
        with self._lock:
            ok = host in self.allowed_hosts and int(port) in self.allowed_ports
        if ok:
            with self._lock:
                self.allowed_hits.append({"op": op, "host": host, "port": int(port)})
            return
        self._record(op, host, int(port), "outbound_not_allowlisted")
        raise AssertionError(f"outbound connection blocked by test guard: {host}:{port} via {op}")

    def _check_resolve(self, host, port) -> None:
        name = str(host)
        if name in self.allowed_hosts:
            return
        self._record("getaddrinfo", name, port, "real_dns_lookup")
        raise AssertionError(f"real DNS lookup blocked by test guard: {name} (port {port})")

    @staticmethod
    def _split(address) -> tuple:
        if isinstance(address, tuple) and len(address) >= 2:
            return str(address[0]), address[1]
        return str(address), 0

    @property
    def violation_count(self) -> int:
        return len(self.violations)

    @property
    def intentional_count(self) -> int:
        return len(self.intentional_blocks)


GUARD = OutboundGuard()
