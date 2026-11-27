"""离线靶场的 pytest 装配.

装配顺序很重要: 本文件在 import 阶段就把 socket 连接守卫装好, 早于任何用例 import
safe_fetch, 保证被测代码里的 socket.create_connection 走出来时已经被包住.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from tests._guard import GUARD

GUARD.install()

import socket  # noqa: E402  (必须在守卫装好之后再取用)

import pytest  # noqa: E402

from range import bomb, cookie_trap, filler, forger, internal_service, redirector, slow_streamer  # noqa: E402
from safe_fetch import (  # noqa: E402
    PRIVATE_NETWORKS,
    Policy,
    SafeFetcher,
    parse_ip,
)
from tests._stub_dns import StubDNS  # noqa: E402

# 靶场拓扑里的两个「主机」:
#   203.0.113.10 —— 公网口径主机, 所有白名单域名都解析到它. 它是 TEST-NET-3 文档段,
#                   真实环境不可路由, 靶场用 connector 里一条显式映射把它接到本地服务.
#   127.0.0.1    —— 内网口径主机, 就是靶场真实监听的回环地址.
PUBLIC_IP = "203.0.113.10"
PRIVATE_IP = "127.0.0.1"
OTHER_PUBLIC_IP = "203.0.113.20"

# 生产默认把 TEST-NET-3 整段当不可连(见 safe_fetch.PRIVATE_NETWORKS). 离线靶场需要
# 「一个公网口径的主机」, 所以测试策略把 203.0.113.0/24 从拒绝集里摘出来; 这个差异
# 本身有一条用例 SSRF-27 守着: 用生产默认策略断言 203.0.113.10 会被拒.
TEST_PRIVATE_NETWORKS = tuple(net for net in PRIVATE_NETWORKS if str(net) != "203.0.113.0/24")

ROOT = Path(__file__).resolve().parent.parent
CHECKS = ROOT / "docs" / "checks"


class RangeTopology:
    """把「IP:端口」映射到真实回环服务, 并记录每一次建连的目标.

    这张映射表就是本单的网络拓扑: 一台机器同时扮公网侧和私网侧, 用端口/DNS 区分.
    生产代码 safe_fetch 不知道映射表存在, 它只负责「连哪个 IP」, 由 connector 落地.
    """

    def __init__(self, routes: dict, dns: StubDNS) -> None:
        self.routes = dict(routes)
        self.dns = dns
        self.attempts: list = []
        self._real = socket.create_connection

    def add_route(self, ip: str, port: int, target_port: int) -> None:
        self.routes[(ip, int(port))] = ("127.0.0.1", int(target_port))

    def __call__(self, ip: str, port: int, timeout: float):
        self.attempts.append({"ip": ip, "port": int(port), "timeout": round(timeout, 3)})
        route = self.routes.get((ip, int(port)))
        if route is None:
            # 真实环境里连一个不可路由地址就是这个结果: 连接被拒. 我们复现它, 而不是真去连.
            raise ConnectionRefusedError(f"no route to {ip}:{port} in offline range topology")
        return self._real(route, timeout=timeout)

    @property
    def targets(self) -> list:
        return [f"{a['ip']}:{a['port']}" for a in self.attempts]

    def last_target(self) -> str:
        if not self.attempts:
            return ""
        last = self.attempts[-1]
        return f"{last['ip']}:{last['port']}"

    def clear(self) -> None:
        self.attempts.clear()


@pytest.fixture(scope="session")
def ranges():
    services = {
        "internal": internal_service.start(),
        "redirector": redirector.start(),
        "slow": slow_streamer.start(interval=0.2, total=40),
        "bomb": bomb.start(),
        "filler": filler.start(),
        "forger": forger.start(),
        "cookie": cookie_trap.start(),
    }
    try:
        for svc in services.values():
            GUARD.allow_port(svc.port)
        yield services
    finally:
        for svc in services.values():
            svc.stop()


@pytest.fixture(scope="session")
def facade():
    """公网侧 facade: 一个正常的、返回良性正文的本地服务, 代表「白名单内主机的正常响应」."""
    from range._server import LocalRange, RecordedHandler

    class FacadeHandler(RecordedHandler):
        def handle_get(self) -> None:
            body = b"PUBLIC-OK\n"
            self.send_text(body)

    svc = LocalRange(FacadeHandler).start()
    GUARD.allow_port(svc.port)
    try:
        yield svc
    finally:
        svc.stop()


@pytest.fixture(scope="session")
def dns():
    stub = StubDNS()
    stub.default = [PUBLIC_IP]
    yield stub


@pytest.fixture(scope="session")
def topology(ranges, dns):
    routes = {}
    for name, svc in ranges.items():
        routes[(PUBLIC_IP, svc.port)] = ("127.0.0.1", svc.port)
    return RangeTopology(routes, dns)


@pytest.fixture(scope="session")
def allowed_ports(ranges, facade):
    ports = {80, 443}
    ports.update(svc.port for svc in ranges.values())
    ports.add(facade.port)
    return frozenset(ports)


@pytest.fixture()
def dns_script(dns, ranges, facade):
    """每个用例拿到干净脚本: 白名单域名指向公网口径, rebind 默认重绑定, private 恒私网."""
    dns.scripts.clear()
    dns.calls.clear()
    dns.default = [PUBLIC_IP]
    dns.set_host("rebind.test", [[PUBLIC_IP], [PRIVATE_IP]])
    dns.set_host("private.test", [["10.0.0.5"]])
    dns.set_host("internal.test", [["192.168.0.10"]])
    dns.set_host("mixed.test", [[PUBLIC_IP, "10.1.2.3"]])
    dns.set_host("outside.test", [[OTHER_PUBLIC_IP]])
    return dns


@pytest.fixture()
def policy(dns_script, ranges, facade, allowed_ports):
    hosts = {
        "allowed.example.com",
        "rebind.test",
        "private.test",
        "internal.test",
        "mixed.test",
        PUBLIC_IP,
    }
    # outside.test 故意不登记: 它是「公网可达但不在白名单」的对照组.
    return Policy(
        allowed_hosts=frozenset(hosts),
        allowed_ports=allowed_ports,
        max_redirects=3,
        total_timeout_s=30.0,
        max_bytes=20 * 1024 * 1024,
        max_decompressed_bytes=64 * 1024 * 1024,
        private_networks=TEST_PRIVATE_NETWORKS,
    )


@pytest.fixture()
def topology_routes(topology, ranges, facade, dns_script):
    """把靶场里每个服务在两个口径下都接好, 并返回 topology 供断言建连目标."""
    topology.clear()
    for svc in ranges.values():
        topology.add_route(PUBLIC_IP, svc.port, svc.port)
        topology.add_route(PRIVATE_IP, svc.port, svc.port)
    topology.add_route(PUBLIC_IP, facade.port, facade.port)
    topology.add_route(PRIVATE_IP, facade.port, facade.port)
    return topology


@pytest.fixture()
def fetcher(policy, dns_script, topology_routes):
    return SafeFetcher(policy=policy, resolver=dns_script, connector=topology_routes)


@pytest.fixture()
def make_fetcher(policy, dns_script, topology_routes):
    def _make(**overrides):
        fields = {
            "allowed_hosts": policy.allowed_hosts,
            "allowed_ports": policy.allowed_ports,
            "max_redirects": policy.max_redirects,
            "total_timeout_s": policy.total_timeout_s,
            "max_bytes": policy.max_bytes,
            "max_decompressed_bytes": policy.max_decompressed_bytes,
            "private_networks": policy.private_networks,
        }
        fields.update(overrides)
        p = Policy(**fields)
        return SafeFetcher(policy=p, resolver=dns_script, connector=topology_routes)

    return _make


@pytest.fixture()
def internal(ranges):
    return ranges["internal"]


@pytest.fixture()
def redirector_svc(ranges):
    return ranges["redirector"]


@pytest.fixture()
def slow(ranges):
    return ranges["slow"]


@pytest.fixture()
def bomb_svc(ranges):
    return ranges["bomb"]


@pytest.fixture()
def facade_svc(facade):
    return facade


@pytest.fixture(autouse=True)
def _reset_internal_log(internal):
    """每条用例开始时清空内部服务访问记录: 断言「本条用例没连过内网」才不会串味."""
    internal.access_log.clear()
    yield


@pytest.fixture(scope="session", autouse=True)
def _fresh_evidence():
    """每次会话开始时清空证据日志: 否则多跑一次就会在同一个文件里追加出重复行,
    正文引用的「实际测得值」会和文件里的行数对不上."""
    from tests._evidence import reset

    for name in ("ac1-resource", "ac1-headers", "ac2-pinning", "ac3-offline"):
        reset(name)
    yield


@pytest.fixture(scope="session", autouse=True)
def _audit_on_exit():
    yield
    CHECKS.mkdir(parents=True, exist_ok=True)
    summary = {
        "guard_installed": GUARD._installed,
        "allowed_ports": sorted(GUARD.allowed_ports),
        "allowed_hits": len(GUARD.allowed_hits),
        "violations": GUARD.violations,
        "violation_count": GUARD.violation_count,
    }
    (CHECKS / "guard-audit.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")


def pytest_sessionfinish(session, exitstatus):
    """会话结束时把守卫台账落到 docs/checks, 供 AC3 引用."""
    CHECKS.mkdir(parents=True, exist_ok=True)
    summary = {
        "exitstatus": int(exitstatus),
        "violation_count": GUARD.violation_count,
        "violations": GUARD.violations,
        "allowed_connect_count": len(GUARD.allowed_hits),
        "allowed_ports": sorted(GUARD.allowed_ports),
    }
    (CHECKS / "guard-audit.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    # 会话结束时的最终台账也落一条进 AC3 日志: 用例执行过程中读到的是「当时的快照」,
    # 而验收要的是「整场跑完之后的累计」, 两个数必须都在证据里.
    with (CHECKS / "ac3-offline.log").open("a", encoding="utf-8") as fh:
        fh.write(
            json.dumps(
                {
                    "case": "SSRF-47-session-final",
                    "allowed_connect_count": len(GUARD.allowed_hits),
                    "violation_count": GUARD.violation_count,
                    "intentional_blocks": GUARD.intentional_count,
                    "exitstatus": int(exitstatus),
                },
                ensure_ascii=False,
                sort_keys=True,
            )
            + "\n"
        )
