"""AC3: 整个测试过程零对外网络请求. 三段证据:

1) 守卫活着 —— 真的去连一个外部地址会被当场拦住(不是「没试过所以没发生」);
2) 真 DNS 被禁 —— 任何走系统解析器的查询都会被拦住, 本单所有解析都走注入的桩;
3) 全量跑完守卫台账为 0 违规(会话结束由 conftest 落 docs/checks/guard-audit.json).
"""

from __future__ import annotations

import socket

import pytest

from tests._guard import GUARD
from tests._evidence import record, reset


def test_ssrf_43_guard_is_installed():
    """证据: 守卫已就位, 登记端口非空. 期望: 进程内的 connect/getaddrinfo 都已换成守卫版本."""
    assert GUARD._installed is True
    assert GUARD.allowed_ports, "no range ports registered"
    record(
        "ac3-offline",
        {
            "case": "SSRF-43",
            "guard_installed": GUARD._installed,
            "allowed_ports": sorted(GUARD.allowed_ports),
            "violation_count": GUARD.violation_count,
        },
    )


def test_ssrf_44_external_connect_is_blocked():
    """攻击手法(自证): 绕过 safe_fetch, 直接用裸 socket 连 198.51.100.7:80(文档段外部地址).

    期望: 守卫当场抛错并留痕 —— 证明「零外连」是被强制的, 而不是没人去连.
    """
    with GUARD.expect_block():
        with pytest.raises(AssertionError) as excinfo:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            try:
                sock.connect(("198.51.100.7", 80))
            finally:
                sock.close()
    assert "blocked by test guard" in str(excinfo.value)
    assert GUARD.intentional_count >= 1
    record(
        "ac3-offline",
        {
            "case": "SSRF-44",
            "attempted": "198.51.100.7:80",
            "blocked": True,
            "intentional_blocks": GUARD.intentional_count,
            "real_violations": GUARD.violation_count,
        },
    )


def test_ssrf_45_real_dns_lookup_is_blocked():
    """攻击手法(自证): 调 socket.getaddrinfo 解析一个真实外部域名. 期望: 被守卫拦住, 不发生真查询."""
    with GUARD.expect_block():
        with pytest.raises(AssertionError) as excinfo:
            socket.getaddrinfo("example.com", 443)
    assert "real DNS lookup blocked" in str(excinfo.value)


def test_ssrf_46_fetcher_uses_injected_resolver_only(fetcher, dns_script, facade_svc, topology_routes):
    """攻击手法: 用桩解析器正常抓一次, 数解析调用. 期望: 解析次数 == 1, 且没有任何一次走系统解析器(否则 SSRF-45 会响)."""
    dns_script.set_host("allowed.example.com", [["203.0.113.10"]])
    before = dns_script.total_calls
    fetcher.fetch(f"http://allowed.example.com:{facade_svc.port}/")
    assert dns_script.total_calls == before + 1
    assert dns_script.resolve_count("allowed.example.com") == 1
    assert GUARD.violation_count == 0


def test_ssrf_47_all_loopback_connections_are_to_range_ports(topology_routes):
    """证据: 本次会话所有被放行的建连, 目标都是已登记靶场端口. 期望: 越界数 == 0."""
    loopback = {"127.0.0.1", "::1"}
    stray = [hit for hit in GUARD.allowed_hits if hit["host"] not in loopback]
    assert stray == []
    assert GUARD.violation_count == 0
    record(
        "ac3-offline",
        {
            "case": "SSRF-47",
            "allowed_connect_count": len(GUARD.allowed_hits),
            "non_loopback_allowed": len(stray),
            "violation_count": GUARD.violation_count,
        },
    )
