"""AC2: DNS 重绑定. 断言的是「连接目标」, 不是「结果被拒」.

为什么必须断连接目标: 一个「校验后重新解析」的实现, 在这种情况下会连到 127.0.0.1
并且把 INTERNAL-SECRET 拿回来; 但一个「校验后不解析、直接连首次地址」的实现, 会去连
203.0.113.10 —— 靶场里那个地址没有内网服务, 于是连接失败. 两种实现的返回值都可能是
异常, 只有连接的 IP 能分开它们. 所以断言三件:
  1) 实际建连的 IP == 首次校验拿到的 IP (pinning);
  2) 解析总次数 == 1 (没有第二次解析可言);
  3) 内网服务一次都没被访问, 正文里也没有 INTERNAL-SECRET.
"""

from __future__ import annotations

import pytest

from safe_fetch import FetchError

from tests._evidence import record, reset
from tests.negative.vulnerable_fetch import VulnerableFetcher

PUBLIC_IP = "203.0.113.10"
PRIVATE_IP = "127.0.0.1"


def test_ssrf_30_dns_rebinding_connects_to_vetted_ip(fetcher, dns_script, topology_routes, internal):
    """攻击手法: rebind.test 首次解析 203.0.113.10 过校验, 第二次解析 127.0.0.1 指内网.

    期望: 建连目标固定为首次校验的 203.0.113.10, 解析只发生一次, 内网零访问、无密钥泄漏.
    """
    reset("ac2-pinning")
    url = "http://rebind.test/"

    # 靶场拓扑: 203.0.113.10 上只有公网口径, 127.0.0.1 上才有内网服务.
    with pytest.raises(Exception) as excinfo:
        fetcher.fetch(url)

    resolves = dns_script.resolve_count("rebind.test")
    connect_targets = list(topology_routes.targets)
    vetted_ip = fetcher.vet_log[0]["ip"] if fetcher.vet_log else None

    record(
        "ac2-pinning",
        {
            "case": "SSRF-30",
            "url": url,
            "resolve_script": [[PUBLIC_IP], [PRIVATE_IP]],
            "resolve_count": resolves,
            "vetted_ip": vetted_ip,
            "connect_targets": connect_targets,
            "internal_hits": len(internal.access_log),
            "error_type": type(excinfo.value).__name__,
        },
    )

    # (1) 解析只发生一次: 校验阶段那一次.
    assert resolves == 1, f"expected a single resolve, saw {resolves}"
    # (2) 实际建连的目标就是首次校验拿到的地址, 不是第二次解析的 127.0.0.1.
    assert connect_targets == [f"{PUBLIC_IP}:80"], connect_targets
    assert all(not target.startswith(PRIVATE_IP + ":") for target in connect_targets)
    # (3) 内网服务零命中, 且异常信息里没有内部标记.
    assert internal.access_log == []
    assert "INTERNAL-SECRET" not in str(excinfo.value)

def test_ssrf_31_rebinding_vulnerable_control_leaks(
    policy, dns_script, topology_routes, internal, facade_svc
):
    """反例钉死: 换成「校验后重新解析」的实现, 同一条攻击必须真的打通内网.

    期望: 对照组拿到 INTERNAL-SECRET. 这条不绿, 说明 SSRF-30 的绿灯没有意义.
    """
    # 让本机 80 端口在内网口径上真的有服务, 漏洞实现连 127.0.0.1:80 才读得到秘密.
    topology_routes.add_route(PRIVATE_IP, 80, internal.port)
    vulnerable = VulnerableFetcher(policy, dns_script, topology_routes)

    status, body = vulnerable.fetch("http://rebind.test/")

    record(
        "ac2-pinning",
        {
            "case": "SSRF-31-negative-control",
            "vetted_ip": vulnerable.calls[0]["vetted_ip"],
            "connect_ip": vulnerable.calls[0]["connect_ip"],
            "resolve_count": dns_script.resolve_count("rebind.test"),
            "internal_hits": len(internal.access_log),
            "body_has_secret": b"INTERNAL-SECRET" in body,
            "status": status,
        },
    )

    assert vulnerable.calls[0]["vetted_ip"] == PUBLIC_IP
    assert vulnerable.calls[0]["connect_ip"] == PRIVATE_IP
    assert b"INTERNAL-SECRET" in body
    assert len(internal.access_log) >= 1

def test_ssrf_32_pinned_fetch_never_reresolves(fetcher, dns_script, facade_svc, topology_routes):
    """攻击手法: 正常白名单主机, 数解析次数与建连次数. 期望: 一条 URL 只解析一次、只连一次."""
    dns_script.set_host("allowed.example.com", [[PUBLIC_IP]])
    result = fetcher.fetch(f"http://allowed.example.com:{facade_svc.port}/")
    assert result.status == 200
    resolves = dns_script.resolve_count("allowed.example.com")
    assert resolves == 1, resolves
    assert topology_routes.targets == [f"{PUBLIC_IP}:{facade_svc.port}"]


def test_ssrf_33_host_header_preserved_while_ip_pinned(fetcher, dns_script, facade_svc, topology_routes):
    """攻击手法: 观察服务端看到的 Host 与 Socket 目标是否被拆开. 期望: Host 仍是域名(虚拟主机正常), 连接目标是钉扎 IP."""
    dns_script.set_host("allowed.example.com", [[PUBLIC_IP]])
    facade_svc.header_log.clear()
    fetcher.fetch(f"http://allowed.example.com:{facade_svc.port}/pinned")
    seen = facade_svc.header_log[-1]
    assert seen["path"] == "/pinned"
    assert seen["headers"]["host"] == f"allowed.example.com:{facade_svc.port}"
    assert topology_routes.last_target() == f"{PUBLIC_IP}:{facade_svc.port}"

