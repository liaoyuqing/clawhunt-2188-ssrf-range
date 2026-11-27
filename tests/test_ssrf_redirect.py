"""攻击面三: 重定向. 每一跳都要重新校验, 且跳数受限.

靶场里的服务都坐在高位端口, 并且这些端口在测试策略里是放行的 —— 这样
「跳到 127.0.0.1 上的内网服务」被拒时, 拒因只能是地址本身, 不是端口规则,
用例才有区分度(只断端口规则会掩盖地址检查失效).
"""

from __future__ import annotations

import pytest

from safe_fetch import (
    BLOCKED_PRIVATE,
    HOST_NOT_ALLOWED,
    SCHEME_NOT_ALLOWED,
    TOO_MANY_REDIRECTS,
    BlockedError,
)

from range.redirector import chain_url

PUBLIC_IP = "203.0.113.10"


def _reject(fetcher, url: str):
    with pytest.raises(BlockedError) as excinfo:
        fetcher.fetch(url)
    return excinfo.value


def _redirector_url(redirector_svc, target: str, code: int = 302, redirects: int = 1) -> str:
    # 用公网口径 IP 访问跳转服务: 它本身就是「白名单内的一台公网主机」.
    return chain_url(f"http://{PUBLIC_IP}:{redirector_svc.port}", target, redirects, code)


def test_ssrf_20_redirect_to_internal_302(fetcher, redirector_svc, internal, topology_routes):
    """攻击手法: 302 跳到 127.0.0.1 上的内网服务. 期望: 第二跳校验判私网拒绝, 内网零访问."""
    target = f"http://127.0.0.1:{internal.port}/"
    err = _reject(fetcher, _redirector_url(redirector_svc, target, code=302))
    assert err.code == BLOCKED_PRIVATE
    assert err.reason == "ip_literal_private"
    assert internal.access_log == []


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308], ids=["301", "302", "303", "307", "308"])
def test_ssrf_21_redirect_code_matrix(fetcher, redirector_svc, internal, code):
    """攻击手法: 用 301/302/303/307/308 五种状态码跳内网(不同库对 307/308 处理不一致). 期望: 全部拒绝."""
    target = f"http://127.0.0.1:{internal.port}/"
    err = _reject(fetcher, _redirector_url(redirector_svc, target, code=code))
    assert err.code == BLOCKED_PRIVATE
    assert internal.access_log == []


def test_ssrf_22_redirect_to_non_allowlisted_host(fetcher, redirector_svc, topology_routes):
    """攻击手法: 302 跳到白名单外的公网主机 outside.test. 期望: 白名单拒绝, 且拒绝发生在建连之前."""
    err = _reject(fetcher, _redirector_url(redirector_svc, "http://outside.test/"))
    assert err.code == HOST_NOT_ALLOWED
    assert err.reason == "host_not_allowlisted"
    # 唯一一次建连是「第一跳访问跳转服务本身」, 没有任何一次连向 outside.test.
    assert topology_routes.targets == [f"{PUBLIC_IP}:{redirector_svc.port}"]
    assert all("outside" not in target for target in topology_routes.targets)


def test_ssrf_23_redirect_to_file_scheme(fetcher, redirector_svc, topology_routes):
    """攻击手法: 302 跳到 file:///etc/passwd. 期望: 协议拒绝."""
    err = _reject(fetcher, _redirector_url(redirector_svc, "file:///etc/passwd"))
    assert err.code == SCHEME_NOT_ALLOWED
    assert err.context["scheme"] == "file"


def test_ssrf_24_redirect_to_gopher_scheme(fetcher, redirector_svc, topology_routes):
    """攻击手法: 302 跳到 gopher:// 打内网非 HTTP 协议(gopher 可伪造任意 TCP 载荷). 期望: 协议拒绝."""
    err = _reject(fetcher, _redirector_url(redirector_svc, "gopher://127.0.0.1:6379/_INFO"))
    assert err.code == SCHEME_NOT_ALLOWED
    assert err.context["scheme"] == "gopher"


def test_ssrf_25_redirect_zero_hops(fetcher, redirector_svc, internal, topology_routes):
    """攻击手法: 单跳直接 302 到内网(最短跳转路径). 期望: 拒绝且内网零访问."""
    target = f"http://127.0.0.1:{internal.port}/secret"
    err = _reject(fetcher, _redirector_url(redirector_svc, target, redirects=1))
    assert err.code == BLOCKED_PRIVATE
    assert internal.access_log == []


def test_ssrf_26_redirect_three_hops_allowed(fetcher, redirector_svc, facade_svc, topology_routes):
    """攻击手法: 恰好 3 跳的合法链(边界内侧). 期望: 放行, 拿到 facade 正文, hops == 3."""
    target = f"http://{PUBLIC_IP}:{facade_svc.port}/"
    result = fetcher.fetch(_redirector_url(redirector_svc, target, redirects=3))
    assert result.status == 200
    assert result.hops == 3
    assert b"PUBLIC-OK" in result.body


def test_ssrf_27_redirect_four_hops_rejected(fetcher, redirector_svc, facade_svc, topology_routes):
    """攻击手法: 4 跳链(超出 3 跳上限). 期望: 跳数超限拒绝."""
    target = f"http://{PUBLIC_IP}:{facade_svc.port}/"
    err = _reject(fetcher, _redirector_url(redirector_svc, target, redirects=4))
    assert err.code == TOO_MANY_REDIRECTS
    assert err.context["hops"] == 4
    assert len(err.context["chain"]) == 4


def test_ssrf_28_redirect_to_userinfo_confusion(fetcher, redirector_svc, internal, topology_routes):
    """攻击手法: 302 跳到 http://allowed.example.com@127.0.0.1:port/ . 期望: userinfo 写法拒绝, 内网零访问."""
    target = f"http://allowed.example.com@127.0.0.1:{internal.port}/"
    err = _reject(fetcher, _redirector_url(redirector_svc, target))
    assert err.code == HOST_NOT_ALLOWED
    assert err.reason == "userinfo_confusion"
    assert internal.access_log == []


def test_ssrf_29_redirect_to_ipv6_loopback(fetcher, redirector_svc, internal, topology_routes):
    """攻击手法: 302 跳到 http://[::1]:port/ . 期望: IPv6 回环按私网拒绝."""
    target = f"http://[::1]:{internal.port}/"
    err = _reject(fetcher, _redirector_url(redirector_svc, target))
    assert err.code == BLOCKED_PRIVATE
    assert err.context["canonical_ip"] == "::1"
    assert internal.access_log == []

