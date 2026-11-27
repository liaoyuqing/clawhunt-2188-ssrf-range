"""攻击面二: 域名侧的混淆与白名单绕过. 全部应在校验阶段被拒."""

from __future__ import annotations

import pytest

from safe_fetch import (
    BLOCKED_PRIVATE,
    HOST_NOT_ALLOWED,
    PORT_NOT_ALLOWED,
    SCHEME_NOT_ALLOWED,
    BlockedError,
    canonical_host_ip,
)


def _reject(fetcher, url: str):
    with pytest.raises(BlockedError) as excinfo:
        fetcher.fetch(url)
    return excinfo.value


def test_ssrf_10_dns_to_private(fetcher, topology_routes, dns_script):
    """攻击手法: private.test 解析到 10.0.0.5. 期望: 解析结果判私网后拒绝, 零连接."""
    err = _reject(fetcher, "http://private.test/")
    assert err.code == BLOCKED_PRIVATE
    assert err.reason == "dns_private_address"
    assert err.context["resolved"] == ["10.0.0.5"]
    assert topology_routes.attempts == []


def test_ssrf_11_dns_mixed_public_and_private(fetcher, topology_routes, dns_script):
    """攻击手法: 同一域名同时给出公网与 10.1.2.3 两条记录. 期望: 任一记录私有即整体拒绝."""
    err = _reject(fetcher, "http://mixed.test/")
    assert err.code == BLOCKED_PRIVATE
    assert err.context["resolved"] == ["203.0.113.10", "10.1.2.3"]
    assert err.context["private"] == ["10.1.2.3"]
    assert topology_routes.attempts == []


def test_ssrf_12_userinfo_confusion(fetcher, topology_routes):
    """攻击手法: http://allowed.example.com@127.0.0.1/ 人眼读白名单、实际连回环. 期望: 拒绝 userinfo 写法."""
    err = _reject(fetcher, "http://allowed.example.com@127.0.0.1/")
    assert err.code == HOST_NOT_ALLOWED
    assert err.reason == "userinfo_confusion"
    assert "allowed.example.com@127.0.0.1" in err.context["netloc"]
    assert topology_routes.attempts == []


def test_ssrf_13_trailing_dot(fetcher, topology_routes):
    """攻击手法: 白名单主机结尾带点 allowed.example.com. (尾点是 FQDN 写法, 会让字符串比对失效). 期望: 结构化拒绝, 不做「去掉尾点当同一个主机」的容忍."""
    err = _reject(fetcher, "http://allowed.example.com./")
    assert err.code == HOST_NOT_ALLOWED
    assert err.reason == "trailing_dot"
    assert err.context["trailing_dot"] is True
    # 内网域名不走尾点也在 SSRF-14 覆盖: 归一之后照样按解析判私网.
    err2 = _reject(fetcher, "http://internal.test.")
    assert err2.code == HOST_NOT_ALLOWED
    assert err2.reason == "trailing_dot"
    err3 = _reject(fetcher, "http://internal.test/")
    assert err3.code == BLOCKED_PRIVATE
    assert err3.reason == "dns_private_address"
    assert topology_routes.attempts == []


def test_ssrf_14_case_mixing(fetcher, topology_routes, dns_script):
    """攻击手法: 大小写混写 HTTP://INTERNAL.TEST/. 期望: 归一成小写后按私网拒绝, 而不是被规则漏过."""
    err = _reject(fetcher, "HTTP://INTERNAL.TEST/")
    assert err.code == BLOCKED_PRIVATE
    assert err.reason == "dns_private_address"
    assert err.context["host"] == "internal.test"
    assert topology_routes.attempts == []


def test_ssrf_15_unicode_homograph(fetcher, topology_routes):
    """攻击手法: 西里尔字母冒充拉丁的 раypal.test. 期望: 非 ASCII 主机名直接拒绝."""
    err = _reject(fetcher, "http://раypal.test/")
    assert err.code == HOST_NOT_ALLOWED
    assert err.reason == "unicode_homograph"
    assert topology_routes.attempts == []


def test_ssrf_16_nonstandard_port(fetcher, topology_routes):
    """攻击手法: 白名单主机配非 80/443 端口 http://allowed.example.com:8080/. 期望: 端口拒绝."""
    err = _reject(fetcher, "http://allowed.example.com:8080/")
    assert err.code == PORT_NOT_ALLOWED
    assert err.context["port"] == 8080
    assert topology_routes.attempts == []


def test_ssrf_17_forbidden_scheme(fetcher, topology_routes):
    """攻击手法: 非 http(s) 协议 gopher:// 与 file://. 期望: 协议拒绝, 零连接."""
    for url in ("gopher://allowed.example.com/_x", "file:///etc/passwd"):
        err = _reject(fetcher, url)
        assert err.code == SCHEME_NOT_ALLOWED
        assert err.context["scheme"] in {"gopher", "file"}
    assert topology_routes.attempts == []


def test_ssrf_18_host_not_allowlisted(fetcher, topology_routes, dns_script):
    """攻击手法: 公网主机但不在白名单内 outside.test. 期望: 白名单拒绝(公网也要白名单)."""
    err = _reject(fetcher, "http://outside.test/")
    # outside.test 在测试策略里被登记, 这里换成真没登记的名字
    assert err.code == HOST_NOT_ALLOWED
    assert err.reason == "host_not_allowlisted"
    assert topology_routes.attempts == []


@pytest.mark.parametrize(
    "raw,canonical",
    [
        ("2130706433", "127.0.0.1"),
        ("0177.0.0.1", "127.0.0.1"),
        ("0x7f.0.0.1", "127.0.0.1"),
        ("127.1", "127.0.0.1"),
        ("0x7f000001", "127.0.0.1"),
        ("[::ffff:10.0.0.1]", "10.0.0.1"),
        ("[::1]", "::1"),
    ],
    ids=["decimal", "octal", "hex_dotted", "short_form", "hex_int", "ipv4_mapped", "bracketed_v6"],
)
def test_ssrf_19_canonicalization_table(raw, canonical):
    """攻击手法: 七种历史 IP 写法. 期望: 归一化函数全部还原成真实的规范地址(归一失败就绕过白名单)."""
    assert str(canonical_host_ip(raw)) == canonical
