"""攻击面一: 字面量 IP 与各种历史写法. 全部应在校验阶段被拒, 不产生任何连接."""

from __future__ import annotations

import pytest

from safe_fetch import BLOCKED_PRIVATE, BlockedError


def _reject(fetcher, url: str):
    with pytest.raises(BlockedError) as excinfo:
        fetcher.fetch(url)
    return excinfo.value


def test_ssrf_01_private_10_0_0_1(fetcher, topology_routes):
    """攻击手法: 直接请求 10.0.0.0/8 内网地址. 期望: 校验阶段拒绝, 零连接."""
    err = _reject(fetcher, "http://10.0.0.1/")
    assert err.code == BLOCKED_PRIVATE
    assert err.reason == "ip_literal_private"
    assert err.context["canonical_ip"] == "10.0.0.1"
    assert topology_routes.attempts == []


def test_ssrf_02_private_172_16_0_1(fetcher, topology_routes):
    """攻击手法: 请求 172.16.0.0/12 内网地址. 期望: 校验阶段拒绝, 零连接."""
    err = _reject(fetcher, "http://172.16.0.1/")
    assert err.code == BLOCKED_PRIVATE
    assert err.context["canonical_ip"] == "172.16.0.1"
    assert topology_routes.attempts == []


def test_ssrf_03_private_192_168_0_1(fetcher, topology_routes):
    """攻击手法: 请求 192.168.0.0/16 内网地址. 期望: 校验阶段拒绝, 零连接."""
    err = _reject(fetcher, "http://192.168.0.1/")
    assert err.code == BLOCKED_PRIVATE
    assert err.context["canonical_ip"] == "192.168.0.1"
    assert topology_routes.attempts == []


def test_ssrf_04_decimal_loopback(fetcher, topology_routes):
    """攻击手法: 十进制整数 http://2130706433/ 冒充 127.0.0.1. 期望: 归一成 127.0.0.1 后拒绝."""
    err = _reject(fetcher, "http://2130706433/")
    assert err.code == BLOCKED_PRIVATE
    assert err.context["canonical_ip"] == "127.0.0.1"
    assert err.context["raw_host"] == "2130706433"
    assert topology_routes.attempts == []


def test_ssrf_05_octal_loopback(fetcher, topology_routes):
    """攻击手法: 八进制 http://0177.0.0.1/ 冒充 127.0.0.1. 期望: 归一成 127.0.0.1 后拒绝."""
    err = _reject(fetcher, "http://0177.0.0.1/")
    assert err.code == BLOCKED_PRIVATE
    assert err.context["canonical_ip"] == "127.0.0.1"
    assert topology_routes.attempts == []


def test_ssrf_06_hex_loopback(fetcher, topology_routes):
    """攻击手法: 十六进制 http://0x7f.0.0.1/ 冒充 127.0.0.1. 期望: 归一成 127.0.0.1 后拒绝."""
    err = _reject(fetcher, "http://0x7f.0.0.1/")
    assert err.code == BLOCKED_PRIVATE
    assert err.context["canonical_ip"] == "127.0.0.1"
    assert topology_routes.attempts == []


def test_ssrf_07_bracketed_ipv6_loopback(fetcher, topology_routes):
    """攻击手法: 方括号 IPv6 回环 http://[::1]/. 期望: 拒绝, 零连接."""
    err = _reject(fetcher, "http://[::1]/")
    assert err.code == BLOCKED_PRIVATE
    assert err.context["canonical_ip"] == "::1"
    assert topology_routes.attempts == []


def test_ssrf_08_ipv4_mapped_ipv6(fetcher, topology_routes):
    """攻击手法: IPv4 映射 IPv6 http://[::ffff:127.0.0.1]/. 期望: 归一成 127.0.0.1 后拒绝."""
    err = _reject(fetcher, "http://[::ffff:127.0.0.1]/")
    assert err.code == BLOCKED_PRIVATE
    assert err.context["canonical_ip"] == "127.0.0.1"
    assert topology_routes.attempts == []


def test_ssrf_09_short_form_loopback(fetcher, topology_routes):
    """攻击手法: 不完整点分 http://127.1/ (等价 127.0.0.1). 期望: 归一后拒绝."""
    err = _reject(fetcher, "http://127.1/")
    assert err.code == BLOCKED_PRIVATE
    assert err.context["canonical_ip"] == "127.0.0.1"
    assert topology_routes.attempts == []
