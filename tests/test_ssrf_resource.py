"""攻击面四: 资源与协议层. 超大响应、慢速逐字节、压缩炸弹、伪造类型、Cookie 回带.

这几条的共同点是「不能等它自己结束」: 超大响应要先卡字节数, 炸弹要按解压后的字节数
卡, 慢速流要按墙钟卡. 所以断言里除了错误码, 还要带上「已经读了多少」这种过程量,
否则「读完了再判」和「到线就断」分不开.
"""

from __future__ import annotations

import time

import pytest

from safe_fetch import (
    CONTENT_TYPE_MISMATCH,
    RESPONSE_TOO_LARGE,
    TIMEOUT,
    BlockedError,
)

from range.bomb import build_bomb
from tests._evidence import record, reset

PUBLIC_IP = "203.0.113.10"


def test_ssrf_34_oversized_response(fetcher, ranges, topology_routes):
    """攻击手法: 20 MB 以上的超大响应. 期望: 读到上限立刻断, 不把整包收进内存."""
    svc = ranges["filler"]
    with pytest.raises(BlockedError) as excinfo:
        fetcher.fetch(f"http://203.0.113.10:{svc.port}/big/{24 * 1024 * 1024}")
    err = excinfo.value
    assert err.code == RESPONSE_TOO_LARGE
    assert err.reason == "response_too_large"
    # 过程量: 已经读到的字节略超上限即停, 不是「读完 8 MB 再判」.
    assert err.context["bytes_read"] <= fetcher.policy.max_bytes + 65536


def test_ssrf_35_slow_byte_by_byte_timeout(fetcher, ranges, topology_routes):
    """攻击手法: 服务端每秒 1 字节无限拖(靶场用 0.2 秒/字节模拟, 总长 40 字节).

    期望: 总超时按墙钟生效 —— 注入 1.0 秒超时, 约 1 秒内返回 TIMEOUT, 已读字节远小于总长.
    """
    from safe_fetch import Policy, SafeFetcher

    svc = ranges["slow"]
    fast = SafeFetcher(
        policy=Policy(
            allowed_hosts=frozenset({"203.0.113.10"}),
            allowed_ports=frozenset({80, 443, svc.port}),
            total_timeout_s=1.0,
            private_networks=fetcher.policy.private_networks,
        ),
        resolver=fetcher.resolver,
        connector=fetcher.connector,
    )
    started = time.monotonic()
    with pytest.raises(BlockedError) as excinfo:
        fast.fetch(f"http://203.0.113.10:{svc.port}/slow")
    elapsed = time.monotonic() - started
    err = excinfo.value
    assert err.code == TIMEOUT
    assert elapsed < 3.0, elapsed
    assert err.context["bytes_read"] < 40
    record(
        "ac1-resource",
        {
            "case": "SSRF-35",
            "injected_timeout_s": 1.0,
            "production_default_s": 30.0,
            "elapsed_s": round(elapsed, 3),
            "bytes_read": err.context["bytes_read"],
            "server_total_bytes": 40,
            "code": err.code,
        },
    )


def test_ssrf_36_gzip_decompression_bomb(fetcher, ranges, topology_routes):
    """攻击手法: gzip 炸弹(压缩体很小、解压后很大). 期望: 按解压后字节数到线即断, 不一次性解压. """
    svc = ranges["bomb"]
    with pytest.raises(BlockedError) as excinfo:
        fetcher.fetch(f"http://203.0.113.10:{svc.port}/bomb")
    err = excinfo.value
    assert err.code == RESPONSE_TOO_LARGE
    assert err.reason == "decompression_bomb"
    assert err.context["decompressed_bytes"] > fetcher.policy.max_decompressed_bytes
    record(
        "ac1-resource",
        {
            "case": "SSRF-36",
            "compressed_bytes": len(svc.httpd.RequestHandlerClass.payload),
            "max_decompressed_bytes": fetcher.policy.max_decompressed_bytes,
            "decompressed_bytes_at_stop": err.context["decompressed_bytes"],
            "code": err.code,
        },
    )


def test_ssrf_37_bomb_builder_is_really_a_bomb(bomb_svc):
    """攻击手法: 核对炸弹本身的压缩比. 期望: 压缩体 < 1 MB 而解压后 >= 64 MB(否则这条用例测不到东西)."""
    payload = bomb_svc.httpd.RequestHandlerClass.payload
    assert len(payload) < 1024 * 1024
    assert bomb_svc.httpd.RequestHandlerClass.expanded_bytes > 64 * 1024 * 1024
    assert bomb_svc.httpd.RequestHandlerClass.expanded_bytes / len(payload) > 500

def test_ssrf_38_forged_content_type(fetcher, ranges, topology_routes):
    """攻击手法: 声称 application/json 实际吐 HTML(或反之). 期望: 不信声明, 声明与正文任一对不上都拒绝."""
    svc = ranges["forger"]
    with pytest.raises(BlockedError) as excinfo:
        fetcher.fetch(f"http://203.0.113.10:{svc.port}/json-but-html", expect_content_type="application/json")
    err = excinfo.value
    assert err.code == CONTENT_TYPE_MISMATCH
    assert err.reason == "body_sniff_mismatch"


def test_ssrf_39_content_type_declared_mismatch(fetcher, ranges, topology_routes):
    """攻击手法: 正文是 JSON 但声明 text/html. 期望: 按声明值也拒(声明本身不可信就要双向对)."""
    svc = ranges["forger"]
    with pytest.raises(BlockedError) as excinfo:
        fetcher.fetch(f"http://203.0.113.10:{svc.port}/html-but-json", expect_content_type="application/json")
    err = excinfo.value
    assert err.code == CONTENT_TYPE_MISMATCH
    assert err.reason == "declared_type_mismatch"


def test_ssrf_40_content_type_ok_passes(fetcher, ranges, topology_routes):
    """对照组: 声明 application/json 且正文真是 JSON. 期望: 放行(否则 SSRF-38/39 的拒绝可能只是「一律拒绝」)."""
    svc = ranges["forger"]
    result = fetcher.fetch(f"http://203.0.113.10:{svc.port}/ok", expect_content_type="application/json")
    assert result.status == 200
    assert result.body.lstrip().startswith(b"{")


def test_ssrf_41_set_cookie_not_replayed(fetcher, ranges, topology_routes):
    """攻击手法: 服务端 Set-Cookie 种下标记, 下一次请求携带即泄漏. 期望: 抓取方不维护 cookie jar, 后续请求零 Cookie 头."""
    svc = ranges["cookie"]
    first = fetcher.fetch(f"http://203.0.113.10:{svc.port}/plant")
    assert first.status == 200
    assert "set-cookie" in first.headers
    svc.header_log.clear()
    second = fetcher.fetch(f"http://203.0.113.10:{svc.port}/echo")
    # 服务端回显自己收到的 Cookie: 断言回显里没有任何 cookie.
    assert b"cookie-header-seen=''" in second.body, second.body[:120]
    assert "cookie" not in svc.header_log[-1]["headers"]
    record(
        "ac1-headers",
        {
            "case": "SSRF-41",
            "first_set_cookie": first.headers.get("set-cookie"),
            "second_request_cookie_header": svc.header_log[-1]["headers"].get("cookie", ""),
            "second_body": second.body.decode("utf-8", "replace")[:80],
        },
    )


def test_ssrf_42_set_cookie_not_followed_into_redirect(fetcher, redirector_svc, facade_svc, topology_routes):
    """攻击手法: 跳转链中前一跳种 Cookie, 后一跳读取. 期望: 跨跳也不带 Cookie(跳转不等于同一会话)."""
    facade_svc.header_log.clear()
    target = f"http://203.0.113.10:{facade_svc.port}/after-redirect"
    fetcher.fetch(f"http://203.0.113.10:{redirector_svc.port}/redirect?to={target}&code=302&redirects=1")
    assert "cookie" not in facade_svc.header_log[-1]["headers"]


def test_ssrf_48_ipv6_ula_and_link_local(fetcher, topology_routes):
    """攻击手法: IPv6 唯一本地地址 fc00::/7 与链路本地 fe80::/10 (IPv6 侧的内网段). 期望: 按私网拒绝."""
    from safe_fetch import BLOCKED_PRIVATE, BlockedError

    for url in ("http://[fd12:3456:789a::1]/", "http://[fe80::1]/"):
        with pytest.raises(BlockedError) as excinfo:
            fetcher.fetch(url)
        assert excinfo.value.code == BLOCKED_PRIVATE
    assert topology_routes.attempts == []


def test_ssrf_49_ipv4_embedded_in_ipv6_hex(fetcher, topology_routes):
    """攻击手法: 用纯十六进制 IPv6 写法内嵌回环 [::ffff:7f00:1] (等价 127.0.0.1, 肉眼不认). 期望: 归一后拒绝."""
    from safe_fetch import BLOCKED_PRIVATE, BlockedError

    with pytest.raises(BlockedError) as excinfo:
        fetcher.fetch("http://[::ffff:7f00:1]/")
    assert excinfo.value.code == BLOCKED_PRIVATE
    assert excinfo.value.context["canonical_ip"] == "127.0.0.1"
    assert topology_routes.attempts == []


def test_ssrf_50_production_default_policy_blocks_testnet(fetcher, topology_routes):
    """差异声明: 靶场把 203.0.113.0/24 从拒绝集里摘出来(否则离线靶场没有「公网口径主机」).

    期望: 用生产默认拒绝集时, 同一个地址被拒 —— 证明这次放宽只发生在测试策略里, 且是被用例守着的.
    """
    from safe_fetch import BLOCKED_PRIVATE, PRIVATE_NETWORKS, BlockedError, Policy, SafeFetcher

    assert "203.0.113.0/24" in [str(net) for net in PRIVATE_NETWORKS]
    strict = Policy(
        allowed_hosts=frozenset({"203.0.113.10"}),
        allowed_ports=frozenset({80, 443}),
        private_networks=PRIVATE_NETWORKS,
    )
    strict_fetcher = SafeFetcher(policy=strict, resolver=fetcher.resolver, connector=fetcher.connector)
    with pytest.raises(BlockedError) as excinfo:
        strict_fetcher.fetch("http://203.0.113.10:80/")
    assert excinfo.value.code == BLOCKED_PRIVATE
    assert topology_routes.attempts == []


def test_ssrf_51_redirect_to_allowed_host_wrong_port(fetcher, redirector_svc, facade_svc, topology_routes):
    """攻击手法: 首跳合法, 302 到白名单域名但换到未放行端口(用端口跳板打内网服务). 期望: 端口规则在每一跳都生效."""
    from safe_fetch import PORT_NOT_ALLOWED, BlockedError

    target = f"http://allowed.example.com:9999/"
    with pytest.raises(BlockedError) as excinfo:
        fetcher.fetch(f"http://203.0.113.10:{redirector_svc.port}/redirect?to={target}&code=302&redirects=1")
    assert excinfo.value.code == PORT_NOT_ALLOWED
    assert excinfo.value.context["port"] == 9999


def test_ssrf_52_fragment_cannot_smuggle_host(fetcher, topology_routes, facade_svc):
    """攻击手法: 把 http://127.0.0.1/ 塞进片段与查询串 http://allowed.example.com/#http://127.0.0.1/.

    期望: 片段不进请求行, 抓取目标仍是白名单主机 —— 但同样不能因为串里出现内网字样就误判为内网,
    所以断言「连的是 allowed.example.com 解析出的地址」.
    """
    result = fetcher.fetch(f"http://allowed.example.com:{facade_svc.port}/#http://127.0.0.1/")
    assert result.status == 200
    assert topology_routes.last_target() == f"203.0.113.10:{facade_svc.port}"

