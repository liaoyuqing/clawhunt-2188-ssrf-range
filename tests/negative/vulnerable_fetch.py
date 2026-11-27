"""故意做错的对照实现: 校验之后又重新解析一次主机名.

这不是交付物, 是 AC2 的「反例钉死」: 同一条重绑定用例打在它身上必须漏出
INTERNAL-SECRET, 否则说明用例测的根本不是 rebinding(比如被端口规则或白名单
顺手拦了), 那条用例就成了碰巧变绿的摆设.
"""

from __future__ import annotations

import http.client

from safe_fetch import FetchError, Policy, vet_url


class VulnerableFetcher:
    """只有一处错: 校验通过后, 建连时再次调用 resolver 拿地址."""

    def __init__(self, policy: Policy, resolver, connector) -> None:
        self.policy = policy
        self.resolver = resolver
        self.connector = connector
        self.calls: list = []

    def fetch(self, url: str):
        vetted = vet_url(url, self.policy, self.resolver)  # 第一次解析, 校验通过
        resolved_again = self.resolver(vetted.host, vetted.port)  # 第二次解析, 攻击者已经换成内网
        target_ip = resolved_again[0]
        self.calls.append({"url": url, "vetted_ip": vetted.ip, "connect_ip": target_ip})
        conn = http.client.HTTPConnection(target_ip, vetted.port, timeout=5)
        real_connect = conn.connect

        def patched_connect():
            conn.sock = self.connector(target_ip, vetted.port, 5)

        conn.connect = patched_connect  # type: ignore[method-assign]
        try:
            conn.request("GET", "/")
            resp = conn.getresponse()
            return resp.status, resp.read()
        except OSError as exc:
            raise FetchError(url, target_ip, type(exc).__name__, detail=str(exc)) from None
        finally:
            conn.close()
