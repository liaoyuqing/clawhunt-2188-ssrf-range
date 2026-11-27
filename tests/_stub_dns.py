"""桩 DNS: 一个带脚本的解析器, 每次调用按脚本吐地址, 不碰真 DNS.

为什么不用 dnslib 起真 UDP 服务: 真实 DNS 服务要占用 53 端口、要处理包编码,
而本单要断言的是「safe_fetch 拿哪一份解析结果去建连」. 直接在 resolver 这个注入点
按脚本返回地址, 既能让「第一次公网、第二次内网」精确发生, 又能数清解析次数.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class StubDNS:
    """域名 -> 地址脚本. 脚本用尽后重复最后一组(便于断言「多余解析」)."""

    scripts: dict = field(default_factory=dict)
    calls: list = field(default_factory=list)
    default: list = field(default_factory=lambda: ["203.0.113.10"])

    def set_host(self, host: str, answers: list) -> "StubDNS":
        self.scripts[host.lower()] = {"answers": [list(a) for a in answers], "index": 0}
        return self

    def __call__(self, host: str, port: int) -> list:
        key = host.lower().rstrip(".")
        self.calls.append({"host": key, "port": port})
        entry = self.scripts.get(key)
        if entry is None:
            return list(self.default)
        answers = entry["answers"]
        index = min(entry["index"], len(answers) - 1)
        entry["index"] = index + 1
        return list(answers[index])

    def resolve_count(self, host: str) -> int:
        key = host.lower().rstrip(".")
        return sum(1 for call in self.calls if call["host"] == key)

    @property
    def total_calls(self) -> int:
        return len(self.calls)
