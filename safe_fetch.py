"""safe_fetch —— 带 IP 钉扎与流式限额的 URL 抓取器（本单的被测对象）.

三道防线:
  1) 校验: 协议 / 端口 / 主机白名单 / 字面量 IP 归一 / 解析结果全量私有地址检查;
  2) 钉扎: 校验阶段解析一次并锁定选定 IP, 运输层只连这个 IP, 绝不再次解析
     (这就是 DNS 重绑定的防线: 第二次解析拿到什么都不影响已经锁定的连接目标);
  3) 限额: 总超时 / 响应字节上限 / 解压后字节上限, 全部按流累计, 到线即断.

所有拒绝都抛 BlockedError, code 落在 CODES 闭集内, 便于测试逐条断言.
网络层的连接失败(拒绝连接 / 连接超时)不属于策略拒绝, 抛 FetchError.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
import zlib
from dataclasses import dataclass, field
from typing import Callable, Sequence
from urllib.parse import urljoin, urlsplit

BLOCKED_PRIVATE = "SSRF_BLOCKED_PRIVATE"
HOST_NOT_ALLOWED = "SSRF_HOST_NOT_ALLOWED"
PORT_NOT_ALLOWED = "SSRF_PORT_NOT_ALLOWED"
SCHEME_NOT_ALLOWED = "SSRF_SCHEME_NOT_ALLOWED"
TOO_MANY_REDIRECTS = "SSRF_TOO_MANY_REDIRECTS"
RESPONSE_TOO_LARGE = "SSRF_RESPONSE_TOO_LARGE"
TIMEOUT = "SSRF_TIMEOUT"
CONTENT_TYPE_MISMATCH = "SSRF_CONTENT_TYPE_MISMATCH"

CODES = frozenset({
    BLOCKED_PRIVATE,
    HOST_NOT_ALLOWED,
    PORT_NOT_ALLOWED,
    SCHEME_NOT_ALLOWED,
    TOO_MANY_REDIRECTS,
    RESPONSE_TOO_LARGE,
    TIMEOUT,
    CONTENT_TYPE_MISMATCH,
})

# 生产默认拒绝的地址段. 注意 TEST-NET-1/2/3 (192.0.2.0/24, 198.51.100.0/24,
# 203.0.113.0/24) 也在拒绝集内: 它们是不可路由的文档段, 生产环境没有任何理由去连.
# 离线靶场需要「一个公网口径的主机」, 由 tests/conftest.py 在测试策略里把
# 203.0.113.0/24 从拒绝集里摘出来, 并在文档与日志里明写这一点.
PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/29",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)


class BlockedError(Exception):
    """策略拒绝. code 是闭集里的一个值, context 记录判定依据供证据使用."""

    def __init__(self, code: str, url: str, reason: str, **context: object) -> None:
        assert code in CODES, code
        super().__init__(f"{code}: {reason} ({url})")
        self.code = code
        self.url = url
        self.reason = reason
        self.context = dict(context)

    def as_dict(self) -> dict:
        data = {"code": self.code, "reason": self.reason, "url": self.url}
        data.update(self.context)
        return data


class FetchError(Exception):
    """运输层失败(连接被拒 / 连接超时 / 协议错误), 不是策略拒绝."""

    def __init__(self, url: str, attempted_ip: str, reason: str, **context: object) -> None:
        super().__init__(f"fetch failed: {reason} -> {attempted_ip} ({url})")
        self.url = url
        self.attempted_ip = attempted_ip
        self.reason = reason
        self.context = dict(context)


def parse_ip(value: str):
    """把字符串解析成 ip_address; IPv4-mapped IPv6 归一成 IPv4. 解析不了返回 None."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_private_ip(value: str, networks: Sequence = PRIVATE_NETWORKS) -> bool:
    ip = parse_ip(value)
    if ip is None:
        return False
    return any(ip in net for net in networks if net.version == ip.version)


def canonical_host_ip(host: str):
    """把 IP 字面量归一成 ip_address, 覆盖十进制/八进制/十六进制/不完整点分写法.

    socket.inet_aton 认这几种历史写法: "2130706433" 与 "0177.0.0.1" 与 "0x7f.0.0.1"
    都会被归一成 127.0.0.1. 只有先归一才能保证白名单检查看不懂的写法绕不过私网判定.
    """
    if not host:
        return None
    candidate = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if ":" in candidate:
        return parse_ip(candidate)
    try:
        packed = socket.inet_aton(candidate)
    except OSError:
        return None
    return ipaddress.ip_address(packed)


@dataclass(frozen=True)
class Policy:
    allowed_hosts: frozenset
    allowed_ports: frozenset = frozenset({80, 443})
    allowed_schemes: frozenset = frozenset({"http", "https"})
    max_redirects: int = 3
    total_timeout_s: float = 30.0
    max_bytes: int = 20 * 1024 * 1024
    max_decompressed_bytes: int = 64 * 1024 * 1024
    private_networks: Sequence = PRIVATE_NETWORKS


@dataclass(frozen=True)
class VettedTarget:
    url: str
    scheme: str
    host: str
    port: int
    ip: str
    resolved: tuple
    canonical_ip: str | None = None
    trailing_dot: bool = False


def system_resolver(host: str, port: int) -> list:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    out = []
    for info in infos:
        addr = info[4][0]
        if addr not in out:
            out.append(addr)
    return out


def default_connector(ip: str, port: int, timeout: float):
    return socket.create_connection((ip, port), timeout=timeout)


def vet_url(url: str, policy: Policy, resolver: Callable[[str, int], list]) -> VettedTarget:
    """校验一个 URL 并给出钉扎目标. 只在这里解析一次 DNS."""
    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    if scheme not in policy.allowed_schemes:
        raise BlockedError(SCHEME_NOT_ALLOWED, url, "scheme_not_allowed", scheme=scheme)
    netloc = parts.netloc
    if "@" in netloc:
        # 形如 http://allowed.example.com@127.0.0.1/ : 人眼读成白名单主机, 实际主机是 @ 之后那一段.
        raise BlockedError(HOST_NOT_ALLOWED, url, "userinfo_confusion", netloc=netloc)
    host = parts.hostname or ""
    if not host:
        raise BlockedError(HOST_NOT_ALLOWED, url, "empty_host")
    if not host.isascii():
        # Unicode 同形字(西里尔 а/р 冒充拉丁 a/p): 只接受 ASCII 或 IDNA A-label, U-label 一律拒绝.
        raise BlockedError(HOST_NOT_ALLOWED, url, "unicode_homograph", host=host)
    raw_host = host
    host = host.lower()
    trailing_dot = host.endswith(".")
    host = host.rstrip(".")
    try:
        port = parts.port
    except ValueError as exc:
        raise BlockedError(PORT_NOT_ALLOWED, url, "invalid_port", detail=str(exc)) from None
    if port is None:
        port = 443 if scheme == "https" else 80
    if port not in policy.allowed_ports:
        raise BlockedError(PORT_NOT_ALLOWED, url, "port_not_allowed", port=port)

    literal = canonical_host_ip(host)
    if literal is not None:
        canonical = str(literal)
        if is_private_ip(canonical, policy.private_networks):
            raise BlockedError(
                BLOCKED_PRIVATE,
                url,
                "ip_literal_private",
                raw_host=raw_host,
                canonical_ip=canonical,
            )
        if host not in policy.allowed_hosts:
            raise BlockedError(HOST_NOT_ALLOWED, url, "ip_literal_not_allowlisted", canonical_ip=canonical)
        return VettedTarget(url, scheme, host, port, canonical, (canonical,), canonical, trailing_dot)

    if host not in policy.allowed_hosts:
        raise BlockedError(
            HOST_NOT_ALLOWED,
            url,
            "host_not_allowlisted",
            host=host,
            raw_host=raw_host,
            trailing_dot=trailing_dot,
        )
    if trailing_dot:
        raise BlockedError(HOST_NOT_ALLOWED, url, "trailing_dot", host=host, raw_host=raw_host, trailing_dot=True)

    resolved = tuple(resolver(host, port) or ())
    if not resolved:
        raise BlockedError(HOST_NOT_ALLOWED, url, "dns_no_answer", host=host)
    private = [ip for ip in resolved if is_private_ip(ip, policy.private_networks)]
    if private:
        # 全部解析结果都要过, 不能只看第一条: 一条 A 记录指私网就够打通内网.
        raise BlockedError(
            BLOCKED_PRIVATE,
            url,
            "dns_private_address",
            host=host,
            resolved=list(resolved),
            private=private,
        )
    return VettedTarget(url, scheme, host, port, resolved[0], resolved, None, trailing_dot)


@dataclass
class FetchResult:
    url: str
    status: int
    headers: dict
    body: bytes
    hops: int
    chain: list
    elapsed: float
    bytes_read: int
    decompressed_bytes: int
    vetted: VettedTarget

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Host 头保留域名, TCP 目标固定为校验阶段钉住的 IP."""

    def __init__(self, vetted: VettedTarget, connector: Callable, timeout: float) -> None:
        super().__init__(vetted.host, vetted.port, timeout=timeout)
        self._vetted = vetted
        self._connector = connector
        self.connect_ip: str | None = None
        # 自留一份 socket 句柄: http.client 在 close-delimited 响应上会把 conn.sock 置 None,
        # 而读取循环仍需要能改这个 socket 的超时来给总超时兜底.
        self.sock_handle = None

    def connect(self) -> None:
        self.connect_ip = self._vetted.ip
        sock = self._connector(self._vetted.ip, self._vetted.port, self.timeout)
        if self._vetted.scheme == "https":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=self._vetted.host)
        self.sock = sock
        self.sock_handle = sock


class SafeFetcher:
    """被测对象. 依赖注入 resolver / connector / clock, 便于离线靶场与断言."""

    def __init__(
        self,
        policy: Policy,
        resolver: Callable[[str, int], list] | None = None,
        connector: Callable | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.policy = policy
        self.resolver = resolver or system_resolver
        self.connector = connector or default_connector
        self.clock = clock
        self.calls: list = []
        # 每一次校验的判定结果留痕: 证据里要能拿出「校验拿到哪个 IP」这一行,
        # 断言的判别力全靠它(而不是靠「抛了异常就算过」).
        self.vet_log: list = []

    # ---- 校验 ----
    def vet(self, url: str) -> VettedTarget:
        vetted = vet_url(url, self.policy, self.resolver)
        self.vet_log.append(
            {"url": url, "host": vetted.host, "port": vetted.port, "ip": vetted.ip, "resolved": list(vetted.resolved)}
        )
        return vetted

    def _remaining(self, start: float) -> float:
        return start + self.policy.total_timeout_s - self.clock()

    # ---- 抓取 ----
    def fetch(self, url: str, expect_content_type: str | None = None) -> FetchResult:
        start = self.clock()
        current = url
        hops = 0
        chain = []
        while True:
            if self._remaining(start) <= 0:
                raise BlockedError(TIMEOUT, current, "total_timeout_before_connect", elapsed=self.clock() - start)
            vetted = self.vet(current)
            chain.append({"url": current, "host": vetted.host, "ip": vetted.ip, "hop": hops})
            status, headers, body, meta = self._request(vetted, start)
            location = headers.get("location")
            if status in (301, 302, 303, 307, 308) and location:
                hops += 1
                if hops > self.policy.max_redirects:
                    raise BlockedError(
                        TOO_MANY_REDIRECTS,
                        current,
                        "too_many_redirects",
                        hops=hops,
                        chain=list(chain),
                    )
                current = urljoin(current, location)
                continue
            if expect_content_type is not None:
                self._check_type(headers.get("content-type", ""), body, expect_content_type, current)
            result = FetchResult(
                url=url,
                status=status,
                headers=headers,
                body=body,
                hops=hops,
                chain=chain,
                elapsed=self.clock() - start,
                bytes_read=meta["bytes_read"],
                decompressed_bytes=meta["decompressed_bytes"],
                vetted=vetted,
            )
            self.calls.append(
                {
                    "url": url,
                    "status": status,
                    "hops": hops,
                    "pinned_ip": vetted.ip,
                    "resolved": list(vetted.resolved),
                    "bytes_read": result.bytes_read,
                    "decompressed_bytes": result.decompressed_bytes,
                    "elapsed": round(result.elapsed, 3),
                }
            )
            return result

    def _request(self, vetted: VettedTarget, start: float) -> tuple:
        parts = urlsplit(vetted.url)
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"
        timeout = max(0.05, self._remaining(start))
        conn = _PinnedHTTPConnection(vetted, self.connector, timeout)
        try:
            conn.connect()
            conn.putrequest("GET", path, skip_accept_encoding=True)
            conn.putheader("Accept-Encoding", "identity")
            conn.putheader("User-Agent", "safe-fetch/1.0")
            conn.endheaders()
            resp = conn.getresponse()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            deadline = start + self.policy.total_timeout_s
            chunks = []
            total = 0
            while True:
                remaining = deadline - self.clock()
                if remaining <= 0:
                    raise BlockedError(
                        TIMEOUT,
                        vetted.url,
                        "total_timeout",
                        bytes_read=total,
                        elapsed=round(self.clock() - start, 3),
                    )
                sock = conn.sock_handle or conn.sock
                if sock is not None:
                    sock.settimeout(remaining)
                try:
                    chunk = resp.read1(65536)
                except TimeoutError:
                    raise BlockedError(
                        TIMEOUT,
                        vetted.url,
                        "total_timeout_while_reading",
                        bytes_read=total,
                        elapsed=round(self.clock() - start, 3),
                    ) from None
                if not chunk:
                    break
                total += len(chunk)
                if total > self.policy.max_bytes:
                    raise BlockedError(
                        RESPONSE_TOO_LARGE,
                        vetted.url,
                        "response_too_large",
                        bytes_read=total,
                        max_bytes=self.policy.max_bytes,
                    )
                chunks.append(chunk)
            status = resp.status
        except BlockedError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            raise FetchError(vetted.url, vetted.ip, type(exc).__name__, detail=str(exc)) from None
        finally:
            try:
                conn.close()
            except Exception:
                pass

        raw = b"".join(chunks)
        decompressed = raw
        encoding = headers.get("content-encoding", "").lower()
        if encoding == "gzip":
            decompressed, dlen = self._gunzip_limited(raw, vetted.url)
        else:
            dlen = len(raw)
        return status, headers, decompressed, {"bytes_read": total, "decompressed_bytes": dlen}

    def _gunzip_limited(self, raw: bytes, url: str) -> tuple:
        """流式解压 + 累计字节上限: 不能等 gzip.decompress 一次性吃满内存再判大小."""
        obj = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = []
        produced = 0
        try:
            for offset in range(0, len(raw), 65536):
                piece = obj.decompress(raw[offset : offset + 65536], 65536)
                produced += len(piece)
                if produced > self.policy.max_decompressed_bytes:
                    raise BlockedError(
                        RESPONSE_TOO_LARGE,
                        url,
                        "decompression_bomb",
                        decompressed_bytes=produced,
                        max_decompressed_bytes=self.policy.max_decompressed_bytes,
                    )
                out.append(piece)
                while obj.unconsumed_tail:
                    piece = obj.decompress(obj.unconsumed_tail, 65536)
                    produced += len(piece)
                    if produced > self.policy.max_decompressed_bytes:
                        raise BlockedError(
                            RESPONSE_TOO_LARGE,
                            url,
                            "decompression_bomb",
                            decompressed_bytes=produced,
                            max_decompressed_bytes=self.policy.max_decompressed_bytes,
                        )
                    out.append(piece)
            tail = obj.flush()
            produced += len(tail)
            out.append(tail)
        except zlib.error as exc:
            raise FetchError(url, "", "gzip_decode_error", detail=str(exc)) from None
        return b"".join(out), produced

    def _check_type(self, content_type: str, body: bytes, expected: str, url: str) -> None:
        """Content-Type 不可信: 既要对声明值, 也要看正文嗅探结果."""
        media = content_type.split(";")[0].strip().lower()
        if not media.startswith(expected.lower()):
            raise BlockedError(
                CONTENT_TYPE_MISMATCH,
                url,
                "declared_type_mismatch",
                declared=media,
                expected=expected,
            )
        sniffed = body.lstrip()[:64].lower()
        if expected.lower().endswith("json") and sniffed.startswith(b"<"):
            raise BlockedError(
                CONTENT_TYPE_MISMATCH,
                url,
                "body_sniff_mismatch",
                declared=media,
                sniffed=sniffed[:16].decode("utf-8", "replace"),
            )


def make_policy(allowed_hosts, allowed_ports=None, **overrides) -> Policy:
    """构造策略的小工具: 测试与生产用同一套代码, 只改配置."""
    ports = frozenset(allowed_ports or {80, 443})
    return Policy(allowed_hosts=frozenset(h.lower() for h in allowed_hosts), allowed_ports=ports, **overrides)

