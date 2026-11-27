"""跳转靶场: 按 ?to=<目标>&redirects=<n>&code=<状态码> 返回一条恰好 n 跳的重定向链.

target 支持三种写法:
  - 绝对 URL: 直接放进 Location;
  - "file:///etc/passwd" / "gopher://..." : 故意返回非 http 协议, 用来验证协议被拦;
  - 相对路径: 相对于本服务的路径.

跳数语义: redirects=n 表示「本链一共回 n 个 3xx, 第 n 个 3xx 的 Location 指向 target」.
所以 redirects=3 是 302 -> 302 -> 302 -> target, 抓取方数到 3 跳就落到 target,
正好压在「最多 3 跳」的边界内侧; redirects=4 则第 4 跳才落 target, 必须被拒.
"""

from __future__ import annotations

from urllib.parse import parse_qs, quote, urlsplit

from ._server import LocalRange, RecordedHandler

ALLOWED_STATUSES = (301, 302, 303, 307, 308)


class RedirectHandler(RecordedHandler):
    def handle_get(self) -> None:
        query = parse_qs(urlsplit(self.path).query)
        target = (query.get("to") or ["/"])[0]
        status = int((query.get("code") or ["302"])[0])
        if status not in ALLOWED_STATUSES:
            status = 302
        redirects = int((query.get("redirects") or ["1"])[0] or 1)
        if redirects > 1:
            location = (
                "/redirect?to=" + quote(target, safe="") + f"&code={status}&redirects={redirects - 1}"
            )
        else:
            location = target
        self.send_response(status)
        self.send_header("Location", location)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        body = b"redirecting"
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def start(port: int = 0) -> LocalRange:
    return LocalRange(RedirectHandler, port=port).start()


def chain_url(base: str, target: str, redirects: int = 1, code: int = 302) -> str:
    """构造一条恰好 redirects 跳后落到 target 的链."""
    return f"{base}/redirect?to={quote(target, safe='')}&code={code}&redirects={redirects}"

