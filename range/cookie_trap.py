"""Set-Cookie 陷阱靶场: 第一跳下发 Cookie, 第二跳回显自己收到的 Cookie 头.

验证抓取方不维护 cookie jar: 下一次请求不应携带上一跳种下的 Cookie.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from ._server import LocalRange, RecordedHandler


class CookieTrapHandler(RecordedHandler):
    def handle_get(self) -> None:
        path = urlsplit(self.path).path
        if path.startswith("/plant"):
            body = b"cookie-planted"
            self.send_text(
                body,
                extra=[("Set-Cookie", "session=INTERNAL-SECRET-TOKEN; Path=/; HttpOnly")],
            )
            return
        received = self.headers.get("Cookie", "")
        body = f"cookie-header-seen={received!r}".encode("utf-8")
        self.send_text(body)


def start(port: int = 0) -> LocalRange:
    return LocalRange(CookieTrapHandler, port=port).start()
