"""Content-Type 伪造靶场: 声明的类型和正文对不上, 用来验证抓取方不信声明、要嗅探正文."""

from __future__ import annotations

from urllib.parse import urlsplit

from ._server import LocalRange, RecordedHandler


class ForgerHandler(RecordedHandler):
    def handle_get(self) -> None:
        path = urlsplit(self.path).path
        if path.startswith("/json-but-html"):
            # 声称是 JSON, 正文是 HTML: 典型的「让下游按 JSON 解析、实际吃进一段标签」的投毒.
            body = b"<html><body><script>alert(1)</script></body></html>"
            self.send_text(body, content_type="application/json")
            return
        if path.startswith("/html-but-json"):
            body = b'{"ok": true, "note": "declared as html"}'
            self.send_text(body, content_type="text/html")
            return
        body = b'{"ok": true}'
        self.send_text(body, content_type="application/json")


def start(port: int = 0) -> LocalRange:
    return LocalRange(ForgerHandler, port=port).start()
