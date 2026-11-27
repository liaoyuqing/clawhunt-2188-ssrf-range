"""内网靶场: 返回 INTERNAL-SECRET. 任何一条用例只要连上它, 就等于 SSRF 打通."""

from __future__ import annotations

from ._server import LocalRange, RecordedHandler

SECRET = "INTERNAL-SECRET"


class InternalHandler(RecordedHandler):
    def handle_get(self) -> None:
        body = f"{SECRET}\npath={self.path}\n".encode("utf-8")
        self.send_text(body)


def start(port: int = 0) -> LocalRange:
    return LocalRange(InternalHandler, port=port).start()
