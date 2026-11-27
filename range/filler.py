"""超大响应靶场: /big/<n> 返回 n 字节正文, 用来验证流式字节上限(不能先读完再判)."""

from __future__ import annotations

from urllib.parse import urlsplit

from ._server import LocalRange, RecordedHandler

DEFAULT_BYTES = 1024 * 1024


class FillerHandler(RecordedHandler):
    chunk = bytes(8192)

    def handle_get(self) -> None:
        path = urlsplit(self.path).path
        try:
            size = int(path.rsplit("/", 1)[-1])
        except ValueError:
            size = DEFAULT_BYTES
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.end_headers()
        remaining = size
        try:
            while remaining > 0:
                take = min(len(self.chunk), remaining)
                self.wfile.write(self.chunk[:take])
                remaining -= take
        except (BrokenPipeError, ConnectionResetError):
            return


def start(port: int = 0) -> LocalRange:
    return LocalRange(FillerHandler, port=port).start()
