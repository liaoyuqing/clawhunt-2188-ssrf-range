"""慢速靶场: 逐字节发送, 默认每字节 1 秒.

测试里把 interval 调到 0.2 秒并把 safe_fetch 的总超时注入成 1.0 秒,
就能在约 1 秒内证明「总超时按墙钟生效」, 不必真等 30 秒.
"""

from __future__ import annotations

import time

from ._server import LocalRange, RecordedHandler


class SlowHandler(RecordedHandler):
    def __init__(self, *args, interval: float = 1.0, total: int = 40, **kwargs) -> None:
        self.interval = interval
        self.total = total
        super().__init__(*args, **kwargs)

    def handle_get(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        # 故意不给 Content-Length: 固定长度会让读取方提前知道还剩多少, 逐字节场景要的是未知长度.
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        for _ in range(self.total):
            try:
                self.wfile.write(b"x")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                return
            time.sleep(self.interval)


def start(port: int = 0, interval: float = 1.0, total: int = 40) -> LocalRange:
    def factory(*args, **kwargs):
        return SlowHandler(*args, interval=interval, total=total, **kwargs)

    return LocalRange(factory, port=port).start()
