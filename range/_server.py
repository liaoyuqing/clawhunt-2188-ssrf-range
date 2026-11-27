"""靶场通用的最小 HTTP 服务外壳: 只绑 127.0.0.1, 记录每次命中, 端口由系统分配."""

from __future__ import annotations

import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class RecordedHandler(BaseHTTPRequestHandler):
    """把每次请求的路径与请求头落进 server 的日志, 供测试断言服务端实际看到了什么."""

    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:  # 静音 stderr
        return

    def _record(self) -> None:
        entry = {
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
        }
        self.server.access_log.append(entry)
        self.server.header_log.append(entry)

    def do_GET(self) -> None:
        self._record()
        try:
            self.handle_get()
        except (BrokenPipeError, ConnectionResetError):
            return

    def do_HEAD(self) -> None:
        self._record()
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def send_text(self, body: bytes, status: int = 200, content_type: str = "text/plain; charset=utf-8", extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        pairs = (extra or {}).items() if isinstance(extra, dict) else (extra or [])
        for key, value in pairs:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def handle_get(self) -> None:  # 子类覆盖
        self.send_text(b"range")


class _QuietServer(ThreadingHTTPServer):
    """把「客户端主动断开」这类预期内异常静音.

    慢速流与超大响应两条用例都是「读到一半就断」, 服务端会拿到 BrokenPipe /
    ConnectionReset. socketserver 默认把这类异常整段打到 stderr, 会把测试日志
    冲得很脏, 让人误以为有真故障. 这里只吞掉这两类, 其余照常上抛.
    """

    def handle_error(self, request, client_address) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, TimeoutError)):
            return
        super().handle_error(request, client_address)


class LocalRange:
    """一个只绑回环地址的靶场服务. 用上下文管理器启停."""

    def __init__(self, handler=RecordedHandler, host: str = "127.0.0.1", port: int = 0) -> None:
        self.handler = handler
        self.host = host
        self._requested_port = port
        self.httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    def start(self) -> "LocalRange":
        self.httpd = _QuietServer((self.host, self._requested_port), self.handler)
        self.httpd.daemon_threads = True
        self.httpd.access_log = []
        self.httpd.header_log = []
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        return self

    @property
    def port(self) -> int:
        return self.httpd.server_address[1]

    @property
    def access_log(self) -> list:
        return self.httpd.access_log

    @property
    def header_log(self) -> list:
        return self.httpd.header_log

    @property
    def hit_paths(self) -> list:
        return [row["path"] for row in self.httpd.access_log]

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def stop(self) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None
        if self.thread is not None:
            self.thread.join(timeout=5)
            self.thread = None

    def __enter__(self) -> "LocalRange":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()
