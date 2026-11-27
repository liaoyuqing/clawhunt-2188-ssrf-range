"""压缩炸弹靶场: 返回一个压缩体很小、解压后很大的 gzip 响应.

默认 expanded_bytes = 128 MiB 全 0 字节: 压缩后约 130 KiB, 解压后 128 MiB.
抓取器的解压上限默认 64 MiB, 所以这个炸弹在到达上限前一定会被截断 ——
比值约 1000:1, 既能触发上限, 又不会把靶场构建时间拖长.
"""

from __future__ import annotations

import gzip

from ._server import LocalRange, RecordedHandler


class _Sink:
    def __init__(self, buf: bytearray) -> None:
        self.buf = buf

    def write(self, data: bytes) -> int:
        self.buf.extend(data)
        return len(data)


def build_bomb(expanded_bytes: int = 128 * 1024 * 1024, chunk: int = 1024 * 1024) -> bytes:
    """生成 gzip 体: 解压后恰好 expanded_bytes 个 0 字节."""
    buf = bytearray()
    obj = gzip.GzipFile(fileobj=_Sink(buf), mode="wb", compresslevel=9, mtime=0)
    block = bytes(chunk)
    remaining = expanded_bytes
    while remaining > 0:
        take = min(chunk, remaining)
        obj.write(block[:take])
        remaining -= take
    obj.close()
    return bytes(buf)


class BombHandler(RecordedHandler):
    payload: bytes = build_bomb()
    expanded_bytes: int = 128 * 1024 * 1024

    def handle_get(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(self.payload)))
        self.end_headers()
        self.wfile.write(self.payload)


def start(port: int = 0, expanded_bytes: int = 128 * 1024 * 1024) -> LocalRange:
    handler = type(
        "BombHandlerSized",
        (BombHandler,),
        {"payload": build_bomb(expanded_bytes), "expanded_bytes": expanded_bytes},
    )
    return LocalRange(handler, port=port).start()
