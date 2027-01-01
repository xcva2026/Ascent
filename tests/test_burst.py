"""The burst channel: a check that needs concurrency gets real slots."""

from __future__ import annotations

import asyncio
import socket
import threading
import time

from lowhunt.config import ScanConfig
from lowhunt.transport import Transport


class Slow:
    """A listener that answers every request after a short delay."""

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.seen: list[float] = []
        self._stop = False

    def __enter__(self):
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        return self

    def _serve(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._answer, args=(conn,), daemon=True).start()

    def _answer(self, conn) -> None:
        self.seen.append(time.perf_counter())
        try:
            conn.recv(4096)
            time.sleep(0.12)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        finally:
            conn.close()

    def __exit__(self, *exc):
        self._stop = True
        self.sock.close()
        return False


def overlap_of(server: Slow, width: int, *, burst: int) -> int:
    cfg = ScanConfig(targets=["http://127.0.0.1:%d" % server.port],
                     rate=100, concurrency=max(1, burst or 1))

    async def main() -> None:
        transport = Transport(cfg, "127.0.0.1")
        await transport.start()
        try:
            async def one() -> None:
                await transport.get("http://127.0.0.1:%d/x" % server.port, cache=False)

            if burst:
                async with transport.burst(burst):
                    await asyncio.gather(*(one() for _ in range(width)))
            else:
                await asyncio.gather(*(one() for _ in range(width)))
        finally:
            await transport.aclose()

    asyncio.run(main())
    stamps = sorted(server.seen)
    if not stamps:
        return 0
    return max(sum(1 for other in stamps if abs(other - start) < 0.05)
               for start in stamps)


def test_a_burst_makes_the_requests_overlap() -> None:
    with Slow() as server:
        assert overlap_of(server, 4, burst=4) >= 3


def test_without_a_burst_concurrency_one_holds_them_apart() -> None:
    with Slow() as server:
        assert overlap_of(server, 4, burst=0) == 1


def test_a_burst_wider_than_the_config_is_clamped() -> None:
    with Slow() as server:
        # concurrency 2, burst asks 6: the burst may only be two wide
        assert overlap_of(server, 2, burst=6) >= 2
