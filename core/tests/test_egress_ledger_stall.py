from __future__ import annotations

import asyncio
import base64
import threading
import time
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

import athena.db.base as base
from athena.db import bounded
from athena.scanners import egress_proxy
from athena.scanners.egress import Destination, EgressAllowlist
from athena.scanners.egress_ledger import DatabaseLedger, RunGrant
from athena.scanners.egress_proxy import LOOKUP_LIMIT, EgressProxy
from tests.conftest import INTEGRATION_DSN


class DatabasePath:
    """A TCP path to PostgreSQL that can go silent: it accepts and reads, but forwards nothing.

    Connections open when it goes silent never carry data again, even after it recovers.
    """

    def __init__(self, host: str, port: int) -> None:
        self.target = (host, port)
        self.silent = False
        self.dead: set[asyncio.StreamWriter] = set()
        self.live: set[asyncio.StreamWriter] = set()

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._accept, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]

    def go_silent(self) -> None:
        self.silent = True
        self.dead |= self.live

    def recover(self) -> None:
        self.silent = False

    async def _accept(self, reader, writer) -> None:
        self.live.add(writer)
        if self.silent:
            self.dead.add(writer)
        upstream_reader, upstream_writer = await asyncio.open_connection(*self.target)

        async def pipe(source, sink) -> None:
            try:
                while data := await source.read(65536):
                    if writer not in self.dead:
                        sink.write(data)
                        await sink.drain()
            except OSError:
                pass
            finally:
                sink.close()

        await asyncio.gather(pipe(reader, upstream_writer), pipe(upstream_reader, writer))
        self.live.discard(writer)


async def _echo(reader, writer) -> None:
    while data := await reader.read(1024):
        writer.write(data)
        await writer.drain()
    writer.close()


async def _connect(proxy_port: int, port: int, run_id: uuid.UUID) -> tuple[bytes, float]:
    started = time.monotonic()
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    try:
        token = base64.b64encode(f"{run_id}:".encode()).decode()
        writer.write(
            f"CONNECT upstream.test:{port} HTTP/1.1\r\n"
            f"Host: upstream.test:{port}\r\n"
            f"Proxy-Authorization: Basic {token}\r\n\r\n".encode()
        )
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
        return head.split(b" ")[1], time.monotonic() - started
    finally:
        writer.close()


async def _resolver(_host, _port):
    return ["127.0.0.1"]


def _proxy(ledger) -> EgressProxy:
    return EgressProxy(ledger, resolver=_resolver, address_check=lambda address, internal: True)


@pytest.fixture
def short_timeouts(monkeypatch):
    monkeypatch.setattr(bounded, "POOL_TIMEOUT", 0.5)
    monkeypatch.setattr(bounded, "CONNECT_TIMEOUT", 2)
    monkeypatch.setattr(bounded.BoundedConnection, "io_timeout", 0.5)
    monkeypatch.setattr(egress_proxy, "LOOKUP_SLOT_TIMEOUT", 0.3)
    monkeypatch.setattr(egress_proxy, "LOOKUP_TIMEOUT", 1.0)


@pytest.fixture
def process_engine(monkeypatch):
    monkeypatch.setattr(base, "_engine", None)
    monkeypatch.setattr(base, "_factory", None)
    made = []

    def use(url) -> None:
        engine = bounded.bounded_engine(url.render_as_string(hide_password=False))
        made.append(engine)
        base.use_engine(engine)

    yield use
    for engine in made:
        engine.dispose()


def test_the_proxy_authorises_again_after_a_long_database_stall(
    engine, short_timeouts, process_engine
):
    url = make_url(INTEGRATION_DSN)

    async def scenario() -> None:
        path = DatabasePath(url.host, url.port or 5432)
        process_engine(url.set(host="127.0.0.1", port=await path.start()))
        upstream = await asyncio.start_server(_echo, "127.0.0.1", 0)
        port = upstream.sockets[0].getsockname()[1]
        ledger = DatabaseLedger()
        run_id = await asyncio.to_thread(
            ledger.open_run,
            EgressAllowlist(purpose="t", destinations=(Destination("upstream.test", port),)),
            image="img",
            timeout=300,
        )
        proxy = _proxy(ledger)
        server = await proxy.start("127.0.0.1", 0)
        proxy_port = server.sockets[0].getsockname()[1]
        try:
            warm = await asyncio.gather(*(_connect(proxy_port, port, run_id) for _ in range(6)))
            assert {status for status, _ in warm} == {b"200"}

            path.go_silent()
            for _ in range(4):
                stalled = await asyncio.gather(
                    *(_connect(proxy_port, port, run_id) for _ in range(3 * LOOKUP_LIMIT))
                )
                assert {status for status, _ in stalled} == {b"503"}
                assert max(seconds for _, seconds in stalled) < 3

            path.recover()
            recovered_at = time.monotonic()
            while (await _connect(proxy_port, port, run_id))[0] != b"200":
                assert time.monotonic() - recovered_at < 6, "the proxy did not recover"
                await asyncio.sleep(0.1)
        finally:
            server.close()
            upstream.close()
            path.server.close()

    asyncio.run(scenario())


def test_a_pooled_connection_that_goes_silent_is_dropped_and_replaced(
    engine, short_timeouts, process_engine
):
    url = make_url(INTEGRATION_DSN)

    def select_one() -> int:
        with base.session_scope() as session:
            return session.execute(text("SELECT 1")).scalar_one()

    def query_after_silence(path: DatabasePath) -> float:
        with (
            pytest.raises(OperationalError, match="did not answer in time"),
            base.session_scope() as session,
        ):
            session.execute(text("SELECT 1"))
            path.go_silent()
            started = time.monotonic()
            session.execute(text("SELECT 1"))
        return time.monotonic() - started

    async def scenario() -> None:
        path = DatabasePath(url.host, url.port or 5432)
        process_engine(url.set(host="127.0.0.1", port=await path.start()))
        try:
            async with asyncio.timeout(10):
                assert await asyncio.to_thread(query_after_silence, path) < 2
                path.recover()
                assert await asyncio.to_thread(select_one) == 1
                # The idle connection dies here, so the pool has to notice on checkout.
                path.go_silent()
                path.recover()
                assert await asyncio.to_thread(select_one) == 1
        finally:
            # Ends any query still blocked, so a failure is reported instead of hanging.
            for writer in path.live:
                writer.transport.abort()
            path.server.close()

    asyncio.run(scenario())


def test_lookups_past_the_limit_are_refused_without_waiting_for_stalled_ones(short_timeouts):
    stalled = threading.Event()
    answer = threading.Event()
    lock = threading.Lock()
    running = peak = 0

    class StallingLedger:
        def active_grant(self, run_id):
            nonlocal running, peak
            with lock:
                running += 1
                peak = max(peak, running)
            try:
                if stalled.is_set():
                    answer.wait(30)
                return RunGrant(run_id, (Destination("upstream.test", port),), 60.0)
            finally:
                with lock:
                    running -= 1

        def connection_opened(self, **_fields):
            return 1

        def connection_closed(self, connection_id, **_fields):
            pass

    async def scenario() -> None:
        nonlocal port
        upstream = await asyncio.start_server(_echo, "127.0.0.1", 0)
        port = upstream.sockets[0].getsockname()[1]
        server = await _proxy(StallingLedger()).start("127.0.0.1", 0)
        proxy_port = server.sockets[0].getsockname()[1]
        run_id = uuid.uuid4()
        try:
            stalled.set()
            await asyncio.gather(
                *(_connect(proxy_port, port, run_id) for _ in range(3 * LOOKUP_LIMIT))
            )
            # Every caller has given up, but the threads are still blocked and still count.
            assert running == peak == LOOKUP_LIMIT
            status, seconds = await _connect(proxy_port, port, run_id)
            assert status == b"503"
            assert seconds < 0.9
            stalled.clear()
            answer.set()
            await asyncio.sleep(0.2)
            assert (await _connect(proxy_port, port, run_id))[0] == b"200"
        finally:
            answer.set()
            server.close()
            upstream.close()

    port = 0
    asyncio.run(scenario())


def test_the_server_cancels_a_slow_statement_and_the_pool_wait_is_bounded(
    engine, monkeypatch, process_engine
):
    monkeypatch.setattr(bounded, "POOL_SIZE", 1)
    monkeypatch.setattr(bounded, "POOL_TIMEOUT", 0.2)
    monkeypatch.setattr(bounded, "STATEMENT_TIMEOUT", 0.3)
    process_engine(make_url(INTEGRATION_DSN))
    with base.session_scope() as first, base.session_scope() as second:
        first.execute(text("SELECT 1"))
        second.execute(text("SELECT 1"))
        started = time.monotonic()
        with pytest.raises(PoolTimeoutError), base.session_scope() as third:
            third.execute(text("SELECT 1"))
        assert time.monotonic() - started < 2
    with (
        pytest.raises(OperationalError, match="statement timeout"),
        base.session_scope() as session,
    ):
        session.execute(text("SELECT pg_sleep(5)"))


@pytest.mark.parametrize("module", ["egress_proxy", "executor_egress"])
def test_each_proxy_process_uses_the_bounded_engine(module, monkeypatch):
    import importlib

    proxy_module = importlib.import_module(f"athena.scanners.{module}")
    monkeypatch.setattr(base, "_engine", None)
    monkeypatch.setattr(base, "_factory", None)
    monkeypatch.setattr(proxy_module.get_settings(), "db_password", "unused", raising=False)

    class Listening(Exception):
        pass

    async def start(self, host, port):
        raise Listening

    monkeypatch.setattr(EgressProxy, "start", start)
    with pytest.raises(Listening):
        asyncio.run(proxy_module.serve())
    assert base.get_engine().pool._timeout == bounded.POOL_TIMEOUT
