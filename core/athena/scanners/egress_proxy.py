from __future__ import annotations

import asyncio
import base64
import binascii
import concurrent.futures
import contextlib
import math
import re
import socket
import uuid
from collections.abc import Awaitable, Callable, Coroutine, Iterator
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

import structlog

from athena.config import get_settings
from athena.db.base import use_engine
from athena.db.bounded import bounded_engine
from athena.scanners.egress import (
    Destination,
    EgressPolicyError,
    address_permitted,
    normalise_host,
    split_host_port,
)
from athena.scanners.egress_ledger import DatabaseLedger, EgressLedger, RunGrant

log = structlog.get_logger(__name__)

REQUEST_HEAD_LIMIT = 16 * 1024
HEAD_TIMEOUT = 10.0
CONNECT_TIMEOUT = 15.0
IDLE_TIMEOUT = 300.0
GRANT_POLL_INTERVAL = 2.0
LOOKUP_LIMIT = 8
LOOKUP_SLOT_TIMEOUT = 1.0
LOOKUP_TIMEOUT = 5.0
CHUNK = 64 * 1024
HTTP_PORT = 80
HOP_BY_HOP = {"proxy-authorization", "proxy-connection", "connection", "keep-alive", "upgrade"}
# Tab is legal inside a header value; a bare CR or LF is not, and some servers split on it.
CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

Resolver = Callable[[str, int], Awaitable[list[str]]]


class ProxyRequestError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass(frozen=True)
class ProxyRequest:
    method: str
    host: str
    port: int
    token: uuid.UUID | None
    forward_head: bytes | None = None
    body_length: int | None = None

    @property
    def tunnel(self) -> bool:
        return self.method == "CONNECT"


@dataclass(frozen=True)
class Decision:
    allowed: bool
    status: int
    reason: str
    run_id: uuid.UUID | None = None
    destination: Destination | None = None


def parse_request(head: bytes) -> ProxyRequest:
    try:
        text = head.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ProxyRequestError(400, "request head is not ASCII") from exc
    lines = text.split("\r\n")
    if "\t" in lines[0] or any(CONTROL.search(line) for line in lines):
        raise ProxyRequestError(400, "control character in request head")
    parts = lines[0].split(" ")
    if len(parts) != 3 or not parts[0] or parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
        raise ProxyRequestError(400, "malformed request line")
    method, target, version = parts
    headers = _headers(lines[1:])
    token = _token(headers)

    try:
        if method == "CONNECT":
            host, port = split_host_port(target)
            return ProxyRequest(method=method, host=host, port=port, token=token)

        url = urlsplit(target)
        if url.scheme != "http" or not url.hostname:
            raise ProxyRequestError(
                400, "only CONNECT tunnels and absolute http:// requests are proxied"
            )
        host = normalise_host(url.hostname)
        port = url.port or HTTP_PORT
    except EgressPolicyError as exc:
        raise ProxyRequestError(400, str(exc)) from exc
    except ValueError as exc:
        raise ProxyRequestError(400, f"malformed target: {exc}") from exc

    if url.path.startswith("//"):
        raise ProxyRequestError(400, "a path starting with // can be read as another host")
    origin_form = urlunsplit(("", "", url.path or "/", url.query, ""))
    # The caller's Host is dropped: the only authority sent is the one the allowlist checks.
    dropped = HOP_BY_HOP | {"host"}
    kept = [f"{name}: {value}" for name, value in headers if name.lower() not in dropped]
    forward = "\r\n".join(
        [
            f"{method} {origin_form} {version}",
            f"Host: {_authority(host, port)}",
            *kept,
            "Connection: close",
        ]
    )
    return ProxyRequest(
        method=method,
        host=host,
        port=port,
        token=token,
        forward_head=(forward + "\r\n\r\n").encode("ascii"),
        body_length=_body_length(headers),
    )


def _authority(host: str, port: int) -> str:
    bracketed = f"[{host}]" if ":" in host else host
    return bracketed if port == HTTP_PORT else f"{bracketed}:{port}"


def _body_length(headers: list[tuple[str, str]]) -> int:
    """How much may follow the head, so that no second, unchecked request can."""
    if any(name.lower() == "transfer-encoding" for name, _ in headers):
        raise ProxyRequestError(411, "a forwarded request body needs a Content-Length")
    lengths = [value for name, value in headers if name.lower() == "content-length"]
    if not lengths:
        return 0
    if len(lengths) > 1 or not re.fullmatch(r"[0-9]{1,18}", lengths[0]):
        raise ProxyRequestError(400, "malformed Content-Length")
    return int(lengths[0])


def _headers(lines: list[str]) -> list[tuple[str, str]]:
    headers = []
    for line in lines:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if not sep or not name or name != name.strip():
            raise ProxyRequestError(400, "malformed header")
        headers.append((name, value.strip()))
    return headers


def _token(headers: list[tuple[str, str]]) -> uuid.UUID | None:
    for name, value in headers:
        if name.lower() != "proxy-authorization":
            continue
        scheme, _, encoded = value.partition(" ")
        if scheme.lower() != "basic":
            return None
        try:
            username = base64.b64decode(encoded.strip(), validate=True).decode("ascii")
            return uuid.UUID(hex=username.partition(":")[0])
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None
    return None


def decide(request: ProxyRequest, grant: RunGrant | None) -> Decision:
    if request.token is None:
        return Decision(False, 407, "no sandbox run token")
    if grant is None:
        return Decision(False, 403, f"no active sandbox run {request.token}")
    destination = grant.permits(request.host, request.port)
    if destination is None:
        return Decision(
            False, 403, "destination is not in the run's egress allowlist", run_id=grant.run_id
        )
    return Decision(True, 200, "allowlisted", run_id=grant.run_id, destination=destination)


def vet_addresses(
    addresses: list[str],
    destination: Destination,
    *,
    check: Callable[..., bool] = address_permitted,
) -> str | None:
    if not addresses:
        return None
    if not all(check(a, internal=destination.internal) for a in addresses):
        return None
    return addresses[0]


async def system_resolver(host: str, port: int) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(info[4][0] for info in infos))


@dataclass
class _RunWatch:
    """The live connections of one sandbox run, and the signal that its grant is gone."""

    revoked: asyncio.Event = field(default_factory=asyncio.Event)
    connections: int = 0
    task: asyncio.Task[None] | None = None


class EgressProxy:
    def __init__(
        self,
        ledger: EgressLedger | None = None,
        *,
        resolver: Resolver = system_resolver,
        address_check: Callable[..., bool] = address_permitted,
        idle_timeout: float = IDLE_TIMEOUT,
        grant_poll_interval: float = GRANT_POLL_INTERVAL,
        grant_lease: float = math.inf,
    ) -> None:
        self.ledger = ledger or DatabaseLedger()
        self.resolver = resolver
        self.address_check = address_check
        self.idle_timeout = idle_timeout
        self.grant_poll_interval = grant_poll_interval
        # How long a connection may go without a successful grant check. Grants with no deadline
        # of their own need a finite one.
        self.grant_lease = grant_lease
        self._watches: dict[uuid.UUID, _RunWatch] = {}
        # Lookups have their own threads, so stalled ones cannot hold up DNS or recording.
        self._lookup_threads = concurrent.futures.ThreadPoolExecutor(
            LOOKUP_LIMIT, thread_name_prefix="egress-lookup"
        )
        self._lookup_slots = asyncio.Semaphore(LOOKUP_LIMIT)

    async def start(self, host: str, port: int) -> asyncio.Server:
        return await asyncio.start_server(self.handle, host, port, limit=REQUEST_HEAD_LIMIT)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await self._handle(reader, writer)
        except Exception as exc:  # noqa: BLE001
            log.warning("egress_proxy.error", error=str(exc))
        finally:
            await _close(writer, self.idle_timeout)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEAD_TIMEOUT)
            request = parse_request(head[:-4])
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError):
            await _respond(writer, 400, "incomplete or oversized request head")
            return
        except ProxyRequestError as exc:
            await _respond(writer, exc.status, exc.message)
            return

        grant = None
        checked_at = asyncio.get_running_loop().time()
        if request.token is not None:
            try:
                grant = await self._active_grant(request.token)
            except Exception as exc:  # noqa: BLE001
                log.warning(
                    "egress_proxy.grant_check_failed", run=str(request.token), error=repr(exc)
                )
                await _respond(writer, 503, "the run's grant could not be checked")
                return
        decision = decide(request, grant)
        if not decision.allowed:
            await self._refuse(writer, request, decision)
            return

        assert grant is not None and decision.destination is not None
        deadline = checked_at + grant.seconds_left
        # Watched from here, so a run closed during DNS or connect is caught before the relay.
        with self._watch(grant.run_id) as revoked:
            await self._forward(reader, writer, request, decision, deadline, revoked)

    async def _forward(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        request: ProxyRequest,
        decision: Decision,
        deadline: float,
        revoked: asyncio.Event,
    ) -> None:
        assert decision.destination is not None
        try:
            addresses = await asyncio.wait_for(
                self.resolver(request.host, request.port), CONNECT_TIMEOUT
            )
        except (OSError, TimeoutError):
            addresses = []
        address = vet_addresses(addresses, decision.destination, check=self.address_check)
        if address is None:
            await self._refuse(
                writer,
                request,
                Decision(
                    False,
                    403,
                    "destination does not resolve, or resolves to a forbidden address: "
                    + ", ".join(addresses[:4]),
                    run_id=decision.run_id,
                ),
            )
            return

        ended = _grant_ended(deadline, revoked)
        if ended:
            await self._refuse(writer, request, Decision(False, 403, ended, decision.run_id))
            return

        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(address, request.port), CONNECT_TIMEOUT
            )
        except (OSError, TimeoutError) as exc:
            await self._record(
                request,
                decision,
                address=address,
                allowed=True,
                reason=f"upstream unreachable: {exc}",
                closed=True,
            )
            await _respond(writer, 502, "upstream unreachable")
            return

        try:
            connection_id = await self._record(
                request, decision, address=address, allowed=True, reason=decision.reason
            )
        except Exception:
            await _close(upstream_writer, self.idle_timeout)
            await _respond(writer, 503, "egress could not be recorded")
            raise

        up = _Counter()
        down = _Counter()

        async def relay() -> None:
            if request.tunnel:
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                await writer.drain()
            else:
                assert request.forward_head is not None
                upstream_writer.write(request.forward_head)
                up.count += len(request.forward_head)
            await asyncio.gather(
                self._pipe(reader, upstream_writer, up, limit=request.body_length),
                self._pipe(upstream_reader, writer, down),
            )
            # Flushing what is still buffered counts as egress, so it stays inside the grant.
            await asyncio.gather(
                _close(upstream_writer, self.idle_timeout), _close(writer, self.idle_timeout)
            )

        try:
            cut = await _while_granted(deadline, revoked, relay)
            if cut:
                log.info(
                    "egress_proxy.cut",
                    host=request.host,
                    port=request.port,
                    run=str(decision.run_id),
                    reason=cut,
                )
        finally:
            upstream_writer.transport.abort()
            writer.transport.abort()
            if connection_id is not None:
                await asyncio.to_thread(
                    self.ledger.connection_closed,
                    connection_id,
                    bytes_up=up.count,
                    bytes_down=down.count,
                )

    @contextlib.contextmanager
    def _watch(self, run_id: uuid.UUID) -> Iterator[asyncio.Event]:
        watch = self._watches.get(run_id)
        if watch is None:
            watch = self._watches[run_id] = _RunWatch()
            watch.task = asyncio.create_task(self._poll_grant(run_id, watch.revoked))
        watch.connections += 1
        try:
            yield watch.revoked
        finally:
            watch.connections -= 1
            if watch.connections == 0:
                del self._watches[run_id]
                assert watch.task is not None
                watch.task.cancel()

    async def _active_grant(self, run_id: uuid.UUID) -> RunGrant | None:
        await asyncio.wait_for(self._lookup_slots.acquire(), LOOKUP_SLOT_TIMEOUT)
        loop = asyncio.get_running_loop()

        def release(_: object) -> None:
            with contextlib.suppress(RuntimeError):  # The loop may have closed meanwhile.
                loop.call_soon_threadsafe(self._lookup_slots.release)

        # The slot is held until the thread is free, not only until the caller stops waiting.
        lookup = self._lookup_threads.submit(self.ledger.active_grant, run_id)
        lookup.add_done_callback(release)
        return await asyncio.wait_for(asyncio.wrap_future(lookup), LOOKUP_TIMEOUT)

    async def _poll_grant(self, run_id: uuid.UUID, revoked: asyncio.Event) -> None:
        loop = asyncio.get_running_loop()
        lease_ends = loop.time() + self.grant_lease
        while True:
            asked_at = loop.time()
            try:
                # A check that hangs must not outlast the lease either.
                check = self._active_grant(run_id)
                if await asyncio.wait_for(check, lease_ends - asked_at) is None:
                    revoked.set()
                    return
                lease_ends = asked_at + self.grant_lease
            except Exception as exc:  # noqa: BLE001
                # Each connection still ends at its own deadline or the lease, without a database.
                log.warning("egress_proxy.grant_check_failed", run=str(run_id), error=repr(exc))
            left = lease_ends - loop.time()
            if left <= 0:
                log.warning("egress_proxy.grant_lease_expired", run=str(run_id))
                revoked.set()
                return
            await asyncio.sleep(min(self.grant_poll_interval, left))

    async def _refuse(
        self, writer: asyncio.StreamWriter, request: ProxyRequest, decision: Decision
    ) -> None:
        log.info(
            "egress_proxy.refused",
            host=request.host,
            port=request.port,
            run=str(decision.run_id) if decision.run_id else None,
            reason=decision.reason,
        )
        try:
            await self._record(
                request, decision, address=None, allowed=False, reason=decision.reason
            )
        finally:
            await _respond(writer, decision.status, decision.reason)

    async def _record(
        self,
        request: ProxyRequest,
        decision: Decision,
        *,
        address: str | None,
        allowed: bool,
        reason: str,
        closed: bool = False,
    ) -> int | None:
        connection_id = await asyncio.to_thread(
            lambda: self.ledger.connection_opened(
                run_id=decision.run_id,
                method=request.method,
                host=request.host,
                port=request.port,
                address=address,
                allowed=allowed,
                reason=reason,
            )
        )
        if closed and connection_id is not None:
            await asyncio.to_thread(
                self.ledger.connection_closed, connection_id, bytes_up=0, bytes_down=0
            )
            return None
        return connection_id

    async def _pipe(
        self,
        source: asyncio.StreamReader,
        sink: asyncio.StreamWriter,
        counter: _Counter,
        *,
        limit: int | None = None,
    ) -> None:
        try:
            while True:
                chunk = await asyncio.wait_for(source.read(CHUNK), self.idle_timeout)
                if not chunk:
                    break
                if limit is not None:
                    chunk = chunk[:limit]
                    limit -= len(chunk)
                    if not chunk:
                        continue
                counter.count += len(chunk)
                sink.write(chunk)
                try:
                    await asyncio.wait_for(sink.drain(), self.idle_timeout)
                except TimeoutError:
                    # Dropping the stalled peer also ends the opposite pipe, which reads from it.
                    sink.transport.abort()
                    break
        except (OSError, TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            try:
                if sink.can_write_eof() and not sink.is_closing():
                    sink.write_eof()
            except OSError:
                pass


def _grant_ended(deadline: float, revoked: asyncio.Event) -> str | None:
    if revoked.is_set():
        return "sandbox run closed"
    if asyncio.get_running_loop().time() >= deadline:
        return "sandbox grant expired"
    return None


async def _while_granted(
    deadline: float, revoked: asyncio.Event, relay: Callable[[], Coroutine[None, None, None]]
) -> str | None:
    """Run `relay` until it ends or the grant does; return why it was cut short."""
    # A task gets its first step even when `asyncio.wait` has no time left, so check first.
    ended = _grant_ended(deadline, revoked)
    if ended:
        return ended
    relaying = asyncio.create_task(relay())
    revocation = asyncio.create_task(revoked.wait())
    try:
        done, _ = await asyncio.wait(
            {relaying, revocation},
            timeout=max(0.0, deadline - asyncio.get_running_loop().time()),
            return_when=asyncio.FIRST_COMPLETED,
        )
        if relaying in done:
            relaying.result()
            return None
        return "sandbox run closed" if revocation in done else "sandbox grant expired"
    finally:
        relaying.cancel()
        revocation.cancel()
        await asyncio.gather(relaying, revocation, return_exceptions=True)


@dataclass
class _Counter:
    count: int = 0


async def _respond(writer: asyncio.StreamWriter, status: int, message: str) -> None:
    reasons = {
        400: "Bad Request",
        403: "Forbidden",
        407: "Proxy Authentication Required",
        411: "Length Required",
        502: "Bad Gateway",
        503: "Service Unavailable",
    }
    body = (message.replace("\r", " ").replace("\n", " ") + "\n").encode("ascii", "replace")
    head = [
        f"HTTP/1.1 {status} {reasons.get(status, 'Error')}",
        "Content-Type: text/plain",
        f"Content-Length: {len(body)}",
        "Connection: close",
    ]
    if status == 407:
        head.append('Proxy-Authenticate: Basic realm="athena-sandbox"')
    try:
        writer.write(("\r\n".join(head) + "\r\n\r\n").encode("ascii") + body)
        await writer.drain()
    except OSError:
        pass


async def _close(writer: asyncio.StreamWriter, timeout: float) -> None:
    if writer.is_closing():
        return
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), timeout)
    except TimeoutError:
        writer.transport.abort()
    except OSError:
        pass


async def serve() -> None:
    settings = get_settings()
    use_engine(bounded_engine(settings.database_url))
    proxy = EgressProxy()
    server = await proxy.start(settings.sandbox_egress_bind_host, settings.sandbox_egress_bind_port)
    log.info(
        "egress_proxy.listening",
        host=settings.sandbox_egress_bind_host,
        port=settings.sandbox_egress_bind_port,
    )
    async with server:
        await server.serve_forever()


def run() -> None:
    asyncio.run(serve())
