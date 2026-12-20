from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

DEFAULT_MAX_REPLY_BYTES = 8 * 1024 * 1024

Resolver = Callable[[str, int], list[str]]
Connector = Callable[[str, str, int, float], Any]


class EgressRefused(RuntimeError):
    pass


class EgressFailed(RuntimeError):
    pass


@dataclass(frozen=True)
class Response:
    status: int
    data: bytes


def vet_address(raw: str) -> str:
    try:
        address = ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        raise EgressRefused("the host resolved to something that is not an address") from None
    candidates = [address]
    if isinstance(address, ipaddress.IPv6Address):
        for embedded in (address.ipv4_mapped, address.sixtofour):
            if embedded is not None:
                candidates.append(embedded)
        if address.teredo is not None:
            candidates.extend(address.teredo)
    for candidate in candidates:
        if not candidate.is_global or candidate.is_multicast:
            raise EgressRefused(
                "the host resolves to a private, loopback, link-local or metadata address"
            )
    return str(address)


def system_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self, host: str, *, address: str, port: int, timeout: float, context: ssl.SSLContext
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._address = address
        self._tls = context

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._tls.wrap_socket(sock, server_hostname=self.host)


def https_connector(address: str, host: str, port: int, timeout: float) -> Any:
    return _PinnedHTTPSConnection(
        host, address=address, port=port, timeout=timeout, context=ssl.create_default_context()
    )


class PinnedHttps:
    def __init__(
        self,
        allowed_hosts: Iterable[str],
        *,
        resolver: Resolver | None = None,
        connector: Connector | None = None,
        timeout: float = 20.0,
        max_reply_bytes: int = DEFAULT_MAX_REPLY_BYTES,
    ) -> None:
        self._allowed = frozenset(h.lower() for h in allowed_hosts)
        self._resolve = resolver or system_resolver
        self._connect = connector or https_connector
        self._timeout = timeout
        self._max_reply = max_reply_bytes

    @property
    def allowed_hosts(self) -> frozenset[str]:
        return self._allowed

    def request(
        self, method: str, url: str, *, body: bytes | None, headers: dict[str, str]
    ) -> Response:
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise EgressRefused("only https egress is allowed")
        if parts.username or parts.password:
            raise EgressRefused("credentials in the url are not allowed")
        host = (parts.hostname or "").lower()
        if host not in self._allowed:
            raise EgressRefused(f"{host or 'the destination'} is not in the grant's egress list")
        try:
            port = parts.port or 443
        except ValueError:
            raise EgressRefused("the url carries an invalid port") from None
        try:
            addresses = self._resolve(host, port)
        except OSError:
            raise EgressFailed("the host did not resolve") from None
        if not addresses:
            raise EgressFailed("the host did not resolve")
        address = [vet_address(a) for a in addresses][0]
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        try:
            connection = self._connect(address, host, port, self._timeout)
            try:
                connection.request(method, target, body=body, headers=headers)
                response = connection.getresponse()
                status = int(response.status)
                data = response.read(self._max_reply + 1)
            finally:
                connection.close()
        except EgressRefused:
            raise
        except Exception as exc:
            raise EgressFailed(f"connection failed ({type(exc).__name__})") from None
        if 300 <= status < 400:
            raise EgressRefused("redirects are not followed")
        if len(data) > self._max_reply:
            raise EgressFailed("the reply is larger than allowed")
        return Response(status=status, data=data)
