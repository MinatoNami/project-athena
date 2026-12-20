from __future__ import annotations

import base64
import http.client
import ssl
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

DEFAULT_MAX_REPLY_BYTES = 8 * 1024 * 1024

Connector = Callable[["ProxyRoute", str, int, float], Any]


class EgressRefused(RuntimeError):
    pass


class EgressFailed(RuntimeError):
    pass


@dataclass(frozen=True)
class Response:
    status: int
    data: bytes


@dataclass(frozen=True)
class ProxyRoute:
    host: str
    port: int
    authorization: str


def proxy_route(proxy_url: str) -> ProxyRoute:
    parts = urlsplit(proxy_url)
    if parts.scheme != "http" or not parts.hostname or not parts.username:
        raise EgressRefused("the egress proxy url must be http://<grant>:@host:port")
    try:
        port = parts.port or 3129
    except ValueError:
        raise EgressRefused("the egress proxy url carries an invalid port") from None
    token = f"{unquote(parts.username)}:{unquote(parts.password or '')}"
    authorization = "Basic " + base64.b64encode(token.encode("ascii")).decode("ascii")
    return ProxyRoute(host=parts.hostname, port=port, authorization=authorization)


def tunnel_connector(route: ProxyRoute, host: str, port: int, timeout: float) -> Any:
    connection = http.client.HTTPSConnection(
        route.host, route.port, timeout=timeout, context=ssl.create_default_context()
    )
    connection.set_tunnel(host, port, headers={"Proxy-Authorization": route.authorization})
    return connection


class ProxiedHttps:
    def __init__(
        self,
        allowed_hosts: Iterable[str],
        proxy_url: str,
        *,
        connector: Connector | None = None,
        timeout: float = 20.0,
        max_reply_bytes: int = DEFAULT_MAX_REPLY_BYTES,
    ) -> None:
        self._allowed = frozenset(h.lower() for h in allowed_hosts)
        self._route = proxy_route(proxy_url)
        self._connect = connector or tunnel_connector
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
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        try:
            connection = self._connect(self._route, host, port, self._timeout)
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
