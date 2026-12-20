from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from athena_executor.credentials import ApplyContext

MAX_BODY = 1_000_000
TIMEOUT = 15.0


class ProviderUnreachable(Exception):
    pass


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None


class Transport(Protocol):
    def request(
        self, method: str, url: str, *, headers: Mapping[str, str], body: bytes | None = None
    ) -> HttpResponse: ...


TransportFactory = Callable[["ApplyContext"], Transport]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def send(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes | None,
    timeout: float,
) -> HttpResponse:
    request = urllib.request.Request(  # noqa: S310
        url, data=body, method=method, headers=dict(headers)
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            return HttpResponse(
                response.status, response.read(MAX_BODY), dict(response.headers.items())
            )
    except urllib.error.HTTPError as exc:
        with exc:
            return HttpResponse(exc.code, exc.read(MAX_BODY), dict(exc.headers.items()))
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise ProviderUnreachable(type(exc).__name__) from None


class ProxiedTransport:
    def __init__(self, proxy_url: str, *, timeout: float = TIMEOUT) -> None:
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"https": proxy_url}), _NoRedirect()
        )
        self._timeout = timeout

    def request(
        self, method: str, url: str, *, headers: Mapping[str, str], body: bytes | None = None
    ) -> HttpResponse:
        if urlsplit(url).scheme != "https":
            raise ProviderUnreachable("provider calls are HTTPS only")
        return send(self._opener, method, url, headers, body, self._timeout)


def proxied(context: ApplyContext) -> Transport:
    return ProxiedTransport(context.egress_proxy_url())
