from __future__ import annotations

import ipaddress
import math
import socket
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from fastapi import HTTPException, Request, status

from athena.audit import record_isolated
from athena.config import get_settings

CLIENT_IP_HEADER = "x-athena-client-ip"
FORWARDED_FOR_HEADER = "x-forwarded-for"
LIMITER_STATE_ATTR = "auth_rate_limiter"
ENROL_LIMITER_STATE_ATTR = "node_enrol_rate_limiter"
TRUSTED_PROXIES_STATE_ATTR = "trusted_proxies"
CLIENT_IP_REQUEST_ATTR = "athena_client_ip"
IPV6_BUCKET_PREFIX = 64
MAX_TRACKED_CLIENTS = 50_000
HOSTNAME_CACHE_SECONDS = 30.0

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_ip(value: str | None) -> IPAddress | None:
    if not value:
        return None
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


class TrustedProxies:
    def __init__(
        self,
        entries: str,
        *,
        resolve: Callable[[str], set[str]] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._networks: list[IPNetwork] = []
        self._hostnames: list[str] = []
        for entry in (e.strip() for e in entries.split(",")):
            if not entry:
                continue
            try:
                self._networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                self._hostnames.append(entry)
        self._resolve = resolve or _resolve_hostname
        self._clock = clock
        self._resolved: set[IPAddress] = set()
        self._resolved_at: float | None = None
        self._lock = threading.Lock()

    def __bool__(self) -> bool:
        return bool(self._networks or self._hostnames)

    def contains(self, address: IPAddress | None) -> bool:
        if address is None:
            return False
        if any(address in network for network in self._networks):
            return True
        return address in self._hostname_addresses()

    def _hostname_addresses(self) -> set[IPAddress]:
        if not self._hostnames:
            return set()
        with self._lock:
            now = self._clock()
            stale = self._resolved_at is None or now - self._resolved_at >= HOSTNAME_CACHE_SECONDS
            if stale:
                resolved: set[IPAddress] = set()
                for hostname in self._hostnames:
                    for raw in self._resolve(hostname):
                        if (address := parse_ip(raw)) is not None:
                            resolved.add(address)
                self._resolved = resolved
                self._resolved_at = now
            return self._resolved


def _resolve_hostname(hostname: str) -> set[str]:
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return set()
    return {str(info[4][0]) for info in infos}


def resolve_client_ip(
    peer: str | None,
    headers: Mapping[str, str],
    trusted: TrustedProxies,
) -> IPAddress | None:
    peer_address = parse_ip(peer)
    if not trusted.contains(peer_address):
        return peer_address
    forwarded = parse_ip(headers.get(CLIENT_IP_HEADER))
    if forwarded is not None:
        return forwarded
    chain = headers.get(FORWARDED_FOR_HEADER)
    if chain:
        for hop in reversed(chain.split(",")):
            address = parse_ip(hop)
            if address is None:
                return peer_address
            if not trusted.contains(address):
                return address
    return peer_address


def client_ip(request: Request) -> str | None:
    cached = getattr(request.state, CLIENT_IP_REQUEST_ATTR, None)
    if cached is not None:
        return cached or None
    trusted = getattr(request.app.state, TRUSTED_PROXIES_STATE_ATTR)
    peer = request.client.host if request.client else None
    address = resolve_client_ip(peer, request.headers, trusted)
    value = str(address) if address is not None else (peer or "")
    setattr(request.state, CLIENT_IP_REQUEST_ATTR, value)
    return value or None


def bucket_for(ip: str | None) -> str:
    address = parse_ip(ip)
    if address is None:
        return f"unknown:{ip or ''}"
    if isinstance(address, ipaddress.IPv6Address):
        return str(ipaddress.ip_network(f"{address}/{IPV6_BUCKET_PREFIX}", strict=False))
    return str(address)


@dataclass
class _Window:
    hits: deque[float] = field(default_factory=deque)
    refusing: bool = False


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    retry_after: int = 0
    newly_tripped: bool = False


class SlidingWindowLimiter:
    def __init__(
        self,
        attempts: int,
        window_seconds: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        max_tracked: int = MAX_TRACKED_CLIENTS,
    ) -> None:
        self.attempts = attempts
        self.window_seconds = window_seconds
        self._clock = clock
        self._max_tracked = max_tracked
        self._windows: dict[str, _Window] = {}
        self._lock = threading.Lock()

    def hit(self, key: str) -> Verdict:
        with self._lock:
            now = self._clock()
            window = self._windows.get(key)
            if window is None:
                self._make_room(now)
                window = self._windows[key] = _Window()
            self._expire(window, now)
            if len(window.hits) >= self.attempts:
                retry_after = max(1, math.ceil(window.hits[0] + self.window_seconds - now))
                newly_tripped = not window.refusing
                window.refusing = True
                return Verdict(False, retry_after, newly_tripped)
            window.hits.append(now)
            window.refusing = False
            return Verdict(True)

    def tracked(self) -> int:
        with self._lock:
            return len(self._windows)

    def _expire(self, window: _Window, now: float) -> None:
        horizon = now - self.window_seconds
        while window.hits and window.hits[0] <= horizon:
            window.hits.popleft()

    def _make_room(self, now: float) -> None:
        if len(self._windows) < self._max_tracked:
            return
        for key in list(self._windows):
            window = self._windows[key]
            self._expire(window, now)
            if not window.hits:
                del self._windows[key]
        while len(self._windows) >= self._max_tracked:
            del self._windows[next(iter(self._windows))]


def install(state: object) -> None:
    settings = get_settings()
    setattr(state, TRUSTED_PROXIES_STATE_ATTR, TrustedProxies(settings.trusted_proxies))
    setattr(
        state,
        LIMITER_STATE_ATTR,
        SlidingWindowLimiter(
            settings.auth_rate_limit_attempts, settings.auth_rate_limit_window_seconds
        ),
    )
    setattr(
        state,
        ENROL_LIMITER_STATE_ATTR,
        SlidingWindowLimiter(
            settings.node_enrol_rate_limit_attempts,
            settings.node_enrol_rate_limit_window_seconds,
        ),
    )


def auth_rate_limit(request: Request) -> None:
    _enforce(
        request,
        LIMITER_STATE_ATTR,
        audit_action="AUTH_RATE_LIMITED",
        refusal="Too many sign-in attempts from this address; try again later",
    )


def node_enrol_rate_limit(request: Request) -> None:
    """Runs as a dependency, before the body is read, so a refusal never looks at
    or consumes the enrolment token. Its budget is separate from sign-in's."""
    _enforce(
        request,
        ENROL_LIMITER_STATE_ATTR,
        audit_action="NODE_ENROL_RATE_LIMITED",
        refusal="Too many enrolment attempts from this address; try again later",
    )


def _enforce(request: Request, limiter_attr: str, *, audit_action: str, refusal: str) -> None:
    ip = client_ip(request)
    limiter: SlidingWindowLimiter = getattr(request.app.state, limiter_attr)
    bucket = bucket_for(ip)
    verdict = limiter.hit(bucket)
    if verdict.allowed:
        return
    if verdict.newly_tripped:
        record_isolated(
            actor="anonymous",
            action=audit_action,
            subject=f"ip:{bucket}",
            detail={
                "ip": ip,
                "route": request.url.path,
                "retry_after_seconds": verdict.retry_after,
                "attempts": limiter.attempts,
                "window_seconds": limiter.window_seconds,
            },
        )
    raise HTTPException(
        status.HTTP_429_TOO_MANY_REQUESTS,
        refusal,
        headers={"Retry-After": str(verdict.retry_after)},
    )
