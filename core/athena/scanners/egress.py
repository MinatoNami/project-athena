from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

HTTPS_PORT = 443

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$")
_WILDCARD = re.compile(rf"^\*\.{_LABEL}(?:\.{_LABEL})+$")


class EgressPolicyError(ValueError):
    pass


def normalise_host(host: str) -> str:
    candidate = (host or "").strip().lower().rstrip(".")
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    if not _HOSTNAME.fullmatch(candidate) or len(candidate) > 253:
        raise EgressPolicyError(f"not a valid destination host: {host!r}")
    return candidate


def _port(value: str | int) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise EgressPolicyError(f"not a valid port: {value!r}") from exc
    if not 0 < port < 65536:
        raise EgressPolicyError(f"not a valid port: {value!r}")
    return port


def split_host_port(value: str, *, default_port: int | None = None) -> tuple[str, int]:
    text = (value or "").strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        if rest.startswith(":"):
            return normalise_host(host), _port(rest[1:])
        if rest or default_port is None:
            raise EgressPolicyError(f"destination needs a port: {value!r}")
        return normalise_host(host), default_port
    if text.count(":") == 1:
        host, port = text.split(":")
        return normalise_host(host), _port(port)
    if default_port is None:
        raise EgressPolicyError(f"destination needs a port: {value!r}")
    return normalise_host(text), default_port


@dataclass(frozen=True)
class Destination:
    host: str
    port: int
    internal: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "host", normalise_host(self.host))
        object.__setattr__(self, "port", _port(self.port))

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    def as_record(self) -> dict:
        return {"host": self.host, "port": self.port, "internal": self.internal}

    @classmethod
    def from_record(cls, record: dict) -> Destination:
        return cls(
            host=record["host"], port=int(record["port"]), internal=bool(record.get("internal"))
        )


@dataclass(frozen=True)
class EgressAllowlist:
    purpose: str
    destinations: tuple[Destination, ...]
    subject: str = ""

    def __post_init__(self) -> None:
        if not self.purpose:
            raise EgressPolicyError("an egress allowlist must name its purpose")
        if not self.destinations:
            raise EgressPolicyError(
                "an egress allowlist must name at least one destination; "
                "a sandbox that needs none runs with network none"
            )
        object.__setattr__(self, "destinations", tuple(dict.fromkeys(self.destinations)))


@dataclass(frozen=True)
class HostPattern:
    host: str
    port: int
    wildcard: bool = False

    def matches(self, destination: Destination) -> bool:
        if destination.port != self.port:
            return False
        if self.wildcard:
            return destination.host.endswith(f".{self.host}")
        return destination.host == self.host


@dataclass(frozen=True)
class OperatorPolicy:
    external: tuple[HostPattern, ...] = ()
    internal: frozenset[Destination] = field(default_factory=frozenset)

    def refusals(self, allowlist: EgressAllowlist) -> list[str]:
        refused = []
        for destination in allowlist.destinations:
            if destination.internal:
                if destination not in self.internal:
                    refused.append(f"{destination} is not one of Athena's internal services")
            elif not any(pattern.matches(destination) for pattern in self.external):
                refused.append(f"{destination} is not in ATHENA_SANDBOX_EGRESS_ALLOW")
        return refused


def parse_host_patterns(text: str) -> tuple[HostPattern, ...]:
    patterns = []
    for raw in (text or "").replace("\n", ",").split(","):
        entry = raw.strip().lower()
        if not entry:
            continue
        wildcard = entry.startswith("*.")
        bare = entry[2:] if wildcard else entry
        host, port = split_host_port(bare, default_port=HTTPS_PORT)
        if wildcard and not _WILDCARD.fullmatch(f"*.{host}"):
            raise EgressPolicyError(
                f"a wildcard must cover a registrable domain, not {raw.strip()!r}"
            )
        patterns.append(HostPattern(host=host, port=port, wildcard=wildcard))
    return tuple(dict.fromkeys(patterns))


def internal_destination_from_url(url: str) -> Destination:
    parts = urlsplit(url)
    if not parts.hostname or not parts.port:
        raise EgressPolicyError(f"internal service URL needs a host and port: {url!r}")
    return Destination(host=parts.hostname, port=parts.port, internal=True)


def address_permitted(address: str, *, internal: bool) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    if internal:
        return ip.is_private
    return ip.is_global
