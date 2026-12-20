from __future__ import annotations

import ipaddress
import re
import uuid
from collections.abc import Callable, Mapping
from typing import Any

FIREWALL_BLOCK = "host.firewall_block"
SERVICE_STOP = "host.service_stop"
CONTAINER_ISOLATE = "host.container_isolate"
PACKAGE_PIN = "host.package_pin"

NODE_TARGET = re.compile(r"^node:([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$")
UNIT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_.@-]{0,240}\.service$")
CONTAINER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
PACKAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$")
VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,127}$")
DIRECTIONS = ("inbound", "outbound", "both")
MIN_PREFIX = {4: 8, 6: 16}
FORBIDDEN = (
    ipaddress.IPv4Address("127.0.0.1"),
    ipaddress.IPv6Address(1),
    ipaddress.IPv4Address(0),
    ipaddress.IPv6Address(0),
)


class HelperPlanError(ValueError):
    pass


def _exact(parameters: Mapping[str, Any], *keys: str) -> None:
    if set(parameters) != set(keys):
        raise HelperPlanError(f"parameters must be exactly {sorted(keys)}")


def _text(parameters: Mapping[str, Any], key: str, pattern: re.Pattern[str]) -> str:
    value = parameters[key]
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise HelperPlanError(f"{key} is not a plain value")
    return value


def _flag(parameters: Mapping[str, Any], key: str) -> bool:
    value = parameters[key]
    if not isinstance(value, bool):
        raise HelperPlanError(f"{key} must be true or false")
    return value


def _firewall(parameters: Mapping[str, Any]) -> dict[str, Any]:
    _exact(parameters, "cidr", "direction")
    cidr, direction = parameters["cidr"], parameters["direction"]
    if not isinstance(cidr, str):
        cidr = ""
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        raise HelperPlanError("cidr must be an IP address or CIDR network") from None
    if network.prefixlen < MIN_PREFIX[network.version]:
        raise HelperPlanError("refusing to block a network that wide")
    if any(ip.version == network.version and ip in network for ip in FORBIDDEN):
        raise HelperPlanError("refusing to block loopback or unspecified addresses")
    if direction not in DIRECTIONS:
        raise HelperPlanError(f"direction is one of {', '.join(DIRECTIONS)}")
    return {"network": str(network), "direction": direction}


def _service(parameters: Mapping[str, Any]) -> dict[str, Any]:
    _exact(parameters, "unit", "disable")
    unit = _text(parameters, "unit", UNIT)
    return {"unit": unit, "disable": _flag(parameters, "disable")}


def _isolate(parameters: Mapping[str, Any]) -> dict[str, Any]:
    _exact(parameters, "container")
    return {"container": _text(parameters, "container", CONTAINER)}


def _package(parameters: Mapping[str, Any]) -> dict[str, Any]:
    _exact(parameters, "package", "version", "reinstall_previous")
    return {
        "package": _text(parameters, "package", PACKAGE),
        "version": _text(parameters, "version", VERSION),
        "reinstall_previous": _flag(parameters, "reinstall_previous"),
    }


Check = Callable[[Mapping[str, Any]], dict[str, Any]]
SPECS: dict[str, tuple[str, str, str, Check]] = {
    FIREWALL_BLOCK: ("firewall.block", "firewall.unblock", "ruleset", _firewall),
    SERVICE_STOP: ("service.stop", "service.restore", "unit_state", _service),
    CONTAINER_ISOLATE: (
        "container.isolate",
        "container.reattach",
        "networks",
        _isolate,
    ),
    PACKAGE_PIN: ("package.pin", "package.restore", "installed_version", _package),
}
HELPER_ACTIONS: frozenset[str] = frozenset(SPECS)


def helper_node(target: str) -> uuid.UUID:
    match = NODE_TARGET.fullmatch(target or "")
    if match is None:
        raise HelperPlanError("a host action targets node:<uuid>")
    return uuid.UUID(match.group(1))


def helper_plan(action: str, target: str, parameters: Mapping[str, Any]) -> dict:
    verb, inverse, snapshot, check = SPECS[action]
    return {
        "action": action,
        "target": f"node:{helper_node(target)}",
        "runs_via": "node_helper",
        "verb": verb,
        "inverse": inverse,
        "snapshot": snapshot,
        "change": check(parameters),
    }
