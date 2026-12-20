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

NODE_TARGET = re.compile(r"^node:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")
UNIT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_.@-]{0,240}\.service$")
CONTAINER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
PACKAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$")
VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,127}$")
MIN_PREFIX = {4: 8, 6: 16}
FORBIDDEN = (
    ipaddress.ip_address("127.0.0.1"),
    ipaddress.ip_address("::1"),
    ipaddress.ip_address("0.0.0.0"),  # noqa: S104
    ipaddress.ip_address("::"),
)


def _exact(parameters: Mapping[str, Any], *keys: str) -> None:
    if set(parameters) != set(keys):
        raise ValueError(f"parameters must be exactly {sorted(keys)}")


def _text(parameters: Mapping[str, Any], key: str, pattern: re.Pattern[str]) -> str:
    value = parameters[key]
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f"{key} is not a plain value")
    return value


def _flag(parameters: Mapping[str, Any], key: str) -> bool:
    value = parameters[key]
    if not isinstance(value, bool):
        raise ValueError(f"{key} must be true or false")  # noqa: TRY004
    return value


def _firewall(parameters: Mapping[str, Any]) -> dict[str, Any]:
    _exact(parameters, "address", "direction")
    address, direction = parameters["address"], parameters["direction"]
    if not isinstance(address, str):
        raise ValueError("address must be an IP address or CIDR network")  # noqa: TRY004
    try:
        network = ipaddress.ip_network(address, strict=False)
    except ValueError:
        raise ValueError("address must be an IP address or CIDR network") from None
    if network.prefixlen < MIN_PREFIX[network.version]:
        raise ValueError("refusing to block a network that wide")
    if any(ip.version == network.version and ip in network for ip in FORBIDDEN):
        raise ValueError("refusing to block loopback or unspecified addresses")
    if direction not in ("inbound", "outbound"):
        raise ValueError("direction must be inbound or outbound")
    return {"network": str(network), "direction": direction}


def _service(parameters: Mapping[str, Any]) -> dict[str, Any]:
    _exact(parameters, "unit", "disable")
    return {"unit": _text(parameters, "unit", UNIT), "disable": _flag(parameters, "disable")}


def _container(parameters: Mapping[str, Any]) -> dict[str, Any]:
    _exact(parameters, "container")
    return {"container": _text(parameters, "container", CONTAINER)}


def _package(parameters: Mapping[str, Any]) -> dict[str, Any]:
    _exact(parameters, "package", "version", "reinstall_previous")
    return {
        "package": _text(parameters, "package", PACKAGE),
        "version": _text(parameters, "version", VERSION),
        "reinstall_previous": _flag(parameters, "reinstall_previous"),
    }


SPECS: dict[str, tuple[str, str, str, Callable[[Mapping[str, Any]], dict[str, Any]]]] = {
    FIREWALL_BLOCK: ("firewall.block", "firewall.unblock", "ruleset", _firewall),
    SERVICE_STOP: ("service.stop", "service.restore", "unit_state", _service),
    CONTAINER_ISOLATE: (
        "container.isolate",
        "container.reattach",
        "network_attachments",
        _container,
    ),
    PACKAGE_PIN: ("package.pin", "package.restore", "installed_version", _package),
}
HOST_ACTIONS: frozenset[str] = frozenset(SPECS)


def host_plan(action: str, target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    verb, inverse, snapshot, check = SPECS[action]
    match = NODE_TARGET.fullmatch(target or "")
    if match is None:
        raise ValueError("a host action targets node:<uuid>")
    return {
        "action": action,
        "target": f"node:{uuid.UUID(match.group(1))}",
        "runs_via": "node_helper",
        "verb": verb,
        "inverse": inverse,
        "snapshot": snapshot,
        "change": check(parameters),
    }


def planner(action: str) -> Callable[[str, Mapping[str, Any]], dict[str, Any]]:
    def plan(target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
        return host_plan(action, target, parameters)

    return plan
