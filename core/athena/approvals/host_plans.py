from __future__ import annotations

import ipaddress
import re
import uuid
from collections.abc import Mapping
from typing import Any

BLOCK_INDICATOR = "indicator.block"
PIN_PACKAGE = "package.pin"
FIREWALL_BLOCK = "host.firewall_block"
FIREWALL_UNBLOCK = "host.firewall_unblock"
DIRECTIONS = ("inbound", "outbound", "both")
MIN_PREFIX = {4: 16, 6: 48}
PIN_ECOSYSTEMS = ("npm", "pypi", "golang")

_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
_PACKAGE = re.compile(r"^[A-Za-z0-9@][A-Za-z0-9@/._~+-]{0,213}$")
_VERSION = re.compile(r"^v?[0-9A-Za-z][0-9A-Za-z.+_~-]{0,99}$")
_REPOSITORY = re.compile(r"^[^\s\x00-\x1f\x7f]{1,300}$")


class HostPlanError(ValueError):
    pass


def node_target(target: str) -> str:
    prefix, _, value = target.partition(":")
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        parsed = None
    if prefix != "node" or parsed is None or str(parsed) != value:
        raise HostPlanError("the target is node:<uuid>")
    return value


def indicator_network(value: Any) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    if not isinstance(value, str) or not value or len(value) > 64:
        raise HostPlanError("the indicator is an IP address or CIDR")
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError:
        raise HostPlanError("the indicator is not a valid IP address or CIDR") from None
    if network.prefixlen < MIN_PREFIX[network.version]:
        raise HostPlanError(
            f"an IPv{network.version} indicator is at least a /{MIN_PREFIX[network.version]}"
        )
    if (
        network.is_loopback
        or network.is_link_local
        or network.is_multicast
        or network.is_unspecified
        or network.is_reserved
        or not network.is_global
    ):
        raise HostPlanError("only a globally routed address is blocked as an indicator")
    return network


def indicator_plan(target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    node_target(target)
    if set(parameters) != {"indicator", "direction"}:
        raise HostPlanError("indicator.block takes exactly indicator and direction")
    network = indicator_network(parameters["indicator"])
    direction = parameters["direction"]
    if direction not in DIRECTIONS:
        raise HostPlanError(f"direction is one of {', '.join(DIRECTIONS)}")
    host_parameters = {"cidr": str(network), "direction": direction}
    return {
        "action": BLOCK_INDICATOR,
        "target": target,
        "indicator": str(network),
        "direction": direction,
        "host_action": {"verb": FIREWALL_BLOCK, "parameters": host_parameters},
        "rollback": {"verb": FIREWALL_UNBLOCK, "parameters": host_parameters},
    }


PIN_KEYS = frozenset(
    {"branch", "diff_sha256", "ecosystem", "package", "from_version", "to_version"}
)
PIN_FORGE_KEYS = frozenset(
    {"base", "base_commit", "diff", "title", "body", "egress", "credentials"}
)


def pin_plan(target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(target, str) or not _REPOSITORY.fullmatch(target):
        raise HostPlanError("the target is a repository")
    if set(parameters) not in (PIN_KEYS, PIN_KEYS | PIN_FORGE_KEYS):
        raise HostPlanError(
            f"package.pin takes exactly {', '.join(sorted(PIN_KEYS))}, "
            f"optionally with {', '.join(sorted(PIN_FORGE_KEYS))}"
        )
    branch = parameters["branch"]
    if not isinstance(branch, str) or not _BRANCH.fullmatch(branch) or ".." in branch:
        raise HostPlanError("branch is not a plain branch name")
    digest = parameters["diff_sha256"]
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise HostPlanError("diff_sha256 must be a lowercase sha256 hex digest")
    ecosystem = parameters["ecosystem"]
    if ecosystem not in PIN_ECOSYSTEMS:
        raise HostPlanError(f"ecosystem is one of {', '.join(PIN_ECOSYSTEMS)}")
    package = parameters["package"]
    if not isinstance(package, str) or not _PACKAGE.fullmatch(package):
        raise HostPlanError("package is not a package name")
    versions = []
    for key in ("from_version", "to_version"):
        value = parameters[key]
        if not isinstance(value, str) or not _VERSION.fullmatch(value):
            raise HostPlanError(f"{key} is not a version")
        versions.append(value)
    if versions[0] == versions[1]:
        raise HostPlanError("the clean version must differ from the installed one")
    return {
        "action": PIN_PACKAGE,
        "target": target,
        "branch": branch,
        "diff_sha256": digest,
        "ecosystem": ecosystem,
        "package": package,
        "pin": versions[1],
        "refused_versions": [versions[0]],
        "rollback": {"close_pull_request": True, "reinstall_previous": False},
    }
