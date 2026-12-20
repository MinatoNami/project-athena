from __future__ import annotations

EXECUTOR_COMMAND = "athena-executor"
MANUAL_COMMAND = "manual"

EXECUTOR_ACTIONS: dict[str, str] = {
    "noop": "Do nothing; proves the approval path end to end",
    "secret.rotate": "Rotate a secret through its provider connector",
    "package.pin": "Pin a package to a known clean version",
    "host.firewall_block": "Add a host firewall rule through the node helper",
    "host.container_isolate": "Detach a container from its networks through the node helper",
}

TARGETS: dict[str, str] = {
    "finding.asset": "asset",
    "finding.component": "component",
    "finding.node": "node",
}

PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "${finding.fixed_version}",
        "${finding.vulnerability_id}",
        "${finding.component.name}",
        "${finding.component.ecosystem}",
        "${finding.component.version}",
    }
)
