from __future__ import annotations

EXECUTOR_COMMAND = "athena-executor"
MANUAL_COMMAND = "manual"

EXECUTOR_ACTIONS: dict[str, str] = {
    "noop": "Do nothing; proves the approval path end to end",
    "secret.validate": "Check a leaked secret live against its provider",
    "credential.revoke": "Revoke a leaked credential at its provider",
    "secret.rotate": "Rotate a secret through its provider connector",
    "package.pin": "Pin a package to a known clean version, proposed from a patch workspace",
    "indicator.block": "Block an indicator with a host firewall rule through the node helper",
    "host.container_isolate": "Detach a container from its networks through the node helper",
}

AWAITING_PLANNER: frozenset[str] = frozenset({"host.container_isolate"})

TARGETS: dict[str, tuple[str, str]] = {
    "finding": ("finding", "id"),
    "finding.asset": ("asset", "asset_id"),
    "finding.component": ("component", "component_id"),
    "finding.node": ("node", "node_id"),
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
