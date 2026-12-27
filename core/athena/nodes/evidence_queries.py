from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class EvidenceQuery:
    id: str
    description: str
    platforms: frozenset[str]


def _query(query_id: str, description: str) -> tuple[str, EvidenceQuery]:
    return query_id, EvidenceQuery(
        id=query_id, description=description, platforms=frozenset({"linux"})
    )


EVIDENCE_QUERIES: dict[str, EvidenceQuery] = dict(
    [
        _query(
            "process_loaded_libraries",
            "shared libraries mapped into each running process (pid, process name, library path)",
        ),
        _query(
            "listening_sockets_by_process",
            "listening sockets with the process and binary that owns each",
        ),
        _query(
            "running_process_binaries",
            "running processes with their binary path, owner, start time and whether the "
            "binary still exists on disk; never command lines",
        ),
        _query(
            "recent_system_binary_changes",
            "files under system binary and library paths modified in the last 14 days",
        ),
        _query(
            "cron_entries",
            "system and user crontab entries",
        ),
        _query(
            "non_vendor_systemd_units",
            "systemd units whose unit file is not shipped by a package",
        ),
        _query(
            "loaded_kernel_modules",
            "loaded kernel modules",
        ),
        _query(
            "ssh_authorized_keys",
            "authorized_keys files per user with key algorithm, never the key material",
        ),
        _query(
            "setuid_binaries",
            "setuid and setgid binaries",
        ),
    ]
)

UNAVAILABLE = "unavailable"


def describe() -> str:
    return "\n".join(f"- {query.id}: {query.description}" for query in EVIDENCE_QUERIES.values())
