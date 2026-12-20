from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

MAX_CLOCK_SKEW = timedelta(minutes=5)
TASK_TTL = timedelta(minutes=15)

CAPABILITIES: dict[str, str] = {
    "get_system_info": "OS, kernel, hostname, machine identity",
    "list_packages": "installed OS packages and versions",
    "list_processes": "running processes",
    "list_services": "system services and their state",
    "list_ports": "listening sockets",
    "inspect_docker": "local images and containers",
    "check_file_integrity": "hash, mode, owner and mtime of operator-configured system paths",
    "list_pth_files": ".pth start-up files in system site-packages",
    "list_agent_configs": "system-wide MCP and agent config files: path, hash, server names",
    "list_binaries": "ELF build IDs of package-owned and running binaries",
    "list_auth_events": "authentication events from the system journal",
    "run_evidence_query": "one allowlisted read-only osquery query, named by id",
}

EVIDENCE_CAPABILITY = "run_evidence_query"
HELPER_CAPABILITY = "helper_grant"
HELPER_OPS = ("apply", "verify", "rollback")
HELPER_ARGS = frozenset({"op", "grant_id", "grant_payload", "grant_signature"})


class ProtocolError(ValueError):
    pass


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise ProtocolError("Malformed base64") from exc


def canonical_request(
    *, method: str, path: str, timestamp: str, nonce: str, body: bytes
) -> bytes:
    digest = hashlib.sha256(body).hexdigest()
    return "\n".join([method.upper(), path, timestamp, nonce, digest]).encode("utf-8")


def verify_node_signature(
    *, public_key: bytes, signature: str, method: str, path: str, timestamp: str,
    nonce: str, body: bytes,
) -> None:
    try:
        issued = datetime.fromisoformat(timestamp)
    except ValueError as exc:
        raise ProtocolError("Malformed timestamp") from exc
    if issued.tzinfo is None:
        issued = issued.replace(tzinfo=UTC)

    if abs(datetime.now(UTC) - issued) > MAX_CLOCK_SKEW:
        raise ProtocolError("Request timestamp outside the accepted window")

    message = canonical_request(
        method=method, path=path, timestamp=timestamp, nonce=nonce, body=body
    )
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(unb64(signature), message)
    except (InvalidSignature, ValueError) as exc:
        raise ProtocolError("Signature verification failed") from exc


def canonical_envelope(envelope: dict[str, Any]) -> bytes:
    body = {k: v for k, v in envelope.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def sign_envelope(envelope: dict[str, Any], private_key: Ed25519PrivateKey) -> dict[str, Any]:
    return {**envelope, "signature": b64(private_key.sign(canonical_envelope(envelope)))}


def build_task_envelope(
    *, task_id: str, capability: str, args: dict[str, Any], nonce: str,
    issued_at: datetime | None = None,
) -> dict[str, Any]:
    if capability == HELPER_CAPABILITY:
        _check_helper_args(args)
    elif capability not in CAPABILITIES:
        raise ProtocolError(f"Unknown capability {capability!r}")
    if capability == EVIDENCE_CAPABILITY:
        _check_evidence_args(args)
    issued = issued_at or datetime.now(UTC)
    return {
        "task_id": task_id,
        "capability": capability,
        "args": args,
        "issued_at": issued.isoformat(),
        "expires_at": (issued + TASK_TTL).isoformat(),
        "nonce": nonce,
    }


def _check_evidence_args(args: dict[str, Any]) -> None:
    from athena.nodes.evidence_queries import EVIDENCE_QUERIES

    if set(args) != {"query_id"} or args.get("query_id") not in EVIDENCE_QUERIES:
        raise ProtocolError("run_evidence_query takes only an allowlisted query_id")


def _check_helper_args(args: dict[str, Any]) -> None:
    if set(args) != HELPER_ARGS or args.get("op") not in HELPER_OPS:
        raise ProtocolError("helper_grant carries exactly an op and a verbatim signed grant")
    if not all(isinstance(args[key], str) and args[key] for key in HELPER_ARGS):
        raise ProtocolError("helper_grant arguments must be non-empty strings")
