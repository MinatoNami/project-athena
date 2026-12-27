from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.db.models import FINDING_KINDS, VULNERABILITY, Finding

DETECTION = "detection"
INCIDENT = "incident"
RESERVED_KINDS = frozenset({DETECTION, INCIDENT})
RECORDABLE_KINDS = frozenset(FINDING_KINDS) - RESERVED_KINDS - {VULNERABILITY}

VULNERABILITY_FINDING = 2002
COMPLIANCE_FINDING = 2003
DETECTION_FINDING = 2004
INCIDENT_FINDING = 2005
DATA_SECURITY_FINDING = 2006
APPLICATION_SECURITY_POSTURE_FINDING = 2007

CLASS_UID = {
    VULNERABILITY: VULNERABILITY_FINDING,
    "misconfiguration": COMPLIANCE_FINDING,
    "exposure": COMPLIANCE_FINDING,
    "secret": DATA_SECURITY_FINDING,
    "malicious_package": DETECTION_FINDING,
    "ai_asset": APPLICATION_SECURITY_POSTURE_FINDING,
    "detection": DETECTION_FINDING,
    "incident": INCIDENT_FINDING,
}

SEVERITIES = ("informational", "low", "medium", "high", "critical")

CLOSED_STATES = ("resolved", "false_positive", "mitigated", "accepted_risk")


@dataclass(frozen=True)
class Subject:
    asset_id: uuid.UUID | None = None
    node_id: uuid.UUID | None = None
    cloud_resource_ref: str | None = None
    identity_ref: str | None = None

    def is_empty(self) -> bool:
        return not any((self.asset_id, self.node_id, self.cloud_resource_ref, self.identity_ref))

    def canonical(self) -> list[str | None]:
        return [
            str(self.asset_id) if self.asset_id else None,
            str(self.node_id) if self.node_id else None,
            self.cloud_resource_ref,
            self.identity_ref,
        ]


@dataclass(frozen=True)
class FindingSpec:
    kind: str
    subject: Subject
    key: str
    title: str
    severity: str
    detail: dict[str, Any] = field(default_factory=dict)


def vulnerability_fingerprint(
    vulnerability_id: str, asset_id: uuid.UUID, component_id: uuid.UUID
) -> str:
    return f"{VULNERABILITY}:{vulnerability_id}:{asset_id}:{component_id}"


def fingerprint(kind: str, subject: Subject, key: str) -> str:
    if kind not in CLASS_UID:
        raise ValueError(f"Unknown finding kind {kind!r}")
    canonical = json.dumps([kind, subject.canonical(), key], separators=(",", ":"))
    return f"{kind}:{hashlib.sha256(canonical.encode()).hexdigest()}"


def fingerprint_of(finding: Finding) -> str:
    if finding.kind == VULNERABILITY:
        return vulnerability_fingerprint(
            finding.vulnerability_id, finding.asset_id, finding.component_id
        )
    if finding.fingerprint is None:
        raise ValueError(f"Finding {finding.id} of kind {finding.kind!r} has no fingerprint")
    return finding.fingerprint


def _validate(spec: FindingSpec) -> None:
    if spec.kind == VULNERABILITY:
        raise ValueError("Vulnerability findings are recorded by correlation")
    if spec.kind in RESERVED_KINDS:
        raise ValueError(f"Finding kind {spec.kind!r} is reserved")
    if spec.kind not in RECORDABLE_KINDS:
        raise ValueError(f"Unknown finding kind {spec.kind!r}")
    if spec.subject.is_empty():
        raise ValueError("A finding needs at least one subject")
    if spec.severity not in SEVERITIES:
        raise ValueError(f"Unknown severity {spec.severity!r}")
    if not spec.key:
        raise ValueError("A finding needs a stable key")


def record_finding(session: Session, spec: FindingSpec) -> tuple[Finding, str]:
    _validate(spec)
    return _upsert(session, spec)


def record_detection(
    session: Session,
    spec: FindingSpec,
    merge: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]] | None = None,
) -> tuple[Finding, str]:
    if spec.kind != DETECTION:
        raise ValueError("record_detection records detection findings only")
    if spec.subject.is_empty():
        raise ValueError("A finding needs at least one subject")
    if spec.severity not in SEVERITIES:
        raise ValueError(f"Unknown severity {spec.severity!r}")
    if not spec.key:
        raise ValueError("A finding needs a stable key")
    return _upsert(session, spec, merge)


def record_incident(session: Session, spec: FindingSpec) -> tuple[Finding, str]:
    if spec.kind != INCIDENT:
        raise ValueError("record_incident records incident findings only")
    if spec.subject.is_empty():
        raise ValueError("A finding needs at least one subject")
    if spec.severity not in SEVERITIES:
        raise ValueError(f"Unknown severity {spec.severity!r}")
    if not spec.key:
        raise ValueError("A finding needs a stable key")
    return _upsert(session, spec)


def _upsert(
    session: Session,
    spec: FindingSpec,
    merge: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]] | None = None,
) -> tuple[Finding, str]:
    from athena.audit import record

    identity = fingerprint(spec.kind, spec.subject, spec.key)
    now = datetime.now(UTC)
    existing = session.execute(
        select(Finding)
        .where(Finding.kind == spec.kind, Finding.fingerprint == identity)
        .with_for_update()
    ).scalar_one_or_none()

    if existing is None:
        finding = Finding(
            kind=spec.kind,
            class_uid=CLASS_UID[spec.kind],
            group_key=f"{spec.kind}:{spec.key}",
            asset_id=spec.subject.asset_id,
            node_id=spec.subject.node_id,
            cloud_resource_ref=spec.subject.cloud_resource_ref,
            identity_ref=spec.subject.identity_ref,
            fingerprint=identity,
            title=spec.title,
            severity=spec.severity,
            detail=spec.detail,
            state="discovered",
            first_seen=now,
            state_changed_at=now,
            last_evaluated_at=now,
        )
        session.add(finding)
        session.flush()
        return finding, "created"

    existing.title = spec.title
    existing.severity = spec.severity
    existing.detail = merge(existing.detail or {}, spec.detail) if merge else spec.detail
    existing.last_evaluated_at = now
    if existing.state == "resolved":
        existing.state = "regressed"
        existing.state_changed_at = now
        record(
            session,
            actor="system:findings",
            action="FINDING_REGRESSED",
            subject=f"finding:{existing.id}",
            detail={"kind": existing.kind, "fingerprint": identity},
        )
        return existing, "regressed"
    return existing, "refreshed"


def resolve_absent(
    session: Session,
    *,
    kind: str,
    subject: Subject,
    present: set[str],
    complete: bool,
) -> int:
    from athena.audit import record

    if not complete:
        return 0
    if subject.is_empty():
        raise ValueError("Resolving needs a subject to scope it")
    stmt = select(Finding).where(
        Finding.kind == kind,
        Finding.kind != VULNERABILITY,
        Finding.state.notin_(CLOSED_STATES),
        ~Finding.detail.has_key("code"),
    )
    for column, value in (
        (Finding.asset_id, subject.asset_id),
        (Finding.node_id, subject.node_id),
        (Finding.cloud_resource_ref, subject.cloud_resource_ref),
        (Finding.identity_ref, subject.identity_ref),
    ):
        if value is not None:
            stmt = stmt.where(column == value)
    now = datetime.now(UTC)
    resolved = 0
    for finding in session.execute(stmt.with_for_update()).scalars():
        if finding.fingerprint in present:
            continue
        finding.state = "resolved"
        finding.state_changed_at = now
        finding.last_evaluated_at = now
        resolved += 1
        record(
            session,
            actor="system:findings",
            action="FINDING_RESOLVED",
            subject=f"finding:{finding.id}",
            detail={"kind": finding.kind, "fingerprint": finding.fingerprint},
        )
    return resolved


def resolve_observed_clean(
    session: Session,
    *,
    kind: str,
    subject: Subject,
    key: str,
    evidence: dict[str, Any] | None = None,
) -> Finding | None:
    from athena.audit import record

    if kind == VULNERABILITY or kind not in RECORDABLE_KINDS:
        raise ValueError(f"Finding kind {kind!r} is not resolved here")
    if subject.is_empty():
        raise ValueError("Resolving needs a subject to scope it")
    identity = fingerprint(kind, subject, key)
    finding = session.execute(
        select(Finding)
        .where(
            Finding.kind == kind,
            Finding.fingerprint == identity,
            Finding.state.notin_(CLOSED_STATES),
        )
        .with_for_update()
    ).scalar_one_or_none()
    if finding is None:
        return None
    now = datetime.now(UTC)
    finding.state = "resolved"
    finding.state_changed_at = now
    finding.last_evaluated_at = now
    record(
        session,
        actor="system:findings",
        action="FINDING_RESOLVED",
        subject=f"finding:{finding.id}",
        detail={"kind": kind, "fingerprint": identity, "observed_clean": evidence or {}},
    )
    return finding
