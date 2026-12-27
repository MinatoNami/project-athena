from __future__ import annotations

import uuid
from collections.abc import Mapping
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from athena.audit import record
from athena.db.models import Finding, RuntimePolicy
from athena.runtime import tetragon as t
from athena.runtime.policy import generate
from athena.runtime.validate import validate_policy

DRAFT = "draft"
VALIDATED = "validated"
OBSERVING = "observing"
ENFORCING = "enforcing"
REMOVED = "removed"
STATUSES = (DRAFT, VALIDATED, OBSERVING, ENFORCING, REMOVED)
TRANSITIONS: dict[str, frozenset[str]] = {
    DRAFT: frozenset(),
    VALIDATED: frozenset({OBSERVING, DRAFT}),
    OBSERVING: frozenset({VALIDATED, DRAFT}),
    ENFORCING: frozenset(),
    REMOVED: frozenset({VALIDATED, DRAFT}),
}


class PolicyStoreError(ValueError):
    pass


def _subject(policy: RuntimePolicy) -> str:
    return f"runtime_policy:{policy.id}"


def _check_finding(session: Session, finding_id: uuid.UUID | None) -> None:
    if finding_id is not None and session.get(Finding, finding_id) is None:
        raise PolicyStoreError("no such finding")


def _latest(session: Session, name: str) -> RuntimePolicy | None:
    return session.execute(
        select(RuntimePolicy)
        .where(RuntimePolicy.name == name)
        .order_by(RuntimePolicy.version.desc())
        .limit(1)
        .with_for_update()
    ).scalar_one_or_none()


def _store(
    session: Session,
    *,
    document: dict[str, Any],
    spec: dict[str, Any] | None,
    source: str,
    actor: str,
    finding_id: uuid.UUID | None,
) -> tuple[RuntimePolicy, bool]:
    _check_finding(session, finding_id)
    name = document["metadata"]["name"]
    digest = t.content_hash(document)
    session.execute(
        select(func.pg_advisory_xact_lock(func.hashtext(f"athena.runtime_policy:{name}")))
    )
    latest = _latest(session, name)
    if latest is not None and latest.content_hash == digest:
        return latest, False
    policy = RuntimePolicy(
        name=name,
        version=(latest.version + 1) if latest else 1,
        kind=document["kind"],
        source=source,
        content_hash=digest,
        spec=spec,
        document=document,
        status=DRAFT,
        validation_errors=[],
        finding_id=finding_id,
        created_by=actor,
    )
    session.add(policy)
    session.flush()
    record(
        session,
        actor=actor,
        action="RUNTIME_POLICY_CREATED",
        subject=_subject(policy),
        detail={
            "name": policy.name,
            "version": policy.version,
            "kind": policy.kind,
            "source": source,
            "content_hash": digest,
            "finding_id": str(finding_id) if finding_id else None,
            "mode": "observe",
        },
    )
    return policy, True


def create_from_spec(
    session: Session,
    spec: Any,
    *,
    actor: str,
    finding_id: uuid.UUID | None = None,
) -> tuple[RuntimePolicy, bool]:
    generated = generate(spec)
    return _store(
        session,
        document=generated.document,
        spec=spec.model_dump(mode="json"),
        source="generated",
        actor=actor,
        finding_id=finding_id,
    )


def create_from_document(
    session: Session,
    document: Mapping[str, Any],
    *,
    actor: str,
    finding_id: uuid.UUID | None = None,
) -> tuple[RuntimePolicy, bool]:
    metadata = document.get("metadata") if isinstance(document, Mapping) else None
    name = metadata.get("name") if isinstance(metadata, Mapping) else None
    kind = document.get("kind") if isinstance(document, Mapping) else None
    if not isinstance(name, str) or not t.DNS1123_SUBDOMAIN.match(name) or len(name) > 253:
        raise PolicyStoreError("a supplied policy needs a DNS-1123 metadata.name")
    if kind not in t.KINDS:
        raise PolicyStoreError(f"kind must be one of {', '.join(t.KINDS)}")
    return _store(
        session,
        document=dict(document),
        spec=None,
        source="supplied",
        actor=actor,
        finding_id=finding_id,
    )


def validate_stored(session: Session, policy: RuntimePolicy, *, actor: str) -> RuntimePolicy:
    report = validate_policy(policy.document)
    errors = list(report.errors)
    if report.content_hash != policy.content_hash:
        errors.append("content_hash: stored hash does not match the stored document")
    before = policy.status
    policy.validation_errors = errors
    policy.validated_at = func.now()
    if errors:
        policy.status = DRAFT
    elif before == DRAFT:
        policy.status = VALIDATED
    if policy.status != before:
        policy.status_changed_by = actor
        policy.status_changed_at = func.now()
    session.flush()
    session.refresh(policy)
    record(
        session,
        actor=actor,
        action="RUNTIME_POLICY_VALIDATED",
        subject=_subject(policy),
        detail={
            "name": policy.name,
            "version": policy.version,
            "content_hash": policy.content_hash,
            "ok": not errors,
            "errors": errors[:20],
            "status_before": before,
            "status_after": policy.status,
        },
    )
    return policy


def set_status(
    session: Session, policy: RuntimePolicy, status: str, *, actor: str
) -> RuntimePolicy:
    allowed = TRANSITIONS.get(policy.status, frozenset())
    if status not in TRANSITIONS:
        raise PolicyStoreError(f"unknown status {status!r}")
    if status not in allowed:
        raise PolicyStoreError(f"cannot move a {policy.status} policy to {status}")
    before = policy.status
    policy.status = status
    policy.status_changed_by = actor
    policy.status_changed_at = func.now()
    session.flush()
    session.refresh(policy)
    record(
        session,
        actor=actor,
        action="RUNTIME_POLICY_STATUS",
        subject=_subject(policy),
        detail={
            "name": policy.name,
            "version": policy.version,
            "content_hash": policy.content_hash,
            "from": before,
            "to": status,
        },
    )
    return policy


def settle_status(
    session: Session, policy: RuntimePolicy, status: str, *, actor: str, reason: dict[str, Any]
) -> bool:
    if status not in STATUSES:
        raise PolicyStoreError(f"unknown status {status!r}")
    if policy.status == status:
        return False
    before = policy.status
    policy.status = status
    policy.status_changed_by = actor
    policy.status_changed_at = func.now()
    session.flush()
    record(
        session,
        actor=actor,
        action="RUNTIME_POLICY_STATUS",
        subject=_subject(policy),
        detail={
            "name": policy.name,
            "version": policy.version,
            "content_hash": policy.content_hash,
            "from": before,
            "to": status,
            **reason,
        },
    )
    return True


def serialise(policy: RuntimePolicy, *, include_document: bool = True) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": str(policy.id),
        "name": policy.name,
        "version": policy.version,
        "kind": policy.kind,
        "source": policy.source,
        "content_hash": policy.content_hash,
        "status": policy.status,
        "validation_errors": list(policy.validation_errors or []),
        "finding_id": str(policy.finding_id) if policy.finding_id else None,
        "created_by": policy.created_by,
        "created_at": policy.created_at,
        "validated_at": policy.validated_at,
        "status_changed_by": policy.status_changed_by,
        "status_changed_at": policy.status_changed_at,
    }
    if include_document:
        body["spec"] = policy.spec
        body["document"] = policy.document
    return body
