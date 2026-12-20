from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import exists, select
from sqlalchemy.orm import Session

from athena.db.models import VULNERABILITY, AssetComponent, Component, Finding, Vulnerability
from athena.findings.kinds import CLOSED_STATES, FindingSpec, Subject, record_finding

KIND = "malicious_package"
SOURCE = "intel"
INACTIVE_VULNERABILITY_STATES = ("unmatched", "resolved", "mitigated")


def key_for(vulnerability_id: str, component_id: uuid.UUID) -> str:
    return f"{vulnerability_id}:{component_id}"


def _spec(finding: Finding, vulnerability: Vulnerability, component: Component) -> FindingSpec:
    label = f"{component.name} {component.version}".strip()
    return FindingSpec(
        kind=KIND,
        subject=Subject(asset_id=finding.asset_id),
        key=key_for(vulnerability.id, component.id),
        title=f"Malicious package {label} is installed ({vulnerability.id})",
        severity="critical",
        detail={
            "source": SOURCE,
            "vulnerability_id": vulnerability.id,
            "vulnerability_finding_id": str(finding.id),
            "component_id": str(component.id),
            "ecosystem": component.ecosystem,
            "package": component.name,
            "version": component.version,
            "summary": vulnerability.summary,
        },
    )


def sync_malicious_packages(
    session: Session,
    *,
    asset_id: uuid.UUID | str | None = None,
    vulnerability_id: str | None = None,
) -> dict[str, int]:
    from athena.audit import record

    if asset_id is None and vulnerability_id is None:
        raise ValueError("Scope the sync to an asset or an advisory")
    installed = exists().where(
        AssetComponent.asset_id == Finding.asset_id,
        AssetComponent.component_id == Finding.component_id,
    )
    wanted = (
        select(Finding, Vulnerability, Component)
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .join(Component, Component.id == Finding.component_id)
        .where(
            Finding.kind == VULNERABILITY,
            Finding.state.notin_(INACTIVE_VULNERABILITY_STATES),
            Vulnerability.malicious.is_(True),
            Vulnerability.withdrawn_at.is_(None),
            installed,
        )
    )
    existing = select(Finding).where(
        Finding.kind == KIND,
        Finding.detail["source"].astext == SOURCE,
        Finding.state.notin_(CLOSED_STATES),
    )
    if asset_id is not None:
        wanted = wanted.where(Finding.asset_id == asset_id)
        existing = existing.where(Finding.asset_id == asset_id)
    if vulnerability_id is not None:
        wanted = wanted.where(Finding.vulnerability_id == vulnerability_id)
        existing = existing.where(Finding.detail["vulnerability_id"].astext == vulnerability_id)

    counts = {"raised": 0, "refreshed": 0, "regressed": 0, "resolved": 0}
    present: set[str] = set()
    for finding, vulnerability, component in session.execute(wanted).all():
        raised, outcome = record_finding(session, _spec(finding, vulnerability, component))
        present.add(raised.fingerprint)
        counts["raised" if outcome == "created" else outcome] += 1

    now = datetime.now(UTC)
    for stale in session.execute(existing.with_for_update()).scalars():
        if stale.fingerprint in present:
            continue
        stale.state = "resolved"
        stale.state_changed_at = now
        stale.last_evaluated_at = now
        counts["resolved"] += 1
        record(
            session,
            actor="system:findings",
            action="FINDING_RESOLVED",
            subject=f"finding:{stale.id}",
            detail={
                "kind": KIND,
                "fingerprint": stale.fingerprint,
                "vulnerability_id": (stale.detail or {}).get("vulnerability_id"),
            },
        )
    if counts["raised"] or counts["regressed"]:
        record(
            session,
            actor="system:findings",
            action="MALICIOUS_PACKAGE_RAISED",
            subject=f"asset:{asset_id}" if asset_id is not None else f"advisory:{vulnerability_id}",
            detail={k: v for k, v in counts.items() if v},
        )
    session.flush()
    return counts


def changed(counts: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in counts.items() if v and k != "refreshed"}
