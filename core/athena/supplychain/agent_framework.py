from __future__ import annotations

import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.db.models import Asset, AssetComponent, Component, Finding
from athena.findings.kinds import (
    CLOSED_STATES,
    FindingSpec,
    Subject,
    record_finding,
    resolve_absent,
)
from athena.scanners.startup_hooks import AGENT_FRAMEWORK_ADVISORIES, MALICIOUS_HOOKS

KIND = "malicious_package"
KEY_PREFIX = "agent-framework:"
ECOSYSTEM = "pypi"
PACKAGE = "agent-framework"
BAD_VERSIONS = ("1.26.1", "1.26.2")
CLEAN_PIN = "1.26.0"
SEVERITY = "critical"
SOURCE = "athena-supply-chain-rules"

_RELEASE = re.compile(r"v?(\d+(?:\.\d+)*)")


def _release(version: str) -> tuple[int, ...] | None:
    match = _RELEASE.fullmatch(version.strip().lower())
    if match is None:
        return None
    parts = [int(part) for part in match.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


_BAD = {_release(version): version for version in BAD_VERSIONS}


def bad_version(version: str) -> str | None:
    return _BAD.get(_release(version))


def _hook_for(version: str) -> dict[str, str] | None:
    hook = next((h for h in MALICIOUS_HOOKS if h.version == version), None)
    if hook is None:
        return None
    return {"file_name": hook.file_name, "module": hook.module, "sha256": hook.sha256}


def spec(subject: Subject, *, version: str, observed: list[dict[str, Any]]) -> FindingSpec:
    return FindingSpec(
        kind=KIND,
        subject=subject,
        key=f"{KEY_PREFIX}{version}",
        title=f"Malicious release agent-framework {version} is installed",
        severity=SEVERITY,
        detail={
            "source": SOURCE,
            "rule": "agent-framework-bad-version",
            "ecosystem": ECOSYSTEM,
            "package": PACKAGE,
            "version": version,
            "bad_versions": list(BAD_VERSIONS),
            "clean_pin": CLEAN_PIN,
            "advisories": list(AGENT_FRAMEWORK_ADVISORIES),
            "startup_hook": _hook_for(version),
            "observed": observed[:20],
            "guidance": (
                "The release ran its .pth hook at every Python start, so treat every "
                "environment it was installed in as compromised: rotate credentials it "
                "could read, then pin agent-framework to 1.26.0 or a later clean release."
            ),
        },
    )


def matches(session: Session, asset: Asset) -> dict[str, list[dict[str, Any]]]:
    rows = session.execute(
        select(Component.version, Component.name, AssetComponent.scope, AssetComponent.install_path)
        .join(AssetComponent, AssetComponent.component_id == Component.id)
        .where(
            AssetComponent.asset_id == asset.id,
            Component.ecosystem == ECOSYSTEM,
            Component.name == PACKAGE,
        )
        .order_by(Component.version, AssetComponent.scope, AssetComponent.install_path)
    ).all()
    found: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        version = bad_version(row.version)
        if version is None:
            continue
        found.setdefault(version, []).append(
            {"version": row.version, "scope": row.scope, "install_path": row.install_path}
        )
    return found


def _other_findings(session: Session, asset: Asset) -> set[str]:
    return set(
        session.execute(
            select(Finding.fingerprint).where(
                Finding.kind == KIND,
                Finding.asset_id == asset.id,
                Finding.state.notin_(CLOSED_STATES),
                Finding.group_key.notlike(f"{KIND}:{KEY_PREFIX}%"),
            )
        ).scalars()
    )


def _matched_by_intel(session: Session, asset: Asset) -> set[str]:
    rows = session.execute(
        select(Finding.detail["version"].astext).where(
            Finding.kind == KIND,
            Finding.asset_id == asset.id,
            Finding.state.notin_(CLOSED_STATES),
            Finding.detail["source"].astext == "intel",
            Finding.detail["ecosystem"].astext == ECOSYSTEM,
            Finding.detail["package"].astext == PACKAGE,
        )
    ).scalars()
    return {bad for version in rows if (bad := bad_version(version or ""))}


def evaluate(session: Session, asset: Asset, *, complete: bool) -> dict[str, int]:
    from athena.audit import record

    subject = Subject(asset_id=asset.id)
    changes = {"created": 0, "regressed": 0, "refreshed": 0, "resolved": 0}
    present = _other_findings(session, asset)
    covered = _matched_by_intel(session, asset)
    for version, observed in matches(session, asset).items():
        if version in covered:
            changes["deferred"] = changes.get("deferred", 0) + 1
            continue
        finding, outcome = record_finding(
            session, spec(subject, version=version, observed=observed)
        )
        present.add(finding.fingerprint)
        changes[outcome] += 1
        if outcome in ("created", "regressed"):
            record(
                session,
                actor="system:supply-chain",
                action="MALICIOUS_PACKAGE_FOUND",
                subject=f"finding:{finding.id}",
                detail={"asset": str(asset.id), "package": PACKAGE, "version": version},
            )
    changes["resolved"] = resolve_absent(
        session, kind=KIND, subject=subject, present=present, complete=complete
    )
    return changes
