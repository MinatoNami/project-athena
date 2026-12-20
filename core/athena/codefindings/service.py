from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.audit import record
from athena.codefindings.model import CodeObservation, finding_kind_for, finding_severity
from athena.db.models import VULNERABILITY, Asset, CodeFinding, Finding, ScanRun
from athena.findings.kinds import CLOSED_STATES, FindingSpec, Subject, record_finding

GUIDANCE = {
    "secret": {
        "summary": (
            "Rotate the credential first, then remove it. Deleting it from the file "
            "does not revoke it, and it remains in the repository's history and in "
            "every clone already made."
        ),
        "steps": [
            "Revoke or rotate the credential with whoever issued it",
            "Check the issuer's logs for use since the commit that added it",
            "Move it to a secret store and reference it at runtime",
            "Remove it from the tree; rewrite history only if the repository is public",
        ],
    },
    "misconfiguration": {
        "summary": (
            "Change the configuration as the check's resolution describes. Nothing is "
            "exposed until it is deployed, so this is fixed in the repository, before "
            "the next build."
        ),
        "steps": [],
    },
    "startup-hook": {
        "summary": (
            "Python runs every .pth line that starts with import each time the interpreter "
            "starts, whether or not the package is ever imported. Treat an unexplained one "
            "as code execution."
        ),
        "steps": [
            "Find which package or commit added the .pth file",
            "Read the line and any module it imports before running Python here again",
            "Remove the file, or pin the package to a release without it",
            "If it was installed anywhere, treat that environment as compromised",
        ],
    },
    "supply-chain": {
        "summary": (
            "The repository shows a trace the wfx-loot campaign left in others: a changed "
            "workflow, a branch or a file named like the attacker's. A changed workflow is "
            "often routine; a branch or workflow named like the campaign's rarely is."
        ),
        "steps": [
            "Read the workflow change or the branch's commits and find who pushed them",
            "Delete attacker branches and workflows, and check the Actions log for runs",
            "Rotate every secret the repository's workflows could read",
            "Check the forge for probe pull requests titled 'docs: dependency audit notes'",
        ],
    },
    "malicious_package": {
        "summary": (
            "A YARA-X rule shipped with Athena matched this file. A match is evidence of "
            "known-malicious content, not proof: read the rule and the file before deciding, "
            "and do not run anything from this source until then."
        ),
        "steps": [
            "Read the matching rule's description and the file at this path",
            "Find which commit, package or image layer added the file",
            "If the match is real, remove the source and rebuild from a clean pin",
            "Treat any environment that ran this code as compromised",
        ],
    },
}


def _detail(
    obs: CodeObservation, *, scan_kind: str, tool: str, tool_version: str | None, run: ScanRun,
    now: datetime,
) -> dict[str, Any]:
    return {
        **obs.detail,
        "code": {
            "scan_kind": scan_kind,
            "tool": tool,
            "tool_version": tool_version,
            "rule_id": obs.rule_id,
            "path": obs.path,
            "line": obs.line,
            "fingerprint": obs.fingerprint,
            "scan_run_id": str(run.id),
            "last_seen": now.isoformat(),
        },
    }


def code_findings_scope(asset_id: Any, *, kind: str, tool: str):
    code = Finding.detail["code"]
    return select(Finding).where(
        Finding.kind != VULNERABILITY,
        Finding.asset_id == asset_id,
        Finding.detail.has_key("code"),
        code["scan_kind"].astext == kind,
        code["tool"].astext == tool,
    )


def record_code_scan(
    session: Session,
    *,
    asset: Asset,
    kind: str,
    tool: str,
    tool_version: str | None,
    status: str,
    observations: list[CodeObservation] | None = None,
    error: str | None = None,
    stats: dict[str, Any] | None = None,
) -> dict[str, int]:
    if status not in {"succeeded", "partial", "failed", "timeout"}:
        raise ValueError(f"Unknown scan status {status!r}")
    now = datetime.now(UTC)
    run = ScanRun(
        asset_id=asset.id,
        kind=kind,
        tool=tool,
        tool_version=tool_version,
        status=status,
        finished_at=now,
        error=error,
    )
    session.add(run)
    session.flush()

    counts = {"new": 0, "seen": 0, "resolved": 0, "reopened": 0, "held": 0}
    seen: set[str] = set()
    present: set[str] = set()
    present_groups: set[str] = set()
    subject = Subject(asset_id=asset.id)
    for obs in observations or []:
        if obs.kind != kind or obs.fingerprint in seen:
            continue
        seen.add(obs.fingerprint)
        if group := obs.detail.get("identity_group"):
            present_groups.add(group)
        finding, outcome = record_finding(
            session,
            FindingSpec(
                kind=finding_kind_for(obs),
                subject=subject,
                key=obs.fingerprint,
                title=obs.title,
                severity=finding_severity(obs.severity),
                detail=_detail(
                    obs, scan_kind=kind, tool=tool, tool_version=tool_version, run=run, now=now
                ),
            ),
        )
        present.add(finding.fingerprint)
        if outcome == "created":
            counts["new"] += 1
            continue
        if outcome == "regressed":
            counts["reopened"] += 1
        counts["seen"] += 1

    if status == "succeeded":
        stale = (
            session.execute(
                code_findings_scope(asset.id, kind=kind, tool=tool)
                .where(Finding.state.notin_(CLOSED_STATES))
                .with_for_update()
            )
            .scalars()
            .all()
        )
        for finding in stale:
            if finding.fingerprint in present:
                continue
            if (finding.detail or {}).get("identity_group") in present_groups:
                counts["held"] += 1
                continue
            finding.state = "resolved"
            finding.state_changed_at = now
            finding.last_evaluated_at = now
            counts["resolved"] += 1
            record(
                session,
                actor="system:findings",
                action="FINDING_RESOLVED",
                subject=f"finding:{finding.id}",
                detail={"kind": finding.kind, "fingerprint": finding.fingerprint},
            )

    run.stats = {**(stats or {}), "findings": len(seen), **counts}
    session.flush()
    for cached in [o for o in session.identity_map.values() if isinstance(o, CodeFinding)]:
        session.expire(cached)

    if counts["new"] or counts["reopened"] or counts["resolved"] or status != "succeeded":
        record(
            session,
            actor="system:worker",
            action="CODE_SCANNED" if status == "succeeded" else "CODE_SCAN_INCONCLUSIVE",
            subject=f"asset:{asset.id}",
            detail={"kind": kind, "tool": tool, "status": status, **counts},
        )
    return counts
