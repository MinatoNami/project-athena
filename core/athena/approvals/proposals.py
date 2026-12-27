from __future__ import annotations

import json
import uuid
from collections.abc import Mapping
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.approvals.connector_plans import FINDING_TABLES, OBSERVED_ACTIONS
from athena.approvals.controls import STALE_REVISION, staleness
from athena.approvals.host_plans import PIN_PACKAGE, HostPlanError
from athena.approvals.plans import RUNTIME_POLICY_ACTIONS, WORKSPACE_ACTIONS
from athena.approvals.records import as_dict as record_dict
from athena.approvals.records import create_change_record
from athena.db.models import Finding, PatchWorkspace
from athena.remediation.forge import grant_scope
from athena.remediation.upgrade import Upgrade
from athena.remediation.workspace import ACTION as OPEN_PULL_REQUEST
from athena.remediation.workspace import (
    PROPOSED,
    diff_digest,
    dry_run_digest,
    pin_dry_run_plan,
    pin_parameters,
    plan_digest,
    pull_request_body,
    pull_request_title,
)

ROLLOUT_STAGES = ("single", "canary", "fleet")


class ProposalConflict(Exception):
    pass


class ProposalNotFound(LookupError):
    pass


_COLUMNS = (
    "p.id, p.change_record_id, p.source, p.patch_workspace_id, p.summary, p.evidence, p.diff, "
    "p.rollout_group, p.rollout_stage, p.state, p.stale_reason, p.requested_by, p.notified_at, "
    "p.created_at, p.updated_at, c.action, c.target, c.parameters, c.finding_id, "
    "c.advisory_revision, c.dry_run_output, c.dry_run_digest, c.requester_id, "
    "c.state AS record_state, c.claimed_by_grant, c.created_at AS record_created_at, "
    "c.updated_at AS record_updated_at, c.health_state, c.window_ends_at, "
    "c.rollback_requested_at, c.rollback_requested_by, c.rollback_reason"
)
_FROM = "FROM approval_proposal p JOIN change_record c ON c.id = p.change_record_id"


class _Record:
    def __init__(self, row: Any) -> None:
        self.id = row.change_record_id
        self.action = row.action
        self.target = row.target
        self.parameters = row.parameters
        self.finding_id = row.finding_id
        self.advisory_revision = row.advisory_revision
        self.dry_run_output = row.dry_run_output
        self.dry_run_digest = row.dry_run_digest
        self.requester_id = row.requester_id
        self.state = row.record_state
        self.claimed_by_grant = row.claimed_by_grant
        self.created_at = row.record_created_at
        self.updated_at = row.record_updated_at
        self.health_state = row.health_state
        self.window_ends_at = row.window_ends_at
        self.rollback_requested_at = row.rollback_requested_at
        self.rollback_requested_by = row.rollback_requested_by
        self.rollback_reason = row.rollback_reason


def change_of(row: Any) -> _Record:
    return _Record(row)


def get_proposal(session: Session, proposal_id: uuid.UUID) -> Any | None:
    return session.execute(
        text(f"SELECT {_COLUMNS} {_FROM} WHERE p.id = :id"), {"id": proposal_id}
    ).first()


def proposal_for_record(session: Session, record_id: uuid.UUID) -> Any | None:
    return session.execute(
        text(f"SELECT {_COLUMNS} {_FROM} WHERE p.change_record_id = :id"), {"id": record_id}
    ).first()


def list_proposals(session: Session, *, state: str | None, limit: int) -> list[Any]:
    where = "WHERE p.state = :state " if state else ""
    return list(
        session.execute(
            text(f"SELECT {_COLUMNS} {_FROM} {where}ORDER BY p.created_at DESC, p.id LIMIT :n"),
            {"state": state, "n": limit},
        ).all()
    )


def effective_state(session: Session, row: Any) -> tuple[str, str | None]:
    if row.state != "ready":
        return row.state, row.stale_reason
    stale = staleness(session, change_of(row))
    if stale is not None:
        return "stale", stale
    return "ready", None


def mark_stale(session: Session, record_id: uuid.UUID, reason: str) -> bool:
    return (
        session.execute(
            text(
                "UPDATE approval_proposal SET state = 'stale', stale_reason = :reason "
                "WHERE change_record_id = :id AND state = 'ready'"
            ),
            {"id": record_id, "reason": reason},
        ).rowcount
        == 1
    )


def withdraw(session: Session, proposal_id: uuid.UUID) -> bool:
    return (
        session.execute(
            text(
                "UPDATE approval_proposal SET state = 'withdrawn' "
                "WHERE id = :id AND state = 'ready'"
            ),
            {"id": proposal_id},
        ).rowcount
        == 1
    )


def mark_notified(session: Session, proposal_id: uuid.UUID) -> None:
    session.execute(
        text("UPDATE approval_proposal SET notified_at = now() WHERE id = :id"),
        {"id": proposal_id},
    )


def _insert(
    session: Session,
    *,
    record_id: str,
    source: str,
    workspace_id: uuid.UUID | None,
    summary: str,
    evidence: list[dict[str, Any]],
    diff: str | None,
    rollout_group: uuid.UUID | None,
    rollout_stage: str,
    requested_by: str,
) -> uuid.UUID:
    return session.execute(
        text(
            "INSERT INTO approval_proposal (change_record_id, source, patch_workspace_id, "
            "summary, evidence, diff, rollout_group, rollout_stage, requested_by) VALUES "
            "(:record, :source, :workspace, :summary, CAST(:evidence AS jsonb), :diff, "
            ":group, :stage, :by) RETURNING id"
        ),
        {
            "record": uuid.UUID(record_id),
            "source": source,
            "workspace": workspace_id,
            "summary": summary[:500],
            "evidence": json.dumps(evidence, sort_keys=True),
            "diff": diff,
            "group": rollout_group,
            "stage": rollout_stage,
            "by": requested_by,
        },
    ).scalar_one()


def _finding_evidence(finding: Finding | None) -> list[dict[str, Any]]:
    if finding is None:
        return []
    return [
        {
            "kind": "finding",
            "finding_id": str(finding.id),
            "state": finding.state,
            "advisory_revision": finding.advisory_revision,
            "risk_band": finding.risk_band,
        }
    ]


def _leaked_in(action: str, target: str, finding_id: uuid.UUID | None) -> uuid.UUID:
    table, _, value = target.partition(":")
    if table not in FINDING_TABLES:
        raise ValueError(f"{action} targets the finding the credential leaked in")
    try:
        named = uuid.UUID(value)
    except ValueError:
        raise ValueError(f"{action} targets the finding the credential leaked in") from None
    if finding_id is not None and finding_id != named:
        raise ValueError(f"{action} names the same finding as its target")
    return named


def propose_from_plan(
    session: Session,
    *,
    action: str,
    target: str,
    parameters: Mapping[str, Any],
    finding_id: uuid.UUID | None,
    requester_id: uuid.UUID,
    requested_by: str,
    rollout_group: uuid.UUID | None = None,
    rollout_stage: str = "single",
) -> uuid.UUID:
    if action in WORKSPACE_ACTIONS:
        raise ValueError(f"{action} is proposed from its patch workspace")
    if action in RUNTIME_POLICY_ACTIONS:
        raise ValueError(f"{action} is requested from its runtime policy")
    if rollout_stage not in ROLLOUT_STAGES:
        raise ValueError("rollout_stage is single, canary or fleet")
    if (rollout_stage == "single") != (rollout_group is None):
        raise ValueError("a canary or fleet proposal names its rollout group, a single one none")
    if action in OBSERVED_ACTIONS:
        finding_id = _leaked_in(action, target, finding_id)
    finding = None
    if finding_id is not None:
        finding = session.get(Finding, finding_id)
        if finding is None:
            raise ProposalNotFound("Finding not found")
    created = create_change_record(
        session,
        action=action,
        target=target,
        parameters=parameters,
        requester_id=requester_id,
        finding_id=finding_id,
        advisory_revision=finding.advisory_revision if finding is not None else None,
    )
    evidence = [
        *_finding_evidence(finding),
        {"kind": "dry_run", "digest": created["dry_run_digest"], "planner": action},
    ]
    return _insert(
        session,
        record_id=created["id"],
        source="planner",
        workspace_id=None,
        summary=f"{action} on {target}",
        evidence=evidence,
        diff=None,
        rollout_group=rollout_group,
        rollout_stage=rollout_stage,
        requested_by=requested_by,
    )


def propose_from_runtime_policy(
    session: Session,
    *,
    action: str,
    target: str,
    parameters: Mapping[str, Any],
    finding_id: uuid.UUID | None,
    requester_id: uuid.UUID,
    requested_by: str,
    evidence: list[dict[str, Any]],
) -> uuid.UUID:
    if action not in RUNTIME_POLICY_ACTIONS:
        raise ValueError(f"{action} is not a runtime policy action")
    finding = session.get(Finding, finding_id) if finding_id is not None else None
    created = create_change_record(
        session,
        action=action,
        target=target,
        parameters=parameters,
        requester_id=requester_id,
        finding_id=finding.id if finding is not None else None,
        advisory_revision=finding.advisory_revision if finding is not None else None,
    )
    return _insert(
        session,
        record_id=created["id"],
        source="planner",
        workspace_id=None,
        summary=f"{action} {parameters['policy_name']} v{parameters['policy_version']} "
        f"({parameters['mode']}) on {target}",
        evidence=[
            *_finding_evidence(finding),
            *evidence,
            {"kind": "dry_run", "digest": created["dry_run_digest"], "planner": action},
        ],
        diff=None,
        rollout_group=None,
        rollout_stage="single",
        requested_by=requested_by,
    )


def propose_from_workspace(
    session: Session,
    workspace_id: uuid.UUID,
    *,
    requester_id: uuid.UUID,
    requested_by: str,
) -> uuid.UUID:
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:key))"),
        {"key": f"approval_proposal:patch_workspace:{workspace_id}"},
    )
    workspace = session.get(PatchWorkspace, workspace_id)
    if workspace is None:
        raise ProposalNotFound("No such patch workspace")
    if workspace.status != PROPOSED:
        raise ProposalConflict(f"the patch workspace is {workspace.status}, not proposed")
    taken = session.execute(
        text("SELECT 1 FROM approval_proposal WHERE patch_workspace_id = :id"),
        {"id": workspace.id},
    ).first()
    if taken is not None:
        raise ProposalConflict("the patch workspace already has a proposal")
    if workspace.diff is None or workspace.diff_sha256 != diff_digest(workspace.diff):
        raise ProposalConflict("the stored diff does not match its digest")
    action, parameters = _workspace_change(workspace)
    finding = session.get(Finding, workspace.finding_id)
    if finding is None:
        raise ProposalConflict("the finding no longer exists")
    if finding.advisory_revision != workspace.advisory_revision:
        raise ProposalConflict(STALE_REVISION)
    parameters = {**parameters, **_pull_request_parameters(workspace)}
    created = create_change_record(
        session,
        action=action,
        target=workspace.repository,
        parameters=parameters,
        requester_id=requester_id,
        finding_id=finding.id,
        advisory_revision=workspace.advisory_revision,
    )
    if created["dry_run_digest"] != workspace.digest:
        raise ProposalConflict("the planned digest differs from the workspace digest")
    if staleness(session, change_of_record(created)) is not None:
        raise ProposalConflict(STALE_REVISION)
    evidence = [
        *_finding_evidence(finding),
        {
            "kind": "patch_workspace",
            "workspace_id": str(workspace.id),
            "package": workspace.package,
            "ecosystem": workspace.ecosystem,
            "from_version": workspace.from_version,
            "to_version": workspace.to_version,
            "base_commit": workspace.base_commit,
            "drafted_by": workspace.drafted_by,
            "dedupe_checked": workspace.dedupe_checked,
        },
        {"kind": "scope", "ok": True, "changed_files": list(workspace.changed_files or [])},
        {"kind": "tests", "outcome": workspace.test_outcome, "exit_code": workspace.test_exit_code},
        {"kind": "dry_run", "digest": workspace.digest, "diff_sha256": workspace.diff_sha256},
        *[e for e in (workspace.evidence or []) if isinstance(e, dict)],
    ]
    return _insert(
        session,
        record_id=created["id"],
        source="patch_workspace",
        workspace_id=workspace.id,
        summary=(
            f"{'Pin' if action == PIN_PACKAGE else 'Upgrade'} {workspace.package} from "
            f"{workspace.from_version} to {workspace.to_version} in {workspace.repository}"
        ),
        evidence=evidence,
        diff=workspace.diff,
        rollout_group=None,
        rollout_stage="single",
        requested_by=requested_by,
    )


def _pull_request_parameters(workspace: PatchWorkspace) -> dict[str, Any]:
    if not workspace.base_commit:
        raise ProposalConflict("the patch workspace recorded no base commit")
    try:
        scope = grant_scope(workspace.repository)
    except ValueError as exc:
        raise ProposalConflict(f"no forge can open this pull request: {exc}") from None
    upgrade = Upgrade(
        ecosystem=workspace.ecosystem,
        package=workspace.package,
        from_version=workspace.from_version,
        to_version=workspace.to_version,
    )
    return {
        "branch": workspace.branch,
        "base": workspace.base_branch,
        "base_commit": workspace.base_commit,
        "diff": workspace.diff,
        "diff_sha256": workspace.diff_sha256,
        "title": pull_request_title(upgrade),
        "body": pull_request_body(upgrade, workspace.finding_id),
        "egress": list(scope.egress),
        "credentials": list(scope.credentials),
    }


def _workspace_change(workspace: PatchWorkspace) -> tuple[str, dict[str, Any]]:
    upgrade = Upgrade(
        ecosystem=workspace.ecosystem,
        package=workspace.package,
        from_version=workspace.from_version,
        to_version=workspace.to_version,
        exact=True,
    )
    try:
        pinned = plan_digest(
            pin_dry_run_plan(
                repository=workspace.repository,
                branch=workspace.branch,
                diff_sha256=workspace.diff_sha256,
                upgrade=upgrade,
            )
        )
    except HostPlanError:
        pinned = None
    if pinned is not None and workspace.digest == pinned:
        return PIN_PACKAGE, pin_parameters(
            branch=workspace.branch, diff_sha256=workspace.diff_sha256, upgrade=upgrade
        )
    expected = dry_run_digest(
        repository=workspace.repository, branch=workspace.branch, diff_sha256=workspace.diff_sha256
    )
    if workspace.digest != expected:
        raise ProposalConflict("the workspace dry-run digest does not match its diff")
    return OPEN_PULL_REQUEST, {"branch": workspace.branch, "diff_sha256": workspace.diff_sha256}


class _CreatedRecord:
    def __init__(self, created: Mapping[str, Any]) -> None:
        self.finding_id = uuid.UUID(created["finding_id"]) if created["finding_id"] else None
        self.advisory_revision = created["advisory_revision"]


def change_of_record(created: Mapping[str, Any]) -> _CreatedRecord:
    return _CreatedRecord(created)


def proposal_dict(session: Session, row: Any, *, detail: bool) -> dict[str, Any]:
    state, reason = effective_state(session, row)
    change = record_dict(change_of(row))
    out: dict[str, Any] = {
        "id": str(row.id),
        "source": row.source,
        "patch_workspace_id": str(row.patch_workspace_id) if row.patch_workspace_id else None,
        "summary": row.summary,
        "rollout_group": str(row.rollout_group) if row.rollout_group else None,
        "rollout_stage": row.rollout_stage,
        "state": state,
        "stale_reason": reason,
        "requested_by": row.requested_by,
        "notified_at": row.notified_at.isoformat() if row.notified_at else None,
        "created_at": row.created_at.isoformat(),
        "change_record": change,
    }
    if detail:
        out["evidence"] = row.evidence
        out["diff"] = row.diff
    else:
        out["change_record"] = {
            k: change[k]
            for k in (
                "id",
                "action",
                "target",
                "state",
                "finding_id",
                "dry_run_digest",
                "requester_id",
            )
        }
    return out
