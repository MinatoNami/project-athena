from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import structlog

from athena.audit import record
from athena.control import Halted, is_halted
from athena.db.base import session_scope
from athena.db.models import Finding, PatchWorkspace
from athena.queue import holds_claim, publish
from athena.queue.registry import handler
from athena.remediation.dedupe import ForgeReader
from athena.remediation.forge import forge_reader_from_settings
from athena.remediation.workspace import (
    FAILED,
    NotPatchable,
    WorkspaceOutcome,
    branch_stem,
    patch_target,
    pin_target,
    prepare_workspace,
)

log = structlog.get_logger(__name__)

PREPARE_JOB = "remediation.prepare_patch"


def forge_reader() -> ForgeReader | None:
    return forge_reader_from_settings()


def prepare_job_key(finding_id: uuid.UUID | str) -> str:
    return f"patch:{finding_id}"


@handler(PREPARE_JOB)
def prepare_patch(payload: dict[str, Any]) -> dict[str, Any]:
    finding_id = uuid.UUID(str(payload["finding_id"]))
    requested_by = str(payload.get("requested_by") or "system:worker")
    clean_version = payload.get("clean_version")
    job_id = payload.get("job_id")
    generation = payload.get("claim_generation")

    with session_scope() as session:
        if is_halted(session):
            raise Halted("Athena is halted; patch workspaces wait for resume")
        finding = session.get(Finding, finding_id)
        if finding is None:
            return {"status": "skipped", "reason": "no such finding"}
        try:
            target = (
                pin_target(session, finding, clean_version)
                if clean_version is not None
                else patch_target(session, finding)
            )
        except NotPatchable as exc:
            record(
                session,
                actor=requested_by,
                action="PATCH_WORKSPACE_REFUSED",
                subject=f"finding:{finding_id}",
                detail={"reason": str(exc)},
            )
            return {"status": "refused", "reason": str(exc)}
        row = PatchWorkspace(
            finding_id=finding_id,
            asset_id=target.asset_id,
            job_id=int(job_id) if job_id else None,
            requested_by=requested_by,
            status="running",
            repository=target.repository,
            base_branch=target.base_branch,
            branch=branch_stem(target.upgrade),
            ecosystem=target.upgrade.ecosystem,
            package=target.upgrade.package,
            from_version=target.upgrade.from_version,
            to_version=target.upgrade.to_version,
            advisory_revision=target.advisory_revision,
        )
        session.add(row)
        session.flush()
        workspace_id = row.id
        record(
            session,
            actor=requested_by,
            action="PATCH_WORKSPACE_STARTED",
            subject=f"patch_workspace:{workspace_id}",
            detail={
                "finding_id": str(finding_id),
                "repository": target.repository,
                "package": target.upgrade.package,
                "to_version": target.upgrade.to_version,
                "pin": target.upgrade.exact,
            },
        )

    try:
        outcome = prepare_workspace(target, forge=forge_reader())
    except Exception as exc:  # noqa: BLE001
        outcome = WorkspaceOutcome(
            status=FAILED,
            branch=branch_stem(target.upgrade),
            reason=f"{type(exc).__name__}: {exc}"[:500],
        )

    with session_scope() as session:
        if generation is not None and not holds_claim(
            session, job_id=job_id, generation=generation
        ):
            outcome = WorkspaceOutcome(
                status=FAILED,
                branch=branch_stem(target.upgrade),
                reason=(
                    f"this worker lost its claim on job {job_id} before it could store the"
                    f" workspace, so its outcome ({outcome.status}) was discarded"
                ),
            )
        row = session.get(PatchWorkspace, workspace_id)
        _store(row, outcome)
        record(
            session,
            actor="system:worker",
            action="PATCH_WORKSPACE_PREPARED",
            subject=f"patch_workspace:{workspace_id}",
            detail={
                "finding_id": str(finding_id),
                "status": outcome.status,
                "reason": outcome.reason,
                "diff_sha256": outcome.diff_sha256,
                "digest": outcome.digest,
                "test_outcome": outcome.tests.outcome if outcome.tests else None,
                "linked_pr": outcome.linked,
            },
        )
        publish(session, topic="findings", subject_id=str(finding_id))

    log.info("patch_workspace.prepared", workspace=str(workspace_id), status=outcome.status)
    return {"workspace_id": str(workspace_id), "status": outcome.status, "reason": outcome.reason}


def _store(row: PatchWorkspace, outcome: WorkspaceOutcome) -> None:
    row.status = outcome.status
    row.reason = outcome.reason
    row.base_commit = outcome.base_commit
    row.branch = outcome.branch
    row.project_dir = outcome.project_dir
    row.drafted_by = outcome.drafted_by
    row.changed_files = list(outcome.scope.changed) if outcome.scope else []
    row.scope_ok = outcome.scope.ok if outcome.scope else None
    row.scope_problems = list(outcome.scope.problems) if outcome.scope else []
    row.diff = outcome.diff
    row.diff_sha256 = outcome.diff_sha256
    row.test_outcome = outcome.tests.outcome if outcome.tests else None
    row.test_exit_code = outcome.tests.exit_code if outcome.tests else None
    row.test_log = outcome.tests.log if outcome.tests else None
    row.dry_run = outcome.dry_run
    row.digest = outcome.digest
    row.dedupe_checked = outcome.dedupe_checked
    row.linked_pr = outcome.linked
    plan = [{"step": "plan", **outcome.plan}] if outcome.plan else []
    row.evidence = [*plan, *outcome.evidence]
    row.finished_at = datetime.now(UTC)
