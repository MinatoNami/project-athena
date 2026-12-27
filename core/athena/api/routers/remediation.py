from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.api.deps import Principal, can_read, db
from athena.db.models import PatchWorkspace

router = APIRouter(prefix="/remediation", tags=["remediation"])


def _summary(w: PatchWorkspace) -> dict[str, Any]:
    return {
        "id": str(w.id),
        "finding_id": str(w.finding_id),
        "asset_id": str(w.asset_id),
        "job_id": w.job_id,
        "requested_by": w.requested_by,
        "status": w.status,
        "reason": w.reason,
        "repository": w.repository,
        "base_branch": w.base_branch,
        "base_commit": w.base_commit,
        "branch": w.branch,
        "ecosystem": w.ecosystem,
        "package": w.package,
        "from_version": w.from_version,
        "to_version": w.to_version,
        "advisory_revision": w.advisory_revision,
        "project_dir": w.project_dir,
        "drafted_by": w.drafted_by,
        "changed_files": w.changed_files,
        "scope": {"ok": w.scope_ok, "problems": w.scope_problems},
        "diff_sha256": w.diff_sha256,
        "tests": {"outcome": w.test_outcome, "exit_code": w.test_exit_code},
        "digest": w.digest,
        "dedupe_checked": w.dedupe_checked,
        "linked_pr": w.linked_pr,
        "created_at": w.created_at,
        "finished_at": w.finished_at,
    }


@router.get("/workspaces")
def list_workspaces(
    finding_id: UUID | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    query = select(PatchWorkspace).order_by(PatchWorkspace.created_at.desc(), PatchWorkspace.id)
    if finding_id is not None:
        query = query.where(PatchWorkspace.finding_id == finding_id)
    rows = session.execute(query.limit(limit)).scalars().all()
    return {"workspaces": [_summary(w) for w in rows]}


@router.get("/workspaces/{workspace_id}")
def get_workspace(
    workspace_id: UUID,
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    workspace = session.get(PatchWorkspace, workspace_id)
    if workspace is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such patch workspace")
    return {
        **_summary(workspace),
        "diff": workspace.diff,
        "test_log": workspace.test_log,
        "dry_run": workspace.dry_run,
        "evidence": workspace.evidence,
    }
