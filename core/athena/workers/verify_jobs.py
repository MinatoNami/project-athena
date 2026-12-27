from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

import structlog
from sqlalchemy import text

from athena.approvals.host_plans import PIN_PACKAGE
from athena.approvals.verification import MERGE_RECHECK, OBSERVE_MERGE_JOB
from athena.audit import record
from athena.db.base import session_scope
from athena.inventory.service import SCAN_TAG
from athena.queue.registry import handler
from athena.remediation.dedupe import ForgeUnavailable
from athena.remediation.forge import MERGED, OPEN, ForgeClient, forge_reader_from_settings
from athena.remediation.upgrade import GO_MOD, GOLANG, Upgrade, go_build_problem

log = structlog.get_logger(__name__)

NO_READER = "no read-only forge token is configured, so the merge cannot be confirmed"
NO_REFERENCE = "the change recorded no pull request, so its merge cannot be confirmed"

_RUN = text(
    "SELECT v.id, v.change_record_id, v.merge_commit, v.merge_observed_at, "
    "c.target, c.applied_reference, c.action, lower(p.ecosystem) AS ecosystem, "
    "p.name AS package, p.version, f.fixed_version, w.project_dir, w.to_version "
    "FROM verification_run v JOIN change_record c ON c.id = v.change_record_id "
    "JOIN finding f ON f.id = v.finding_id LEFT JOIN component p ON p.id = f.component_id "
    "LEFT JOIN LATERAL (SELECT project_dir, to_version FROM patch_workspace "
    "WHERE finding_id = v.finding_id AND branch = c.applied_reference ->> 'branch' "
    "AND project_dir IS NOT NULL ORDER BY created_at DESC LIMIT 1) w ON true "
    "WHERE v.id = :id AND v.state = 'scanning' AND v.awaits_merge"
)
_NOTE = text(
    "UPDATE verification_run SET merge_note = :note, next_due_at = now() + :wait "
    "WHERE id = :id AND state = 'scanning'"
)
_MERGED = text(
    "UPDATE verification_run SET merge_commit = :commit, merged_at = :merged_at, "
    "merge_observed_at = now(), merge_note = NULL, next_due_at = now() "
    "WHERE id = :id AND state = 'scanning' AND merge_observed_at IS NULL"
)
_CHECKED = text(
    "UPDATE verification_run SET checked_commit = :commit, "
    "covering_commit = CASE WHEN :covers THEN :commit ELSE covering_commit END, "
    "merge_note = :note, next_due_at = now() WHERE id = :id AND state = 'scanning'"
)


def forge_client() -> ForgeClient | None:
    return forge_reader_from_settings()


def _note(run_id: uuid.UUID, note: str, *, wait: timedelta = MERGE_RECHECK) -> dict[str, Any]:
    with session_scope() as session:
        session.execute(_NOTE, {"id": run_id, "note": note[:500], "wait": wait})
    return {"status": "waiting", "reason": note}


@handler(OBSERVE_MERGE_JOB)
def observe_merge(payload: dict[str, Any]) -> dict[str, Any]:
    """Confirm on the forge that a change's own pull request merged, then what its scan read.

    Only this job writes the merge observation, and only from the forge's answer. Verification
    never credits a pull request change without it.
    """
    run_id = uuid.UUID(str(payload[SCAN_TAG]))
    with session_scope() as session:
        run = session.execute(_RUN, {"id": run_id}).one_or_none()
    if run is None:
        return {"status": "skipped", "reason": "no open run waits for a merge"}
    client = forge_client()
    if client is None:
        return _note(run_id, NO_READER)
    try:
        if run.merge_observed_at is None:
            return _look_for_merge(client, run)
        return _check_scan(client, run, payload.get("commit"))
    except ForgeUnavailable as exc:
        return _note(run_id, f"the forge could not be read: {exc}")


def _look_for_merge(client: ForgeClient, run: Any) -> dict[str, Any]:
    reference = run.applied_reference or {}
    number = reference.get("number")
    if not isinstance(number, int):
        return _note(run.id, NO_REFERENCE)
    pull = client.pull_request(run.target, number)
    if pull.head_branch != reference.get("branch"):
        return _note(run.id, f"pull request {number} is not from the branch the change pushed")
    if pull.state != MERGED:
        state = "still open" if pull.state == OPEN else "closed without being merged"
        return _note(run.id, f"pull request {number} is {state}")
    if pull.base_branch != reference.get("base"):
        return _note(run.id, f"pull request {number} was merged into another branch")
    with session_scope() as session:
        moved = session.execute(
            _MERGED, {"id": run.id, "commit": pull.merge_commit, "merged_at": pull.merged_at}
        ).rowcount
        if moved:
            record(
                session,
                actor="system:worker",
                action="CHANGE_MERGE_OBSERVED",
                subject=f"change_record:{run.change_record_id}",
                detail={
                    "verification_run_id": str(run.id),
                    "pull_number": number,
                    "merge_commit": pull.merge_commit,
                    "merged_at": pull.merged_at.isoformat() if pull.merged_at else None,
                },
            )
    log.info("verify.merge_observed", run=str(run.id), pull=number)
    return {"status": "merged", "merge_commit": pull.merge_commit}


def _build_problem(client: ForgeClient, run: Any, commit: str) -> str | None:
    """Why the files at `commit` do not settle that a merged Go upgrade is what gets built."""
    if run.ecosystem != GOLANG:
        return None
    if run.project_dir is None:
        return "the changed project is not on record, so what Go builds cannot be checked"
    pin = run.action == PIN_PACKAGE
    target = run.to_version if pin else run.fixed_version or run.version
    upgrade = Upgrade(GOLANG, run.package, run.version, target, exact=pin)

    def read(path: str) -> str | None:
        return client.read_file(run.target, commit, path)

    def kind(path: str) -> str | None:
        return client.path_kind(run.target, commit, path)

    path = GO_MOD if run.project_dir in ("", ".") else f"{run.project_dir}/{GO_MOD}"
    text = read(path)
    return go_build_problem(path, text, upgrade, read, kind) if text is not None else None


def _check_scan(client: ForgeClient, run: Any, commit: Any) -> dict[str, Any]:
    if not commit:
        return {"status": "skipped", "reason": "no rescan to check"}
    covers = client.contains(run.target, run.merge_commit, str(commit))
    note = None if covers else f"the rescan read {str(commit)[:12]}, which lacks the merge"
    if covers:
        note = _build_problem(client, run, str(commit))
        covers = note is None
    with session_scope() as session:
        session.execute(
            _CHECKED,
            {"id": run.id, "commit": str(commit), "covers": covers, "note": note and note[:500]},
        )
    return {"status": "covered" if covers else "not_covered", "commit": str(commit)}
