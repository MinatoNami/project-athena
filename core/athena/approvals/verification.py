from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.approvals.host_plans import PIN_PACKAGE
from athena.audit import record
from athena.config import get_settings
from athena.db.models import VULNERABILITY, Asset, Component, Evidence, Finding
from athena.findings.kinds import CLOSED_STATES
from athena.inventory.service import SCAN_TAG
from athena.notify.approvals import notify_change
from athena.notify.message import VERIFY_FAILED_KIND
from athena.queue import enqueue, publish
from athena.remediation.upgrade import GOLANG
from athena.remediation.workspace import ACTION as OPEN_PULL_REQUEST

ACTOR = "system:verify"
SCANNING = "scanning"
RESOLVED = "resolved"
REOPENED = "reopened"
INCONCLUSIVE = "inconclusive"
UNTOUCHED_STATES = (*CLOSED_STATES, "unmatched")
BATCH = 50
AWAITS_MERGE = frozenset({OPEN_PULL_REQUEST, PIN_PACKAGE})
OBSERVE_MERGE_JOB = "verify.observe_merge"
HOST = "host"
SCAN_RECHECK = timedelta(seconds=30)
MERGE_RECHECK = timedelta(minutes=10)
UNMERGED = "the pull request was not seen merged before the deadline"

_RUN_COLUMNS = (
    "id, change_record_id, finding_id, asset_id, scan_kind, prior_state, state, scan_run_id, "
    "reason, deadline_at, created_at, completed_at, awaits_merge, scan_requested_at, "
    "pull_number, pull_url, merge_commit, merged_at, merge_observed_at, merge_note, "
    "covering_commit, checked_commit"
)


@dataclass(frozen=True)
class Rescan:
    kind: str | None
    reason: str | None = None


@dataclass(frozen=True)
class Expected:
    kind: str
    tool: str


VULNERABILITY_SCANS = {
    "scan.repository": Expected("repository", "syft"),
    "scan.image": Expected("image", "syft"),
    HOST: Expected("host", "athena-node/list_packages"),
}


def run_dict(row: Any) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "change_record_id": str(row.change_record_id),
        "finding_id": str(row.finding_id),
        "asset_id": str(row.asset_id) if row.asset_id else None,
        "scan_kind": row.scan_kind,
        "prior_state": row.prior_state,
        "state": row.state,
        "scan_run_id": str(row.scan_run_id) if row.scan_run_id else None,
        "reason": row.reason,
        "deadline_at": row.deadline_at.isoformat(),
        "created_at": row.created_at.isoformat(),
        "completed_at": row.completed_at.isoformat() if row.completed_at else None,
        "awaits_merge": row.awaits_merge,
        "pull_number": row.pull_number,
        "pull_url": row.pull_url,
        "merge_commit": row.merge_commit,
        "merged_at": row.merged_at.isoformat() if row.merged_at else None,
        "merge_note": row.merge_note,
    }


def runs_for(session: Session, record_id: uuid.UUID | str) -> list[dict[str, Any]]:
    rows = session.execute(
        text(
            f"SELECT {_RUN_COLUMNS} FROM verification_run "  # noqa: S608
            "WHERE change_record_id = :id ORDER BY created_at"
        ),
        {"id": record_id},
    ).all()
    return [run_dict(r) for r in rows]


def runs_for_many(
    session: Session, record_ids: list[uuid.UUID | str]
) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {str(r): [] for r in record_ids}
    if not record_ids:
        return out
    rows = session.execute(
        text(
            f"SELECT {_RUN_COLUMNS} FROM verification_run "  # noqa: S608
            "WHERE change_record_id = ANY(:ids) ORDER BY created_at, id"
        ),
        {"ids": [uuid.UUID(str(r)) for r in record_ids]},
    ).all()
    for row in rows:
        out[str(row.change_record_id)].append(run_dict(row))
    return out


def _request_rescan(
    session: Session,
    asset: Asset | None,
    run_id: uuid.UUID,
    round_key: str = "",
    *,
    send: bool = True,
) -> Rescan:
    """Ask for the scan that can settle this run; with send=False only say which it would be."""
    from athena.api.routers.assets import COLLECT, _scan_offer
    from athena.nodes.dispatch import enqueue_collection

    if asset is None or asset.tombstoned_at is not None:
        return Rescan(None, "the finding's asset no longer exists, so it cannot be rescanned")
    offer = _scan_offer(session, asset)
    if offer.action is None:
        return Rescan(None, f"the finding's asset cannot be rescanned: {offer.reason}")
    if offer.action == COLLECT:
        if send:
            enqueue_collection(session, offer.node)
        return Rescan(HOST)
    if not send:
        return Rescan(offer.action)
    enqueue(
        session,
        kind=offer.action,
        key=f"verify:{run_id}{round_key}",
        payload={"asset_id": str(asset.id), SCAN_TAG: str(run_id)},
        priority=3,
    )
    return Rescan(offer.action)


def _request_observation(
    session: Session, run_id: uuid.UUID, *, commit: str | None = None
) -> None:
    enqueue(
        session,
        kind=OBSERVE_MERGE_JOB,
        key=f"verify-merge:{run_id}",
        payload={SCAN_TAG: str(run_id), "commit": commit},
        priority=3,
    )


def start_verifications(session: Session) -> list[dict[str, Any]]:
    changes = session.execute(
        text(
            "SELECT c.id, c.finding_id, c.action, c.applied_reference FROM change_record c "
            "JOIN finding f ON f.id = c.finding_id "
            "WHERE c.state = 'verified' AND c.health_state IN ('none', 'passed') "
            "AND NOT EXISTS (SELECT 1 FROM verification_run v WHERE v.change_record_id = c.id) "
            "ORDER BY c.updated_at, c.id LIMIT :batch"
        ),
        {"batch": BATCH},
    ).all()
    started = []
    settings = get_settings()
    deadline = timedelta(minutes=settings.verify_deadline_minutes)
    merge_deadline = timedelta(days=settings.verify_merge_deadline_days)
    for change in changes:
        finding = session.get(Finding, change.finding_id, with_for_update=True)
        if finding is None:
            continue
        run_id = uuid.uuid4()
        asset = session.get(Asset, finding.asset_id) if finding.asset_id else None
        awaits_merge = change.action in AWAITS_MERGE
        rescan = _request_rescan(session, asset, run_id, send=not awaits_merge)
        reference = change.applied_reference or {}
        prior = finding.state
        state = SCANNING if rescan.kind is not None else INCONCLUSIVE
        row = session.execute(
            text(
                "INSERT INTO verification_run (id, change_record_id, finding_id, asset_id, "  # noqa: S608
                "scan_kind, prior_state, state, reason, deadline_at, completed_at, "
                "awaits_merge, scan_requested_at, pull_number, pull_url, next_due_at) VALUES "
                "(:id, :change, :finding, :asset, :kind, :prior, :state, :reason, "
                "now() + :deadline, CASE WHEN :open THEN NULL ELSE now() END, :awaits_merge, "
                "CASE WHEN :awaits_merge THEN NULL ELSE now() END, :pull_number, :pull_url, "
                "now()) "
                f"RETURNING {_RUN_COLUMNS}"
            ),
            {
                "id": run_id,
                "change": change.id,
                "finding": finding.id,
                "asset": asset.id if asset is not None else None,
                "kind": rescan.kind,
                "prior": prior,
                "state": state,
                "open": state == SCANNING,
                "reason": rescan.reason,
                "deadline": merge_deadline if awaits_merge else deadline,
                "awaits_merge": awaits_merge,
                "pull_number": reference.get("number"),
                "pull_url": reference.get("url"),
            },
        ).one()
        if rescan.kind is None:
            _alert(session, change.id, finding, row, rescan.reason or INCONCLUSIVE)
            started.append(run_dict(row))
            continue
        if awaits_merge:
            _request_observation(session, run_id)
        if prior not in UNTOUCHED_STATES:
            finding.state = "verifying"
            finding.state_changed_at = datetime.now(UTC)
        record(
            session,
            actor=ACTOR,
            action="FINDING_VERIFYING",
            subject=f"finding:{finding.id}",
            detail={
                "change_record_id": str(change.id),
                "verification_run_id": str(run_id),
                "scan_kind": rescan.kind,
                "prior_state": prior,
            },
        )
        started.append(run_dict(row))
    return started


def _requested_scan(session: Session, run: Any, finding: Finding) -> Any | None:
    """The newest complete scan that this run asked for, after the change took effect."""
    vulnerability = finding.kind == VULNERABILITY
    expected = VULNERABILITY_SCANS.get(run.scan_kind)
    if expected is None or run.scan_requested_at is None:
        return None
    clauses = ["s.asset_id = :asset", "s.status = 'succeeded'", "s.started_at >= :since"]
    values: dict[str, Any] = {"asset": run.asset_id, "since": run.scan_requested_at}
    if run.scan_kind == HOST:
        clauses.append(
            "EXISTS (SELECT 1 FROM node_task t WHERE t.scan_run_id = s.id "
            "AND t.issued_at >= :since)"
        )
    else:
        clauses.append(f"s.stats ->> '{SCAN_TAG}' = :tag")
        values["tag"] = str(run.id)
    if vulnerability:
        clauses += ["s.kind = :kind", "s.tool = :tool", "(s.stats ? 'scope_inventoried')"]
        values |= {"kind": expected.kind, "tool": expected.tool}
    else:
        clauses.append("s.kind = ANY(:kinds)")
        values["kinds"] = [expected.kind if run.scan_kind == HOST else finding.kind]
    return session.execute(
        text(
            "SELECT s.id, s.kind, s.tool, s.status, s.finished_at, s.stats ->> 'commit' AS commit "  # noqa: S608
            f"FROM scan_run s WHERE {' AND '.join(clauses)} "
            "ORDER BY s.finished_at DESC NULLS LAST, s.id LIMIT 1"
        ),
        values,
    ).first()


def _observed(session: Session, run: Any, finding: Finding) -> tuple[bool | None, Any | None]:
    scan = _requested_scan(session, run, finding)
    if scan is None:
        return None, None
    if finding.kind == VULNERABILITY:
        installed = session.execute(
            text(
                "SELECT EXISTS (SELECT 1 FROM asset_component "
                "WHERE asset_id = :asset AND component_id = :component)"
            ),
            {"asset": finding.asset_id, "component": finding.component_id},
        ).scalar_one()
        return bool(installed), scan
    since = run.scan_requested_at
    if finding.state == "resolved" and finding.state_changed_at >= since:
        return False, scan
    if finding.last_evaluated_at >= since and finding.state not in UNTOUCHED_STATES:
        return True, scan
    return None, None


def _covers_merge(run: Any, scan: Any) -> bool:
    """A repository scan counts only if it read the merged commit or one built on it."""
    return bool(scan.commit) and scan.commit in (run.merge_commit, run.covering_commit)


def _build_unchecked(session: Session, run: Any, finding: Finding, scan: Any) -> bool:
    """A scan reads go.mod files, not the go.work that can override them, so ask about that."""
    if finding.kind != VULNERABILITY or scan.commit == run.covering_commit:
        return False
    component = session.get(Component, finding.component_id)
    return component is not None and (component.ecosystem or "").lower() == GOLANG


def _judge(session: Session, run: Any, finding: Finding) -> tuple[bool | None, Any | None]:
    observed, scan = _observed(session, run, finding)
    if observed is None or not run.awaits_merge:
        return observed, scan
    if run.merge_observed_at is None:
        return None, None
    if run.scan_kind == "scan.repository" and (
        not _covers_merge(run, scan)
        or (observed is False and _build_unchecked(session, run, finding, scan))
    ):
        if scan.commit and scan.commit != run.checked_commit:
            _request_observation(session, run.id, commit=scan.commit)
        return None, None
    if observed and run.scan_kind != "scan.repository" and not run.overdue:
        # The fix is merged, but this artifact is only fixed once it is rebuilt and deployed.
        return None, None
    return observed, scan


def _collection_requested(session: Session, run: Any, *, within_hour: bool) -> bool:
    since = "greatest(:since, now() - interval '1 hour')" if within_hour else ":since"
    return session.execute(
        text(
            "SELECT EXISTS (SELECT 1 FROM node_task t JOIN node n ON n.id = t.node_id "  # noqa: S608
            "WHERE n.asset_id = :asset AND t.capability = 'list_packages' "
            f"AND t.issued_at >= {since})"
        ),
        {"asset": run.asset_id, "since": run.scan_requested_at},
    ).scalar_one()


def _rescan_again(session: Session, run: Any) -> None:
    """Ask once an hour, not once a sweep: a finished job no longer blocks its own key."""
    asset = session.get(Asset, run.asset_id) if run.asset_id else None
    if run.scan_kind == HOST:
        if not _collection_requested(session, run, within_hour=True):
            _request_rescan(session, asset, run.id)
        return
    round_key = f":{int(datetime.now(UTC).timestamp() // 3600)}"
    asked = session.execute(
        text("SELECT EXISTS (SELECT 1 FROM job WHERE kind = :kind AND key = :key)"),
        {"kind": run.scan_kind, "key": f"verify:{run.id}{round_key}"},
    ).scalar_one()
    if not asked:
        _request_rescan(session, asset, run.id, round_key)


def _postpone(session: Session, run: Any) -> None:
    """Move an open run behind the others that are due, and ask for what it still waits on."""
    waits_for_merge = run.awaits_merge and run.merge_observed_at is None
    if waits_for_merge:
        _request_observation(session, run.id)
    elif run.awaits_merge and run.scan_requested_at is None:
        session.execute(
            text(
                "UPDATE verification_run SET scan_requested_at = now(), "
                "deadline_at = greatest(deadline_at, now() + :deadline) WHERE id = :id"
            ),
            {
                "id": run.id,
                "deadline": timedelta(minutes=get_settings().verify_deadline_minutes),
            },
        )
        asset = session.get(Asset, run.asset_id) if run.asset_id else None
        _request_rescan(session, asset, run.id, ":merged")
    elif run.awaits_merge:
        _rescan_again(session, run)
    elif run.scan_kind == HOST and not _collection_requested(session, run, within_hour=False):
        # A collection that was already pending when the change landed does not count.
        _request_rescan(session, session.get(Asset, run.asset_id), run.id)
    session.execute(
        text("UPDATE verification_run SET next_due_at = now() + :wait WHERE id = :id"),
        {"id": run.id, "wait": MERGE_RECHECK if waits_for_merge else SCAN_RECHECK},
    )


def complete_verifications(session: Session) -> list[dict[str, Any]]:
    runs = session.execute(
        text(
            f"SELECT {_RUN_COLUMNS}, now() > deadline_at AS overdue "  # noqa: S608
            "FROM verification_run WHERE state = 'scanning' "
            "AND (next_due_at <= now() OR deadline_at < now()) "
            "ORDER BY next_due_at, id LIMIT :batch FOR UPDATE SKIP LOCKED"
        ),
        {"batch": BATCH},
    ).all()
    finished = []
    for run in runs:
        finding = session.get(Finding, run.finding_id, with_for_update=True)
        if finding is None:
            continue
        observed, scan = _judge(session, run, finding)
        merged_unscanned = run.merge_observed_at is not None and run.scan_requested_at is None
        if observed is None and (not run.overdue or merged_unscanned):
            _postpone(session, run)
        elif observed is False:
            finished.append(_resolve(session, run, finding, scan))
        elif observed is True:
            reason = "the rescan after the change still reports the finding"
            finished.append(_reopen(session, run, finding, scan, REOPENED, reason))
        else:
            reason = "no complete rescan observed the finding before the deadline"
            if run.awaits_merge and run.merge_observed_at is None:
                reason = UNMERGED
            if run.awaits_merge and run.merge_note:
                reason = f"{reason}: {run.merge_note}"
            finished.append(_reopen(session, run, finding, None, INCONCLUSIVE, reason))
    return finished


def _close_run(
    session: Session, run: Any, state: str, scan: Any | None, reason: str
) -> dict[str, Any]:
    row = session.execute(
        text(
            "UPDATE verification_run SET state = :state, scan_run_id = :scan, reason = :reason, "  # noqa: S608
            f"completed_at = now() WHERE id = :id AND state = 'scanning' RETURNING {_RUN_COLUMNS}"
        ),
        {
            "state": state,
            "scan": scan.id if scan is not None else None,
            "reason": reason,
            "id": run.id,
        },
    ).one()
    return run_dict(row)


def _scan_detail(scan: Any | None) -> dict[str, Any] | None:
    if scan is None:
        return None
    detail = {"id": str(scan.id), "kind": scan.kind, "tool": scan.tool, "status": scan.status}
    return {**detail, "commit": scan.commit} if scan.commit else detail


def _resolve(session: Session, run: Any, finding: Finding, scan: Any | None) -> dict[str, Any]:
    reason = "a complete rescan after the change no longer reports the finding"
    detail = {
        "reason": "verified_fix",
        "change_record_id": str(run.change_record_id),
        "verification_run_id": str(run.id),
        "scan_run": _scan_detail(scan),
    }
    if run.awaits_merge:
        detail["merge"] = {
            "pull_number": run.pull_number,
            "commit": run.merge_commit,
            "merged_at": run.merged_at.isoformat() if run.merged_at else None,
        }
    if finding.state not in CLOSED_STATES:
        finding.state = "resolved"
        finding.state_changed_at = datetime.now(UTC)
    finding.last_evaluated_at = datetime.now(UTC)
    payload = json.dumps(detail, sort_keys=True)
    session.add(
        Evidence(
            finding_id=finding.id,
            kind="verification",
            claim=reason,
            value=detail,
            source_ref=f"change_record:{run.change_record_id}",
            content_hash=hashlib.sha256(payload.encode()).hexdigest(),
        )
    )
    record(
        session,
        actor=ACTOR,
        action="FINDING_RESOLVED",
        subject=f"finding:{finding.id}",
        detail={**detail, "kind": finding.kind},
    )
    publish(session, topic="findings", subject_id=str(finding.id))
    return _close_run(session, run, RESOLVED, scan, reason)


def _reopen(
    session: Session, run: Any, finding: Finding, scan: Any | None, state: str, reason: str
) -> dict[str, Any]:
    if finding.state == "verifying":
        finding.state = run.prior_state
        finding.state_changed_at = datetime.now(UTC)
    record(
        session,
        actor=ACTOR,
        action="FINDING_REOPENED",
        subject=f"finding:{finding.id}",
        detail={
            "note": reason,
            "outcome": state,
            "change_record_id": str(run.change_record_id),
            "verification_run_id": str(run.id),
            "scan_run": _scan_detail(scan),
            "state": finding.state,
        },
    )
    publish(session, topic="findings", subject_id=str(finding.id))
    closed = _close_run(session, run, state, scan, reason)
    _alert(session, run.change_record_id, finding, run, reason)
    return closed


def _alert(session: Session, change_id: Any, finding: Finding, run: Any, reason: str) -> None:
    record(
        session,
        actor=ACTOR,
        action="CHANGE_VERIFY_FAILED",
        subject=f"change_record:{change_id}",
        detail={
            "finding_id": str(finding.id),
            "verification_run_id": str(run.id),
            "reason": reason,
        },
    )
    notify_change(session, change_record_id=change_id, kind=VERIFY_FAILED_KIND)


def sweep(session: Session) -> dict[str, int]:
    started = start_verifications(session)
    finished = complete_verifications(session)
    return {"started": len(started), "finished": len(finished)}
