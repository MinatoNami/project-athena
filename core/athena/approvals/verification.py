from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.audit import record
from athena.config import get_settings
from athena.db.models import VULNERABILITY, Asset, Evidence, Finding
from athena.findings.kinds import CLOSED_STATES
from athena.notify.approvals import notify_change
from athena.notify.message import VERIFY_FAILED_KIND
from athena.queue import enqueue, publish
from athena.remediation.workspace import ACTION as OPEN_PULL_REQUEST

ACTOR = "system:verify"
SCANNING = "scanning"
RESOLVED = "resolved"
REOPENED = "reopened"
INCONCLUSIVE = "inconclusive"
UNTOUCHED_STATES = (*CLOSED_STATES, "unmatched")
BATCH = 50
AWAITS_MERGE = frozenset({OPEN_PULL_REQUEST})

_RUN_COLUMNS = (
    "id, change_record_id, finding_id, asset_id, scan_kind, prior_state, state, scan_run_id, "
    "reason, deadline_at, created_at, completed_at"
)


@dataclass(frozen=True)
class Rescan:
    kind: str | None
    reason: str | None = None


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
    session: Session, asset: Asset | None, run_id: uuid.UUID, round_key: str = ""
) -> Rescan:
    from athena.api.routers.assets import COLLECT, _scan_offer
    from athena.nodes.dispatch import enqueue_collection

    if asset is None or asset.tombstoned_at is not None:
        return Rescan(None, "the finding's asset no longer exists, so it cannot be rescanned")
    offer = _scan_offer(session, asset)
    if offer.action is None:
        return Rescan(None, f"the finding's asset cannot be rescanned: {offer.reason}")
    if offer.action == COLLECT:
        enqueue_collection(session, offer.node)
        return Rescan("host")
    enqueue(
        session,
        kind=offer.action,
        key=f"verify:{run_id}{round_key}",
        payload={"asset_id": str(asset.id)},
        priority=3,
    )
    return Rescan(offer.action)


def start_verifications(session: Session) -> list[dict[str, Any]]:
    changes = session.execute(
        text(
            "SELECT c.id, c.finding_id, c.action FROM change_record c "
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
        rescan = _request_rescan(session, asset, run_id)
        prior = finding.state
        state = SCANNING if rescan.kind is not None else INCONCLUSIVE
        row = session.execute(
            text(
                "INSERT INTO verification_run (id, change_record_id, finding_id, asset_id, "  # noqa: S608
                "scan_kind, prior_state, state, reason, deadline_at, completed_at) VALUES "
                "(:id, :change, :finding, :asset, :kind, :prior, :state, :reason, "
                "now() + :deadline, CASE WHEN :open THEN NULL ELSE now() END) "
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
                "deadline": merge_deadline if change.action in AWAITS_MERGE else deadline,
            },
        ).one()
        if rescan.kind is None:
            _alert(session, change.id, finding, row, rescan.reason or INCONCLUSIVE)
            started.append(run_dict(row))
            continue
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


def _latest_complete_scan(session: Session, run: Any, *, inventoried: bool) -> Any | None:
    clause = "AND (stats ? 'scope_inventoried') " if inventoried else ""
    return session.execute(
        text(
            "SELECT id, kind, tool, status, finished_at FROM scan_run "  # noqa: S608
            "WHERE asset_id = :asset AND started_at >= :since AND status = 'succeeded' "
            f"{clause}ORDER BY finished_at DESC NULLS LAST, id LIMIT 1"
        ),
        {"asset": run.asset_id, "since": run.created_at},
    ).first()


def _observed(session: Session, run: Any, finding: Finding) -> tuple[bool | None, Any | None]:
    if finding.kind == VULNERABILITY:
        scan = _latest_complete_scan(session, run, inventoried=True)
        if scan is None:
            return None, None
        installed = session.execute(
            text(
                "SELECT EXISTS (SELECT 1 FROM asset_component "
                "WHERE asset_id = :asset AND component_id = :component)"
            ),
            {"asset": finding.asset_id, "component": finding.component_id},
        ).scalar_one()
        return bool(installed), scan
    scan = _latest_complete_scan(session, run, inventoried=False)
    if finding.state == "resolved" and finding.state_changed_at >= run.created_at:
        return False, scan
    if finding.last_evaluated_at >= run.created_at and finding.state not in UNTOUCHED_STATES:
        return True, scan
    return None, None


def complete_verifications(session: Session) -> list[dict[str, Any]]:
    runs = session.execute(
        text(
            f"SELECT {_RUN_COLUMNS}, now() > deadline_at AS overdue, "  # noqa: S608
            "(SELECT c.action FROM change_record c "
            "WHERE c.id = verification_run.change_record_id) AS action "
            "FROM verification_run WHERE state = 'scanning' ORDER BY created_at, id "
            "LIMIT :batch FOR UPDATE SKIP LOCKED"
        ),
        {"batch": BATCH},
    ).all()
    finished = []
    for run in runs:
        finding = session.get(Finding, run.finding_id, with_for_update=True)
        if finding is None:
            continue
        observed, scan = _observed(session, run, finding)
        if run.action in AWAITS_MERGE and observed is not False and not run.overdue:
            _rescan_hourly(session, run)
            continue
        if observed is None and not run.overdue:
            continue
        if observed is False:
            finished.append(_resolve(session, run, finding, scan))
        elif observed is True:
            reason = "the rescan after the change still reports the finding"
            finished.append(_reopen(session, run, finding, scan, REOPENED, reason))
        else:
            reason = "no complete rescan observed the finding before the deadline"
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
    return {"id": str(scan.id), "kind": scan.kind, "tool": scan.tool, "status": scan.status}


def _resolve(session: Session, run: Any, finding: Finding, scan: Any | None) -> dict[str, Any]:
    reason = "a complete rescan after the change no longer reports the finding"
    detail = {
        "reason": "verified_fix",
        "change_record_id": str(run.change_record_id),
        "verification_run_id": str(run.id),
        "scan_run": _scan_detail(scan),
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


def _rescan_hourly(session: Session, run: Any) -> None:
    asset = session.get(Asset, run.asset_id) if run.asset_id else None
    hour = int(datetime.now(UTC).timestamp() // 3600)
    _request_rescan(session, asset, run.id, f":{hour}")
