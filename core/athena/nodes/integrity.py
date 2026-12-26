from __future__ import annotations

import posixpath
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import bindparam, null, select, update
from sqlalchemy.orm import Session

from athena.audit import record
from athena.db.models import Asset, Finding, HostFile
from athena.findings.kinds import (
    CLOSED_STATES,
    FindingSpec,
    Subject,
    fingerprint,
    record_finding,
)

KIND = "misconfiguration"
KEY_PREFIX = "file-integrity:"
GROUP_PREFIX = f"{KIND}:{KEY_PREFIX}"
CATEGORY = "integrity"
STATE_FIELDS = ("file_type", "sha256", "mode", "uid", "gid")
MISSING = {"file_type": "missing"}
MAX_FINDINGS_PER_RUN = 200

SETID_BITS = 0o6000
WORLD_WRITABLE = 0o002


def state_of(row: Any) -> dict[str, Any]:
    get = row.get if isinstance(row, dict) else lambda name: getattr(row, name)
    return {name: get(name) for name in STATE_FIELDS if get(name) is not None}


def differences(baseline: dict[str, Any], observed: dict[str, Any]) -> list[str]:
    if baseline.get("file_type") != observed.get("file_type"):
        return ["file_type"]
    return [
        name
        for name in STATE_FIELDS[1:]
        if baseline.get(name) is not None
        and observed.get(name) is not None
        and baseline[name] != observed[name]
    ]


def _filled(baseline: dict[str, Any], observed: dict[str, Any]) -> dict[str, Any]:
    return {**observed, **baseline}


def _change(baseline: dict[str, Any], observed: dict[str, Any]) -> str:
    if baseline.get("file_type") == "missing":
        return "appeared"
    if observed.get("file_type") == "missing":
        return "disappeared"
    if baseline.get("file_type") != observed.get("file_type"):
        return "type_changed"
    return "modified"


def _severity(baseline: dict[str, Any], observed: dict[str, Any]) -> str:
    before, after = baseline.get("mode") or 0, observed.get("mode") or 0
    gained = after & ~before
    if gained & (SETID_BITS | WORLD_WRITABLE):
        return "high"
    if observed.get("file_type") == "symlink" and baseline.get("file_type") != "symlink":
        return "high"
    return "medium"


def subject_for(asset_id: uuid.UUID, node_id: uuid.UUID | None) -> Subject:
    return Subject(asset_id=asset_id, node_id=node_id)


def _raise(
    session: Session,
    *,
    subject: Subject,
    actor: str,
    path: str,
    baseline: dict[str, Any],
    observed: dict[str, Any],
    fields: list[str],
) -> str:
    change = _change(baseline, observed)
    finding, outcome = record_finding(
        session,
        FindingSpec(
            kind=KIND,
            subject=subject,
            key=f"{KEY_PREFIX}{path}",
            title=f"Watched file {change.replace('_', ' ')}: {path}",
            severity=_severity(baseline, observed),
            detail={
                "source": "file_integrity",
                "path": path,
                "change": change,
                "fields": fields,
                "baseline": baseline,
                "observed": observed,
            },
        ),
    )
    if outcome != "refreshed":
        record(
            session,
            actor=actor,
            action="FILE_INTEGRITY_CHANGED",
            subject=f"finding:{finding.id}",
            detail={"path": path, "change": change, "fields": fields, "outcome": outcome},
        )
    return outcome


def lock_asset(session: Session, asset_id: uuid.UUID) -> None:
    """Serialize collection and baseline acceptance on the asset row, which always exists.

    A watched path's own row may be absent, so it cannot be the lock for a file that reappears.
    The lock is FOR NO KEY UPDATE: each caller has already inserted a scan run, whose foreign key
    holds KEY SHARE on the asset, and two callers waiting for FOR UPDATE over each other's KEY
    SHARE would deadlock.
    """
    session.execute(
        select(Asset.id).where(Asset.id == asset_id).with_for_update(key_share=True)
    ).first()


def unverified_content(row: HostFile | None) -> str | None:
    """Why the row's content cannot be approved: the latest collection did not hash the file.

    The stored digest may be one carried forward from an earlier collection.
    """
    if row is None or row.file_type != "file":
        return None
    reason = (row.detail or {}).get("hash_error")
    if reason is None and row.sha256:
        return None
    return str(reason or "no hash was reported")


def snapshot(session: Session, asset: Asset) -> dict[str, tuple[str, dict | None]]:
    return {
        row.path: (row.file_type, row.baseline)
        for row in session.execute(
            select(HostFile.path, HostFile.file_type, HostFile.baseline).where(
                HostFile.asset_id == asset.id, HostFile.category == CATEGORY
            )
        )
    }


def _watched_parent(
    path: str, previous: dict[str, tuple[str, dict | None]], appeared_dirs: set[str]
) -> bool:
    directory = posixpath.dirname(path)
    if directory in appeared_dirs:
        return True
    parent = previous.get(directory)
    return parent is not None and (parent[1] or {}).get("file_type") == "dir"


def _by_urgency(
    session: Session, *, subject: Subject, changes: list[tuple[str, dict, dict, list[str]]]
) -> list[tuple[str, dict, dict, list[str]]]:
    """Order changes so the cap goes to what is not reported yet.

    Changes with no live finding come first, then those whose finding records another state, then
    plain refreshes. Findings evaluated longest ago lead within a group, so none waits forever.
    """
    recorded = {
        row.fingerprint: row
        for row in session.execute(
            select(
                Finding.fingerprint,
                Finding.state,
                Finding.last_evaluated_at,
                Finding.detail["baseline"].label("baseline"),
                Finding.detail["observed"].label("observed"),
            ).where(
                Finding.kind == KIND,
                Finding.asset_id == subject.asset_id,
                Finding.group_key.startswith(GROUP_PREFIX, autoescape=True),
            )
        )
    }

    def order(change: tuple[str, dict, dict, list[str]]) -> tuple[int, float, str]:
        path, baseline, observed, _ = change
        finding = recorded.get(fingerprint(KIND, subject, f"{KEY_PREFIX}{path}"))
        if finding is None or finding.state == "resolved":
            return (0, 0.0, path)
        same = finding.baseline == baseline and finding.observed == observed
        evaluated = finding.last_evaluated_at
        return (2 if same else 1, evaluated.timestamp() if evaluated else 0.0, path)

    return sorted(changes, key=order)


def _hold_missing(
    session: Session, *, asset: Asset, run_id: uuid.UUID, paths: list[str]
) -> None:
    """Keep the rows of files found missing but not reported yet, so their baseline survives.

    Each row becomes an observation of this run that the path is missing.
    """
    if not paths:
        return
    table = HostFile.__table__
    now = datetime.now(UTC)
    held = update(table).where(
        table.c.asset_id == asset.id,
        table.c.category == CATEGORY,
        table.c.path == bindparam("p"),
    )
    rows = [{"p": path} for path in paths]
    connection = session.connection()
    connection.execute(
        held.where(table.c.file_type != "missing").values(
            file_type="missing",
            previous_sha256=table.c.sha256,
            sha256=null(),
            size=null(),
            mode=null(),
            uid=null(),
            gid=null(),
            mtime=null(),
            detail={},
            changed_at=now,
        ),
        rows,
    )
    connection.execute(held.values(scan_run_id=run_id, observed_at=now), rows)


def evaluate(
    session: Session,
    *,
    asset: Asset,
    node_id: uuid.UUID | None,
    run_id: uuid.UUID,
    rows: list[dict[str, Any]],
    previous: dict[str, tuple[str, dict | None]],
) -> dict[str, Any]:
    """Raise findings for changes against the baselines, at most MAX_FINDINGS_PER_RUN per run.

    Call it before dropping the rows this run did not see: a missing file whose change is over the
    cap keeps its row, and so its baseline, for the next run.
    """
    subject = subject_for(asset.id, node_id)
    actor = f"node:{node_id}" if node_id else "system:host-state"
    current = {row["path"]: row for row in rows}
    baselines: list[dict[str, Any]] = []
    changes: list[tuple[str, dict, dict, list[str]]] = []
    appeared_dirs: set[str] = set()

    for path in sorted(current):
        row = current[path]
        observed = state_of(row)
        baseline = (previous.get(path) or (None, None))[1]
        if baseline is None:
            if _watched_parent(path, previous, appeared_dirs):
                baseline = MISSING
                changes.append((path, MISSING, observed, ["file_type"]))
                if observed.get("file_type") == "dir":
                    appeared_dirs.add(path)
            else:
                baseline = observed
            baselines.append({"p": path, "b": baseline})
            continue
        fields = differences(baseline, observed)
        if fields:
            changes.append((path, baseline, observed, fields))
            continue
        filled = _filled(baseline, observed)
        if filled != baseline:
            baselines.append({"p": path, "b": filled})

    for path, (_, baseline) in previous.items():
        if path in current or not baseline or baseline.get("file_type") == "missing":
            continue
        parent = current.get(posixpath.dirname(path))
        if parent is not None and parent["file_type"] == "dir":
            changes.append((path, baseline, MISSING, ["file_type"]))

    if baselines:
        table = HostFile.__table__
        session.connection().execute(
            update(table)
            .where(
                table.c.asset_id == asset.id,
                table.c.category == CATEGORY,
                table.c.path == bindparam("p"),
            )
            .values(baseline=bindparam("b")),
            baselines,
        )

    if len(changes) > MAX_FINDINGS_PER_RUN:
        changes = _by_urgency(session, subject=subject, changes=changes)
    else:
        changes.sort(key=lambda change: change[0])
    _hold_missing(
        session,
        asset=asset,
        run_id=run_id,
        paths=[
            path
            for path, _, _, _ in changes[MAX_FINDINGS_PER_RUN:]
            if path not in current
        ],
    )
    outcomes: dict[str, int] = {}
    for path, baseline, observed, fields in changes[:MAX_FINDINGS_PER_RUN]:
        outcome = _raise(
            session,
            subject=subject,
            actor=actor,
            path=path,
            baseline=baseline,
            observed=observed,
            fields=fields,
        )
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
    return {
        "integrity_changes": len(changes),
        "integrity_findings": outcomes,
        "integrity_findings_capped": len(changes) > MAX_FINDINGS_PER_RUN,
    }


def open_changes(session: Session, *, asset_id: uuid.UUID, limit: int = 500) -> list[Finding]:
    return list(
        session.execute(
            select(Finding)
            .where(
                Finding.kind == KIND,
                Finding.asset_id == asset_id,
                Finding.group_key.startswith(GROUP_PREFIX, autoescape=True),
                Finding.state.notin_(CLOSED_STATES),
            )
            .order_by(Finding.first_seen.desc())
            .limit(limit)
        ).scalars()
    )


def accept_baseline(
    session: Session,
    *,
    asset_id: uuid.UUID,
    path: str,
    actor: str,
    reason: str,
    reviewed: dict[str, Any] | None,
) -> dict[str, Any]:
    """Accept the latest observation of a path, but only if it is the state that was reviewed.

    `reviewed` is the state the operator was shown. When the row has been updated since,
    nothing changes and the result carries `conflict`. When the latest collection could not hash
    the file, nobody can have reviewed its content: nothing changes and the result carries
    `unverified` with the reason.
    """
    now = datetime.now(UTC)
    lock_asset(session, asset_id)
    row = session.execute(
        select(HostFile)
        .where(
            HostFile.asset_id == asset_id,
            HostFile.category == CATEGORY,
            HostFile.path == path,
        )
        .with_for_update()
    ).scalar_one_or_none()
    findings = list(
        session.execute(
            select(Finding)
            .where(
                Finding.kind == KIND,
                Finding.asset_id == asset_id,
                Finding.group_key == f"{GROUP_PREFIX}{path}",
                Finding.state.notin_(CLOSED_STATES),
            )
            .with_for_update()
        ).scalars()
    )
    if row is None and not findings:
        return {"accepted": False}

    if unverified := unverified_content(row):
        return {"accepted": False, "unverified": unverified}

    # A path with no row is one collection found missing; that is a state to review too.
    baseline = state_of(row) if row is not None else dict(MISSING)
    if reviewed is None or state_of(reviewed) != baseline:
        return {"accepted": False, "conflict": True}
    if row is not None:
        row.baseline = baseline
    else:
        baseline = None
    for finding in findings:
        finding.state = "resolved"
        finding.state_changed_at = now
        finding.last_evaluated_at = now
    record(
        session,
        actor=actor,
        action="FILE_INTEGRITY_BASELINE_ACCEPTED",
        subject=f"asset:{asset_id}",
        detail={
            "path": path,
            "baseline": baseline,
            "resolved": [str(f.id) for f in findings],
            "reason": reason,
        },
    )
    return {"accepted": True, "baseline": baseline, "resolved": len(findings)}
