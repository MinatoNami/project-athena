from __future__ import annotations

import json
import uuid
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.playbooks.model import Playbook, parse_playbook, shipped_playbooks

_VERSIONS = (
    "SELECT id, playbook_id, version, name, document, sha256, origin, imported_by, created_at "
    "FROM playbook_version"
)
_RUN_COLUMNS = (
    "r.id, r.playbook_version_id, r.finding_id, r.state, r.failure_reason, r.requester_id, "
    "r.started_by, r.created_at, r.updated_at, r.finished_at, v.playbook_id, v.version, v.name"
)
_RUN_FROM = "FROM playbook_run r JOIN playbook_version v ON v.id = r.playbook_version_id"


def store_version(
    session: Session, playbook: Playbook, *, origin: str, actor: str
) -> tuple[Any, bool]:
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:key))"),
        {"key": f"playbook_version:{playbook.id}"},
    )
    existing = session.execute(
        text(f"{_VERSIONS} WHERE playbook_id = :pid AND sha256 = :sha"),
        {"pid": playbook.id, "sha": playbook.sha256},
    ).first()
    if existing is not None:
        return existing, False
    created = session.execute(
        text(
            "INSERT INTO playbook_version (playbook_id, version, name, document, sha256, origin, "
            "imported_by) SELECT :pid, COALESCE(MAX(version), 0) + 1, :name, "
            "CAST(:doc AS jsonb), :sha, :origin, :by FROM playbook_version "
            "WHERE playbook_id = :pid RETURNING id, playbook_id, version, name, document, "
            "sha256, origin, imported_by, created_at"
        ),
        {
            "pid": playbook.id,
            "name": playbook.name,
            "doc": json.dumps(playbook.document, sort_keys=True),
            "sha": playbook.sha256,
            "origin": origin,
            "by": actor,
        },
    ).one()
    return created, True


def get_version(session: Session, version_id: uuid.UUID) -> Any | None:
    return session.execute(
        text(f"{_VERSIONS} WHERE id = :id"),
        {"id": version_id},
    ).first()


def latest_version(session: Session, playbook_id: str) -> Any | None:
    return session.execute(
        text(f"{_VERSIONS} WHERE playbook_id = :pid ORDER BY version DESC LIMIT 1"),
        {"pid": playbook_id},
    ).first()


def list_versions(session: Session) -> list[Any]:
    return list(session.execute(text(f"{_VERSIONS} ORDER BY playbook_id, version DESC")).all())


def playbook_of(row: Any) -> Playbook:
    return parse_playbook(row.document)


def version_dict(row: Any, *, detail: bool) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": str(row.id),
        "playbook_id": row.playbook_id,
        "version": row.version,
        "name": row.name,
        "sha256": row.sha256.strip(),
        "origin": row.origin,
        "imported_by": row.imported_by,
        "created_at": row.created_at.isoformat(),
    }
    if detail:
        out["document"] = row.document
        out["summary"] = playbook_of(row).summary()
    return out


def catalogue(session: Session) -> list[dict[str, Any]]:
    stored = list_versions(session)
    latest: dict[str, Any] = {}
    for row in stored:
        latest.setdefault(row.playbook_id, row)
    shipped = shipped_playbooks()
    out: list[dict[str, Any]] = []
    for playbook_id in sorted(set(latest) | set(shipped)):
        row = latest.get(playbook_id)
        ship = shipped.get(playbook_id)
        out.append(
            {
                "playbook_id": playbook_id,
                "name": row.name if row is not None else ship.name,
                "shipped": ship is not None,
                "shipped_sha256": ship.sha256 if ship is not None else None,
                "latest_version": version_dict(row, detail=False) if row is not None else None,
                "summary": (playbook_of(row) if row is not None else ship).summary(),
            }
        )
    return out


def get_run(session: Session, run_id: uuid.UUID, *, lock: bool = False) -> Any | None:
    if lock:
        session.execute(
            text("SELECT 1 FROM playbook_run WHERE id = :id FOR UPDATE"), {"id": run_id}
        )
    return session.execute(
        text(f"SELECT {_RUN_COLUMNS} {_RUN_FROM} WHERE r.id = :id"), {"id": run_id}
    ).first()


def list_runs(
    session: Session, *, finding_id: uuid.UUID | None, state: str | None, limit: int
) -> list[Any]:
    clauses = []
    if finding_id is not None:
        clauses.append("r.finding_id = :finding")
    if state is not None:
        clauses.append("r.state = :state")
    where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
    return list(
        session.execute(
            text(f"SELECT {_RUN_COLUMNS} {_RUN_FROM} {where}ORDER BY r.created_at DESC LIMIT :n"),
            {"finding": finding_id, "state": state, "n": limit},
        ).all()
    )


def step_rows(session: Session, run_id: uuid.UUID) -> list[Any]:
    return list(
        session.execute(
            text(
                "SELECT id, run_id, step_id, step_type, kind, branch_of, state, outcome, output, "
                "next_steps, proposal_id, reason, completed_by, created_at, updated_at "
                "FROM playbook_step_state WHERE run_id = :run ORDER BY created_at, step_id"
            ),
            {"run": run_id},
        ).all()
    )


def run_dict(session: Session, row: Any, *, detail: bool) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": str(row.id),
        "playbook_version_id": str(row.playbook_version_id),
        "playbook_id": row.playbook_id,
        "playbook_name": row.name,
        "version": row.version,
        "finding_id": str(row.finding_id),
        "state": row.state,
        "failure_reason": row.failure_reason,
        "started_by": row.started_by,
        "created_at": row.created_at.isoformat(),
        "finished_at": row.finished_at.isoformat() if row.finished_at else None,
    }
    if detail:
        version = get_version(session, row.playbook_version_id)
        steps = playbook_of(version).steps
        out["steps"] = [
            {
                "step_id": step.step_id,
                "name": steps[step.step_id].name if step.step_id in steps else step.step_id,
                "type": step.step_type,
                "kind": step.kind,
                "action": steps[step.step_id].action if step.step_id in steps else None,
                "instruction": (steps[step.step_id].instruction if step.step_id in steps else None),
                "outputs": list(steps[step.step_id].outputs) if step.step_id in steps else [],
                "d3fend": steps[step.step_id].d3fend if step.step_id in steps else None,
                "branch_of": step.branch_of,
                "state": step.state,
                "outcome": step.outcome,
                "output": step.output,
                "proposal_id": str(step.proposal_id) if step.proposal_id else None,
                "reason": step.reason,
                "completed_by": step.completed_by,
                "updated_at": step.updated_at.isoformat(),
            }
            for step in step_rows(session, row.id)
        ]
    return out
