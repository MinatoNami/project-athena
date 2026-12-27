from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.api.deps import Principal, can_read, db

router = APIRouter(prefix="/selfwatch", tags=["selfwatch"])


def _rows(session: Session, sql: str, params: dict[str, Any] | None = None) -> list[dict]:
    return [dict(row._mapping) for row in session.execute(text(sql), params or {})]


@router.get("/baselines")
def baselines(
    agent: str | None = Query(default=None, max_length=200),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    items = _rows(
        session,
        """
        SELECT agent, feature, state, method, window_start, window_end, samples, min_samples,
               median, mad, p95, upper_limit, version, learned_at
          FROM selfwatch_baseline
         WHERE CAST(:agent AS text) IS NULL OR agent = :agent
         ORDER BY agent, feature
        """,
        {"agent": agent},
    )
    return {
        "items": items,
        "summary": {
            "total": len(items),
            "learning": sum(1 for i in items if i["state"] == "learning"),
            "ready": sum(1 for i in items if i["state"] == "ready"),
        },
    }


@router.get("/drift")
def drift(
    limit: int = Query(default=100, ge=1, le=500),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    return {
        "items": _rows(
            session,
            """
            SELECT id, agent, kind, feature, bucket_start, severity, observed, detail, raised_at
              FROM selfwatch_drift
             ORDER BY raised_at DESC, id DESC
             LIMIT :limit
            """,
            {"limit": limit},
        )
    }


@router.get("/destinations")
def destinations(
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    return {
        "items": _rows(
            session,
            "SELECT agent, host, first_seen, last_seen FROM selfwatch_destination "
            "ORDER BY agent, host",
        )
    }
