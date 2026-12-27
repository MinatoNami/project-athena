from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from athena.api.deps import Principal, can_read, db
from athena.closeout import build_report, render_markdown, resolve_scope
from athena.closeout.report import MAX_RELATED
from athena.db.models import Finding

router = APIRouter(tags=["closeout"])


@router.get("/findings/{finding_id}/closeout", response_model=None)
def closeout_report(
    finding_id: uuid.UUID,
    related: list[uuid.UUID] = Query(default_factory=list, max_length=MAX_RELATED),
    format: Literal["json", "markdown"] = "json",
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any] | PlainTextResponse:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such finding")
    scope = resolve_scope(session, finding, [str(r) for r in related])
    report = build_report(session, scope)
    if format == "markdown":
        return PlainTextResponse(
            render_markdown(report),
            media_type="text/markdown; charset=utf-8",
            headers={"X-Content-Type-Options": "nosniff"},
        )
    return report
