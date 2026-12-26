"""Operational Prometheus exporter at ``/metrics``.

Distinct from the product metrics at ``/api/v1/metrics``. It is unauthenticated so a scraper
can read it, and it carries node names, so bind it to the internal network and keep it off
any public listener. The web BFF only proxies ``/api/v1/*``; as a second line, a request that
carries the BFF's forwarded headers or a browser cookie is refused, and
``ATHENA_OPS_METRICS_ENABLED=false`` removes the route's answer altogether.
"""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from athena.api.deps import db
from athena.api.ratelimit import CLIENT_IP_HEADER
from athena.config import get_settings
from athena.nodes import prometheus

router = APIRouter(tags=["operations"])


def _enabled() -> None:
    if not get_settings().ops_metrics_enabled:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not Found")


@router.get("/metrics", include_in_schema=False, dependencies=[Depends(_enabled)])
def ops_metrics(request: Request, session: Session = Depends(db)) -> Response:
    if CLIENT_IP_HEADER in request.headers or "cookie" in request.headers:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not Found")
    body = prometheus.exposition(session, datetime.now(UTC))
    return Response(content=body, media_type=prometheus.CONTENT_TYPE)
