from __future__ import annotations

import uuid
from typing import Any

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from athena.api.deps import Principal, can_operate, db
from athena.audit import record
from athena.db.models import FINDING_KINDS, Asset
from athena.export import csaf_vex_document, ocsf_findings, sbom_for, vex_document
from athena.export.csaf_vex import (
    CSAF_VERSIONS,
    DEFAULT_VERSION,
    CsafExportError,
    NothingToExport,
    validation_errors,
)

log = structlog.get_logger(__name__)

router = APIRouter(tags=["exports"])


def is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


def _download(document: dict[str, Any] | list[Any], filename: str, media_type: str) -> JSONResponse:
    return JSONResponse(
        content=document,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/assets/{asset_id}/sbom")
def asset_sbom(
    asset_id: str,
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> JSONResponse:
    asset = session.get(Asset, asset_id) if is_uuid(asset_id) else None
    if asset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such asset")
    document = sbom_for(session, asset)
    record(
        session,
        actor=principal.actor,
        action="SBOM_EXPORTED",
        subject=f"asset:{asset.id}",
        detail={"components": len(document["components"]), "format": "cyclonedx-1.6"},
    )
    safe = "".join(
        c if (c.isascii() and c.isalnum()) or c in "-_." else "-" for c in asset.display_name
    )[:60]
    return _download(document, f"{safe or 'asset'}.cdx.json", "application/vnd.cyclonedx+json")


@router.get("/export/openvex")
def export_openvex(
    asset_id: str | None = None,
    vulnerability_id: str | None = None,
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> JSONResponse:
    if asset_id is not None and (not is_uuid(asset_id) or session.get(Asset, asset_id) is None):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such asset")
    document = vex_document(session, asset_id=asset_id, vulnerability_id=vulnerability_id)
    counts: dict[str, int] = {}
    for statement in document["statements"]:
        counts[statement["status"]] = counts.get(statement["status"], 0) + 1
    record(
        session,
        actor=principal.actor,
        action="VEX_EXPORTED",
        subject=f"asset:{asset_id}" if asset_id else "estate",
        detail={"statements": counts, "vulnerability_id": vulnerability_id},
    )
    return _download(document, "athena.openvex.json", "application/json")


@router.get("/export/csaf-vex")
def export_csaf_vex(
    asset_id: str | None = None,
    vulnerability_id: str | None = None,
    csaf_version: str = Query(default=DEFAULT_VERSION, pattern=r"^2\.[01]$"),
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> JSONResponse:
    if csaf_version not in CSAF_VERSIONS:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Unsupported CSAF version")
    if asset_id is not None and (not is_uuid(asset_id) or session.get(Asset, asset_id) is None):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such asset")
    try:
        document = csaf_vex_document(
            session, version=csaf_version, asset_id=asset_id, vulnerability_id=vulnerability_id
        )
    except NothingToExport as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except CsafExportError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    errors = validation_errors(document, csaf_version)
    if errors:
        log.error("export.csaf_vex_invalid", errors=errors[:20], version=csaf_version)
        raise HTTPException(
            status.HTTP_500_INTERNAL_SERVER_ERROR, "The CSAF VEX document failed validation"
        )
    counts: dict[str, int] = {}
    for vulnerability in document["vulnerabilities"]:
        for state, ids in vulnerability["product_status"].items():
            counts[state] = counts.get(state, 0) + len(ids)
    record(
        session,
        actor=principal.actor,
        action="VEX_EXPORTED",
        subject=f"asset:{asset_id}" if asset_id else "estate",
        detail={
            "format": f"csaf-{csaf_version}-vex",
            "product_status": counts,
            "vulnerability_id": vulnerability_id,
        },
    )
    filename = f"athena.csaf-{csaf_version}-vex.json"
    return _download(document, filename, "application/json")


@router.get("/export/ocsf")
def export_ocsf(
    asset_id: str | None = None,
    kind: str | None = None,
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> JSONResponse:
    if asset_id is not None and (not is_uuid(asset_id) or session.get(Asset, asset_id) is None):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such asset")
    if kind is not None and kind not in FINDING_KINDS:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Unknown finding kind")
    events = ocsf_findings(session, asset_id=asset_id, kind=kind)
    counts: dict[str, int] = {}
    for event in events:
        counts[event["class_name"]] = counts.get(event["class_name"], 0) + 1
    record(
        session,
        actor=principal.actor,
        action="OCSF_EXPORTED",
        subject=f"asset:{asset_id}" if asset_id else "estate",
        detail={"events": counts, "kind": kind},
    )
    return _download(events, "athena.ocsf.json", "application/json")
