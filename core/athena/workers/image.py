from __future__ import annotations

from typing import Any

import structlog

from athena.audit import record
from athena.config import get_settings
from athena.db.base import session_scope
from athena.db.models import Asset
from athena.inventory.service import finish_scan, record_components, scan_tag, start_scan
from athena.queue import UNCLAIMED, Claim, ClaimLost, publish, stop_when_claim_lost
from athena.queue.registry import handler
from athena.scanners import image_identity, layers, syft
from athena.scanners.image_identity import IdentityUnconfirmed, ImageNotFound, LocalImage
from athena.scanners.sandbox import SandboxError
from athena.supplychain import agent_framework
from athena.workers import content_scans

log = structlog.get_logger(__name__)


SCAN_IMAGE = "scan.image"


@handler(SCAN_IMAGE)
@stop_when_claim_lost
def scan_image(payload: dict[str, Any]) -> dict[str, Any]:
    asset_id = payload["asset_id"]
    claim = Claim.of(payload)

    with session_scope() as session:
        asset = session.get(Asset, asset_id)
        if asset is None:
            raise LookupError(f"No such asset {asset_id}")
        digest = image_identity.usable_digest(asset.attributes.get("digest"), asset.identity_key)
        repository = asset.attributes.get("repository")
        tag = asset.attributes.get("tag")
        display = asset.display_name

    if not repository or repository == "<none>":
        _fail(asset_id, claim, "Image has no repository reference, so it cannot be located")
        return {"status": "failed", "reason": "unreferencable image"}

    layer_scans = get_settings().image_layer_scans_enabled
    try:
        local = image_identity.locate(repository, tag, digest)
    except (IdentityUnconfirmed, ImageNotFound, layers.ExtractionFailed, SandboxError) as exc:
        if layer_scans:
            content_scans.record_unscanned(
                asset_id, f"image not scanned: {exc}", stats={}, claim=claim
            )
        if isinstance(exc, IdentityUnconfirmed):
            return _inconclusive(asset_id, claim, exc)
        _fail(asset_id, claim, str(exc))
        unavailable = isinstance(exc, SandboxError)
        return {
            "status": "failed",
            "reason": "sandbox unavailable" if unavailable else "image not located",
        }

    if layer_scans:
        try:
            _scan_layers(asset_id, local, claim=claim)
        except ClaimLost:
            raise
        except Exception as exc:  # noqa: BLE001
            log.warning("image.layer_scan_aborted", asset=asset_id, error=str(exc))

    try:
        result, tool_version = syft.scan_image(local.id)
    except SandboxError as exc:
        _fail(asset_id, claim, str(exc))
        return {"status": "failed", "reason": "sandbox unavailable"}

    if not result.ok:
        reason = result.diagnosis
        _fail(
            asset_id,
            claim,
            f"syft failed ({reason}): {result.stderr.strip()[-300:]}",
            status="timeout" if result.timed_out else "failed",
            tool_version=tool_version,
        )
        return {"status": "failed", "reason": reason}

    document = result.json()
    try:
        image_identity.confirm_syft(document, local)
    except IdentityUnconfirmed as exc:
        return _inconclusive(asset_id, claim, exc, tool_version=tool_version)
    components, warnings, notes = syft.parse(document)
    image_os = syft.image_os(document)

    with session_scope() as session:
        claim.lock(session)
        asset = session.get(Asset, asset_id)
        if image_os != asset.attributes.get("image_os"):
            asset.attributes = {**asset.attributes, "image_os": image_os}
        run = start_scan(
            session, asset=asset, kind="image", tool="syft", tool_version=tool_version
        )
        count = record_components(session, asset=asset, run=run, components=components)
        status = "partial" if warnings else "succeeded"
        malicious = agent_framework.evaluate(session, asset, complete=status == "succeeded")
        finish_scan(
            session,
            run,
            status=status,
            stats={
                "components": count,
                "reference": local.reference,
                "image_id": local.id,
                "by_digest": local.by_digest,
                **scan_tag(payload),
                "sandbox_run": str(result.egress_run) if result.egress_run else None,
                "warnings": len(warnings),
                "notes": sorted(set(notes))[:10],
                "malicious_packages": malicious,
            },
            error=(
                f"{len(warnings)} component(s) could not be fully resolved"
                if warnings
                else None
            ),
        )
        record(
            session,
            actor="system:worker",
            action="IMAGE_SCANNED",
            subject=f"asset:{asset_id}",
            detail={"components": count, "status": status, "by_digest": local.by_digest},
        )
        publish(session, topic="assets", subject_id=str(asset_id))

        from athena.queue import enqueue

        enqueue(
            session,
            kind="correlate.asset",
            key=f"{asset_id}:image-scan",
            payload={"asset_id": str(asset_id)},
            priority=4,
        )

    log.info("image.scanned", image=display, components=count, status=status)
    return {"status": status, "components": count}


def _scan_layers(asset_id: str, local: LocalImage, *, claim: Claim = UNCLAIMED) -> None:
    stats: dict[str, Any] = {"reference": local.reference, "image_id": local.id}
    try:
        with layers.extracted(local.id) as tree:
            stats["extraction"] = {
                key: tree.summary.get(key)
                for key in ("layers", "files", "bytes", "symlinks", "special", "whiteouts",
                            "replaced", "archive_bytes")
            }
            if tree.summary.get("refused"):
                stats["refused"] = tree.summary["refused"][:10]
            incomplete = None if tree.complete else (tree.reason or "unknown reason")
            content_scans.scan_startup_hooks(
                asset_id, tree.local_root, stats=stats, incomplete=incomplete,
                claim=claim,
            )
            content_scans.scan_yara(
                asset_id, tree.path_in_volume, stats=stats, incomplete=incomplete,
                claim=claim,
            )
    except (layers.ExtractionFailed, SandboxError, OSError) as exc:
        content_scans.record_unscanned(
            asset_id, f"image layers not extracted: {exc}", stats=stats, claim=claim
        )


def _inconclusive(
    asset_id: str, claim: Claim, why: IdentityUnconfirmed, *, tool_version: str | None = None
) -> dict[str, Any]:
    _fail(
        asset_id,
        claim,
        f"inconclusive, nothing was recorded: {why}",
        tool_version=tool_version,
        stats={"inconclusive": True},
    )
    return {"status": "inconclusive", "reason": "image identity not confirmed"}


def _fail(
    asset_id: str,
    claim: Claim,
    error: str,
    *,
    status: str = "failed",
    tool_version: str | None = None,
    stats: dict[str, Any] | None = None,
) -> None:
    with session_scope() as session:
        claim.lock(session)
        asset = session.get(Asset, asset_id)
        run = start_scan(
            session, asset=asset, kind="image", tool="syft", tool_version=tool_version
        )
        finish_scan(session, run, status=status, error=error, stats=stats)
    log.warning("image.scan_failed", asset=asset_id, error=error)
