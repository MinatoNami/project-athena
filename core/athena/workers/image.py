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
from athena.scanners import layers, syft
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
        digest = asset.attributes.get("digest")
        repository = asset.attributes.get("repository")
        tag = asset.attributes.get("tag")
        display = asset.display_name

    if not repository or repository == "<none>":
        _fail(asset_id, claim, "Image has no repository reference, so it cannot be located")
        return {"status": "failed", "reason": "unreferencable image"}

    if tag and tag != "<none>":
        reference, by_digest = f"{repository}:{tag}", False
    elif digest and digest.startswith("sha256:"):
        reference, by_digest = f"{repository}@{digest}", True
    else:
        _fail(asset_id, claim, "Image has neither a usable tag nor a repository digest")
        return {"status": "failed", "reason": "unreferencable image"}

    if get_settings().image_layer_scans_enabled:
        try:
            _scan_layers(asset_id, reference, claim=claim)
        except ClaimLost:
            raise
        except Exception as exc:  # noqa: BLE001
            log.warning("image.layer_scan_aborted", asset=asset_id, error=str(exc))

    try:
        result, tool_version = syft.scan_image(reference)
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
                "reference": reference,
                "by_digest": by_digest,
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
            detail={"components": count, "status": status, "by_digest": by_digest},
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


def _scan_layers(asset_id: str, reference: str, *, claim: Claim = UNCLAIMED) -> None:
    stats: dict[str, Any] = {"reference": reference}
    try:
        with layers.extracted(reference) as tree:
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


def _fail(
    asset_id: str,
    claim: Claim,
    error: str,
    *,
    status: str = "failed",
    tool_version: str | None = None,
) -> None:
    with session_scope() as session:
        claim.lock(session)
        asset = session.get(Asset, asset_id)
        run = start_scan(
            session, asset=asset, kind="image", tool="syft", tool_version=tool_version
        )
        finish_scan(session, run, status=status, error=error)
    log.warning("image.scan_failed", asset=asset_id, error=error)
