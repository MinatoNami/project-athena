from __future__ import annotations

import pathlib
import uuid
from typing import Any

import structlog

from athena.aiassets import scan as ai_assets
from athena.audit import record
from athena.codefindings import record_code_scan
from athena.codefindings.reachability import record_reachability
from athena.config import get_settings
from athena.db.base import session_scope
from athena.db.models import Asset
from athena.inventory.service import (
    finish_scan,
    record_components,
    scan_tag,
    start_scan,
)
from athena.queue import (
    UNCLAIMED,
    Claim,
    ClaimLost,
    enqueue,
    publish,
    stop_when_claim_lost,
)
from athena.queue.registry import handler
from athena.remediation.forge import forge_reader_from_settings, repository_on_forge
from athena.scanners import manifests, misconfig, osv, secrets, startup_hooks, syft
from athena.scanners.git import (
    CheckoutError,
    clone,
    ensure_full_history,
    remote_heads,
    remove_checkout,
)
from athena.scanners.sandbox import SandboxError
from athena.supplychain import agent_framework, wfx
from athena.supplychain import forge as supply_forge
from athena.workers import content_scans
from athena.workers.intel_jobs import correlate_one_asset

log = structlog.get_logger(__name__)


SCAN_REPOSITORY = "scan.repository"


@handler(SCAN_REPOSITORY)
@stop_when_claim_lost
def scan_repository(payload: dict[str, Any]) -> dict[str, Any]:
    asset_id = payload["asset_id"]
    claim = Claim.of(payload)
    work_volume = get_settings().work_volume

    with session_scope() as session:
        claim.lock(session)
        asset = session.get(Asset, asset_id)
        if asset is None:
            raise LookupError(f"No such asset {asset_id}")
        url = asset.attributes.get("clone_url") or asset.attributes.get("url")
        ref = asset.attributes.get("default_branch")
        display = asset.display_name
        if not url:
            run = start_scan(session, asset=asset, kind="repository", tool="syft")
            finish_scan(session, run, status="failed", error="No clone URL configured")
            return {"status": "failed", "reason": "no clone URL"}

    checkout: str | None = None
    reachability: osv.ReachabilityScan | None = None
    try:
        checkout, commit = clone(url, work_volume=work_volume, ref=ref)
        if get_settings().code_scans_enabled:
            try:
                _scan_code(
                    asset_id, checkout, work_volume=work_volume, commit=commit, url=url,
                    tag=scan_tag(payload), claim=claim,
                )
            except ClaimLost:
                raise
            except Exception as exc:  # noqa: BLE001
                log.warning("repository.code_scan_aborted", asset=asset_id, error=str(exc))
            try:
                _scan_supply_chain(
                    asset_id, checkout, url=url, ref=ref, commit=commit, claim=claim
                )
            except ClaimLost:
                raise
            except Exception as exc:  # noqa: BLE001
                log.warning("repository.supply_chain_aborted", asset=asset_id, error=str(exc))
        if get_settings().reachability_scans_enabled:
            reachability = _scan_reachability(asset_id, checkout, work_volume=work_volume)
        result, tool_version = syft.scan_directory(checkout, work_volume=work_volume)

        if not result.ok:
            reason = result.diagnosis
            _record_failure(asset_id, claim, tool_version, f"syft failed: {reason}",
                            status="timeout" if result.timed_out else "failed",
                            detail=result.stderr[:400])
            return {"status": "failed", "reason": reason}

        components, warnings, notes = syft.parse(result.json())

        declared = manifests.declarations(pathlib.Path(get_settings().work_dir) / checkout)
        manifest_gaps = manifests.gaps(declared, {c.ecosystem for c in components})
        warnings = manifest_gaps + warnings

    except CheckoutError as exc:
        _record_failure(asset_id, claim, None, str(exc), status="failed")
        return {"status": "failed", "reason": "clone failed"}
    except SandboxError as exc:
        _record_failure(asset_id, claim, None, str(exc), status="failed")
        return {"status": "failed", "reason": "sandbox unavailable"}
    finally:
        if checkout:
            remove_checkout(checkout, work_volume=work_volume)

    with session_scope() as session:
        claim.lock(session)
        asset = session.get(Asset, asset_id)
        run = start_scan(
            session, asset=asset, kind="repository", tool="syft", tool_version=tool_version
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
                "commit": commit,
                **scan_tag(payload),
                "manifests": [
                    {"path": d.path, "ecosystem": d.ecosystem, "declared": d.declared}
                    for d in declared
                ],
                "warnings": len(warnings),
                "warning_sample": warnings[:10],
                "notes": sorted(set(notes))[:10],
                "malicious_packages": malicious,
            },
            error=_gap_summary(warnings, gap_count=len(manifest_gaps)),
        )
        asset.attributes = {**asset.attributes, "last_commit": commit}

        record(
            session,
            actor="system:worker",
            action="REPOSITORY_SCANNED",
            subject=f"asset:{asset_id}",
            detail={
                "components": count,
                "status": status,
                "commit": commit[:12],
                **({"reachability": reachability.status} if reachability else {}),
            },
        )
        publish(session, topic="assets", subject_id=str(asset_id))
        enqueue(
            session,
            kind="correlate.asset",
            key=f"{asset_id}:repository-scan",
            payload={"asset_id": str(asset_id)},
            priority=4,
        )
        _queue_reachability(session, asset_id, commit=commit, scan=reachability)

    log.info(
        "repository.scanned", asset=display, components=count, status=status,
        warnings=len(warnings), notes=len(set(notes)),
    )
    return {
        "status": status,
        "components": count,
        "warnings": len(warnings),
        "notes": len(set(notes)),
    }


def _scan_reachability(
    asset_id: str, checkout: str, *, work_volume: str
) -> osv.ReachabilityScan:
    try:
        scan = osv.scan(checkout, work_volume=work_volume, subject=f"asset:{asset_id}")
    except Exception as exc:  # noqa: BLE001
        scan = osv.ReachabilityScan(
            osv.FAILED, error=f"{osv.TOOL}: {type(exc).__name__}: {exc}"[:500]
        )
    if scan.complete:
        log.info("repository.reachability_scanned", asset=asset_id,
                 observations=len(scan.observations))
    else:
        log.warning("repository.reachability_unknown", asset=asset_id, status=scan.status,
                    error=scan.error)
    return scan


def _queue_reachability(
    session: Any, asset_id: str, *, commit: str, scan: osv.ReachabilityScan | None
) -> None:
    if scan is None or not scan.complete:
        return
    observations = osv.analysed(scan.observations)
    if not observations:
        return
    enqueue(
        session,
        kind="reachability.record",
        key=f"{asset_id}:{commit or uuid.uuid4().hex}",
        payload={
            "asset_id": str(asset_id),
            "tool_version": scan.tool_version,
            "observations": osv.to_payload(observations),
        },
        priority=5,
    )


@handler("reachability.record")
def record_repository_reachability(payload: dict[str, Any]) -> dict[str, Any]:
    asset_id = payload["asset_id"]
    correlation = correlate_one_asset({"asset_id": asset_id})
    if correlation.get("status") == "unknown_asset":
        return {"status": "unknown_asset"}
    with session_scope() as session:
        asset = session.get(Asset, asset_id)
        if asset is None:
            return {"status": "unknown_asset"}
        counts = record_reachability(
            session,
            asset=asset,
            observations=osv.from_payload(payload.get("observations") or []),
            tool_version=payload.get("tool_version"),
            actor="system:worker",
        )
        publish(session, topic="findings", subject_id=str(asset_id))
    return {"status": "recorded", **counts}


def _image_version(image: str) -> str | None:
    reference = image.split("@", 1)[0]
    tail = reference.rsplit("/", 1)[-1]
    return tail.split(":", 1)[1] if ":" in tail else None


def _history_complete(url: str | None, checkout: str, *, work_volume: str) -> bool:
    if not url:
        return False
    try:
        return ensure_full_history(url, checkout, work_volume=work_volume)
    except (CheckoutError, SandboxError) as exc:
        log.warning("repository.history_not_deepened", checkout=checkout, error=str(exc)[:200])
        return False


def _scan_code(
    asset_id: str,
    checkout: str,
    *,
    work_volume: str,
    commit: str,
    url: str | None = None,
    tag: dict[str, str] | None = None,
    claim: Claim = UNCLAIMED,
) -> None:
    observed = {"commit": commit, **(tag or {})}
    settings = get_settings()
    history_complete = _history_complete(url, checkout, work_volume=work_volume)
    scanners = (
        ("secrets", "gitleaks", settings.gitleaks_image),
        ("misconfiguration", "trivy", settings.trivy_image),
    )
    for scan_kind, tool, image in scanners:
        observations = None
        stats: dict[str, Any] = dict(observed)
        version = _image_version(image)
        error = None
        try:
            if scan_kind == "secrets":
                found = secrets.run(
                    checkout, work_volume=work_volume, work_dir=settings.work_dir,
                    history_complete=history_complete,
                )
                status, observations, error = found.status, found.observations, found.error
                stats.update(found.stats)
            elif not (result := misconfig.scan(checkout, work_volume=work_volume)).ok:
                status = "timeout" if result.timed_out else "failed"
                error = f"{tool} failed: {result.diagnosis}: {result.stderr.strip()[-300:]}"
            else:
                observations, summary = misconfig.parse(result.stdout)
                version = misconfig.version_of(result.stdout) or version
                status = "succeeded"
                stats.update(summary)
        except (SandboxError, ValueError) as exc:
            status, error = "failed", f"{tool}: {exc}"[:500]
        except Exception as exc:  # noqa: BLE001
            status, error = "failed", f"{tool}: {type(exc).__name__}: {exc}"[:500]
            observations = None

        kind = "secret" if scan_kind == "secrets" else "misconfiguration"
        try:
            with session_scope() as session:
                claim.lock(session)
                asset = session.get(Asset, asset_id)
                if asset is None:
                    return
                counts = record_code_scan(
                    session, asset=asset, kind=kind, tool=tool, tool_version=version,
                    status=status, observations=observations, error=error, stats=stats,
                )
                publish(session, topic="assets", subject_id=str(asset_id))
        except ClaimLost:
            raise
        except Exception as exc:  # noqa: BLE001
            status = "failed"
            with session_scope() as session:
                claim.lock(session)
                asset = session.get(Asset, asset_id)
                if asset is None:
                    return
                counts = record_code_scan(
                    session, asset=asset, kind=kind, tool=tool, tool_version=version,
                    status=status, stats=stats,
                    error=f"{tool}: results not recorded: {type(exc).__name__}"[:500],
                )
        log.info("repository.code_scanned", asset=asset_id, tool=tool, status=status,
                 **counts)
    _scan_startup_hooks(asset_id, checkout, observed=observed, claim=claim)
    content_scans.scan_yara(asset_id, checkout, stats=dict(observed), claim=claim)
    _scan_ai_assets(asset_id, checkout, commit=commit, claim=claim)


def _scan_ai_assets(asset_id: str, checkout: str, *, commit: str, claim: Claim) -> None:
    try:
        ai_assets.scan_checkout(
            asset_id, pathlib.Path(get_settings().work_dir) / checkout, commit=commit,
            claim=claim,
        )
    except ClaimLost:
        raise
    except Exception as exc:  # noqa: BLE001
        log.warning("repository.ai_assets_failed", asset=asset_id, error=type(exc).__name__)


def _scan_startup_hooks(
    asset_id: str, checkout: str, *, observed: dict[str, str], claim: Claim
) -> None:
    stats: dict[str, Any] = dict(observed)
    observations = None
    error = None
    try:
        found = startup_hooks.scan_tree(pathlib.Path(get_settings().work_dir) / checkout)
        observations = found.observations
        stats.update(
            pth_files=found.files,
            allowlisted=found.allowlisted[:20],
            unread=found.unread[:20],
            truncated=found.truncated,
        )
        if found.unread or found.truncated:
            status = "partial"
            error = f"{len(found.unread)} .pth file(s) not read" + (
                "; file limit reached" if found.truncated else ""
            )
        else:
            status = "succeeded"
    except Exception as exc:  # noqa: BLE001
        status, error = "failed", f"{startup_hooks.TOOL}: {type(exc).__name__}: {exc}"[:500]
        observations = None
    with session_scope() as session:
        claim.lock(session)
        asset = session.get(Asset, asset_id)
        if asset is None:
            return
        counts = record_code_scan(
            session, asset=asset, kind=startup_hooks.KIND, tool=startup_hooks.TOOL,
            tool_version=startup_hooks.TOOL_VERSION, status=status,
            observations=observations, error=error, stats=stats,
        )
        publish(session, topic="assets", subject_id=str(asset_id))
    log.info("repository.code_scanned", asset=asset_id, tool=startup_hooks.TOOL,
             status=status, **counts)


WORKFLOW_BASELINE = "workflow_files"


def _scan_supply_chain(
    asset_id: str, checkout: str, *, url: str, ref: str | None, commit: str,
    claim: Claim = UNCLAIMED,
) -> None:
    root = pathlib.Path(get_settings().work_dir) / checkout
    with session_scope() as session:
        asset = session.get(Asset, asset_id)
        if asset is None:
            return
        baseline = (asset.attributes or {}).get(WORKFLOW_BASELINE)
    baseline = baseline if isinstance(baseline, dict) else None
    if baseline is not None and baseline.get("ref") != ref:
        baseline = None

    observations: list = []
    problems: list[str] = []
    stats: dict[str, Any] = {"commit": commit[:12]}
    snapshot = None
    try:
        snapshot = wfx.workflow_snapshot(root)
        observations += wfx.workflow_names(snapshot.files, commit=commit)
        if baseline is not None:
            observations += wfx.workflow_changes(
                snapshot.files,
                baseline.get("files") or {},
                commit=commit,
                previous_commit=baseline.get("commit"),
            )
        stats.update(
            workflows=len(snapshot.files),
            workflow_baseline="compared" if baseline is not None else "recorded",
            workflows_unread=snapshot.unread[:20],
        )
        if not snapshot.complete:
            problems.append(
                f"{len(snapshot.unread)} workflow file(s) not read"
                + ("; workflow limit reached" if snapshot.truncated else "")
            )
        observations += wfx.probe_file(root, commit=commit)
    except Exception as exc:  # noqa: BLE001
        snapshot = None
        problems.append(f"workflows: {type(exc).__name__}: {exc}"[:300])

    try:
        heads = wfx.parse_heads(remote_heads(url))
        observations += wfx.branches(heads)
        stats.update(branches=len(heads.branches), branches_truncated=heads.truncated)
        if not heads.complete:
            problems.append(
                f"{heads.malformed} malformed branch line(s)"
                + ("; branch limit reached" if heads.truncated else "")
            )
    except (CheckoutError, SandboxError) as exc:
        problems.append(f"branches not listed: {exc}"[:300])

    status = "succeeded" if not problems else "partial"
    with session_scope() as session:
        claim.lock(session)
        asset = session.get(Asset, asset_id)
        if asset is None:
            return
        counts = record_code_scan(
            session, asset=asset, kind=wfx.KIND, tool=wfx.TOOL,
            tool_version=wfx.TOOL_VERSION, status=status, observations=observations,
            error="; ".join(problems)[:500] or None, stats=stats,
        )
        if snapshot is not None and snapshot.complete:
            asset.attributes = {
                **asset.attributes,
                WORKFLOW_BASELINE: {"ref": ref, "commit": commit, "files": snapshot.files},
            }
        publish(session, topic="assets", subject_id=str(asset_id))
    log.info("repository.code_scanned", asset=asset_id, tool=wfx.TOOL, status=status, **counts)
    _scan_forge(asset_id, url, claim=claim)


def _scan_forge(asset_id: str, url: str, *, claim: Claim) -> None:
    repo = repository_on_forge(url)
    if repo is None:
        log.info("repository.forge_checks_skipped", asset=asset_id, reason="not a configured forge")
        return
    reader = forge_reader_from_settings()
    if reader is None:
        log.info("repository.forge_checks_skipped", asset=asset_id, reason="no forge read token")
        return
    try:
        result = supply_forge.check(reader, repo)
    except Exception as exc:  # noqa: BLE001
        result = supply_forge.ForgeCheck(problems=[f"forge: {type(exc).__name__}: {exc}"[:300]])
    status = "succeeded" if result.complete else "partial"
    with session_scope() as session:
        claim.lock(session)
        asset = session.get(Asset, asset_id)
        if asset is None:
            return
        counts = record_code_scan(
            session, asset=asset, kind=wfx.KIND, tool=supply_forge.TOOL,
            tool_version=supply_forge.TOOL_VERSION, status=status,
            observations=result.observations, error="; ".join(result.problems)[:500] or None,
            stats={"repository": repo, **result.stats},
        )
        publish(session, topic="assets", subject_id=str(asset_id))
    log.info("repository.code_scanned", asset=asset_id, tool=supply_forge.TOOL, status=status,
             **counts)


def _gap_summary(warnings: list[str], *, gap_count: int) -> str | None:
    if not warnings:
        return None
    unresolved = len(warnings) - gap_count
    parts = []
    if gap_count:
        parts.append(f"{gap_count} declared ecosystem(s) produced no components")
    if unresolved > 0:
        parts.append(f"{unresolved} component(s) could not be fully resolved")
    return "; ".join(parts)


def _record_failure(
    asset_id: str,
    claim: Claim,
    tool_version: str | None,
    error: str,
    *,
    status: str,
    detail: str | None = None,
) -> None:
    with session_scope() as session:
        claim.lock(session)
        asset = session.get(Asset, asset_id)
        run = start_scan(
            session, asset=asset, kind="repository", tool="syft", tool_version=tool_version
        )
        finish_scan(
            session, run, status=status, error=error, stats={"detail": detail} if detail else {}
        )
        record(
            session,
            actor="system:worker",
            action="REPOSITORY_SCAN_FAILED",
            subject=f"asset:{asset_id}",
            detail={"error": error[:500], "status": status},
        )
    log.warning("repository.scan_failed", asset=asset_id, error=error, status=status)
