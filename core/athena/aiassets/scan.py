from __future__ import annotations

import pathlib
from typing import Any

import structlog

from athena.aiassets.discover import Discovery, discover
from athena.aiassets.service import ScannerReport, record_repository_scan
from athena.db.base import session_scope
from athena.db.models import Asset
from athena.queue import UNCLAIMED, Claim, publish
from athena.scanners import mcp_scanner
from athena.scanners.sandbox import SandboxError

log = structlog.get_logger(__name__)


def run_scanner(discovery: Discovery) -> ScannerReport:
    try:
        reference = mcp_scanner.image()
    except mcp_scanner.ScannerNotConfigured as exc:
        if not any(e.scan_text for e in discovery.entries):
            return ScannerReport(status=None)
        return ScannerReport(status="failed", error=str(exc))
    version = mcp_scanner.version_of(reference)
    try:
        result, refs = mcp_scanner.scan(discovery.entries)
        if result is None:
            return ScannerReport(status=None, tool_version=version)
        if not result.ok:
            return ScannerReport(
                status="timeout" if result.timed_out else "failed",
                tool_version=version,
                error=f"{mcp_scanner.TOOL} failed: {result.diagnosis}: "
                f"{result.stderr.strip()[-300:]}"[:500],
            )
        outcome = mcp_scanner.parse(result.stdout, refs)
    except (SandboxError, ValueError, OSError) as exc:
        return ScannerReport(
            status="failed", tool_version=version, error=f"{mcp_scanner.TOOL}: {exc}"[:500]
        )
    incomplete = list(outcome.incomplete)
    truncated = [e.config_path for e in discovery.entries if e.detail.get("scan_truncated")]
    if truncated:
        incomplete.append(f"instruction text beyond the scan limit not scanned: {truncated[0]}")
    return ScannerReport(
        status="succeeded" if not incomplete and outcome.complete else "partial",
        tool_version=version,
        hits=outcome.hits,
        scanned=outcome.scanned,
        error="; ".join(incomplete[:5])[:500] if incomplete else None,
    )


def scan_checkout(
    asset_id: str, root: pathlib.Path, *, commit: str | None, claim: Claim = UNCLAIMED
) -> dict[str, Any]:
    discovery = discover(root)
    scanner = run_scanner(discovery)
    with session_scope() as session:
        claim.lock(session)
        asset = session.get(Asset, asset_id)
        if asset is None:
            return {"status": "skipped", "reason": "asset removed"}
        summary = record_repository_scan(
            session, asset=asset, discovery=discovery, scanner=scanner, commit=commit
        )
        publish(session, topic="assets", subject_id=str(asset_id))
    log.info("repository.ai_assets", asset=asset_id, **summary)
    return summary
