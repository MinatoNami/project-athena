from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import structlog

from athena.audit import record
from athena.cloud.ingest import identity_problem, ingest
from athena.db.base import session_scope
from athena.db.models import CloudAccount
from athena.inventory.service import finish_scan, start_scan
from athena.queue import Claim, publish, stop_when_claim_lost
from athena.queue.registry import handler
from athena.scanners import prowler
from athena.scanners.sandbox import SandboxError

log = structlog.get_logger(__name__)

SCAN_CLOUD = "scan.cloud"
TOOL = "prowler"
SCAN_KIND = "cloud"


@handler(SCAN_CLOUD)
@stop_when_claim_lost
def scan_cloud(payload: dict[str, Any]) -> dict[str, Any]:
    account_id = payload["cloud_account_id"]
    claim = Claim.of(payload)
    with session_scope() as session:
        account = session.get(CloudAccount, account_id)
        if account is None:
            raise LookupError(f"No such cloud account {account_id}")
        if not account.enabled:
            return {"status": "skipped", "reason": "cloud account is disabled"}
        provider, account_ref, regions, profile = (
            account.provider,
            account.account_ref,
            list(account.regions),
            account.credential_profile,
        )

    try:
        run = prowler.scan(
            provider=provider, account_ref=account_ref, regions=regions, profile=profile
        )
    except SandboxError as exc:
        error = str(exc)
        _finish(account_id, claim, status="failed", error=error[:500], version=None)
        return {"status": "failed", "reason": error[:200]}

    if run.records is None:
        status = "timeout" if run.result.timed_out else "failed"
        _finish(account_id, claim, status=status, error=run.problem, version=None)
        return {"status": status, "reason": run.problem}

    with session_scope() as session:
        mismatch = identity_problem(session.get(CloudAccount, account_id), run.records)
    if mismatch:
        _finish(account_id, claim, status="failed", error=mismatch, version=run.version)
        return {"status": "failed", "reason": mismatch}

    status = "succeeded" if run.complete else "partial"
    with session_scope() as session:
        claim.lock(session)
        account = session.get(CloudAccount, account_id)
        scan = start_scan(session, asset=None, kind=SCAN_KIND, tool=TOOL, tool_version=run.version)
        outcome = ingest(
            session, account, run.records, complete=run.complete, scan_run_id=str(scan.id)
        )
        stats = {
            **outcome.stats(),
            "cloud_account_id": str(account.id),
            "sandbox_run": str(run.result.egress_run) if run.result.egress_run else None,
        }
        finish_scan(session, scan, status=status, stats=stats, error=run.problem)
        _stamp(session, account, scan.id, status)
        record(
            session,
            actor="system:worker",
            action="CLOUD_SCANNED",
            subject=f"cloud_account:{account.id}",
            detail={
                "status": status,
                "scan_run_id": str(scan.id),
                "created": outcome.created,
                "resolved": outcome.resolved,
                "unverified": outcome.unverified,
                "priority": outcome.priority,
            },
        )
    log.info("cloud.scanned", account=str(account_id), status=status)
    return {"status": status, **outcome.stats()}


def _stamp(session, account: CloudAccount, scan_id, status: str) -> None:
    account.last_scan_at = datetime.now(UTC)
    account.last_scan_status = status
    account.last_scan_run_id = scan_id
    publish(session, topic="cloud", subject_id=str(account.id))


def _finish(
    account_id: str,
    claim: Claim,
    *,
    status: str,
    error: str | None,
    version: str | None,
) -> None:
    with session_scope() as session:
        claim.lock(session)
        account = session.get(CloudAccount, account_id)
        scan = start_scan(session, asset=None, kind=SCAN_KIND, tool=TOOL, tool_version=version)
        finish_scan(
            session,
            scan,
            status=status,
            stats={"cloud_account_id": str(account_id)},
            error=error,
        )
        if account is not None:
            _stamp(session, account, scan.id, status)
        record(
            session,
            actor="system:worker",
            action="CLOUD_SCAN_FAILED",
            subject=f"cloud_account:{account_id}",
            detail={"status": status, "scan_run_id": str(scan.id), "error": (error or "")[:300]},
        )
    log.warning("cloud.scan_failed", account=str(account_id), error=error)
