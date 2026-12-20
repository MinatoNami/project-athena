from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

import structlog

from athena.audit import record
from athena.config import get_settings
from athena.correlation import correlate_advisory, correlate_asset
from athena.correlation.engine import stale_findings
from athena.db.base import session_scope
from athena.db.models import Asset, IntelSource, Vulnerability
from athena.intel import csaf, feeds
from athena.intel.ingest import (
    apply_epss,
    apply_kev,
    record_source_result,
    upsert_advisory,
)
from athena.intel.osv import parse_many
from athena.investigation.compromise import (
    enqueue_automated_assessments,
    open_compromise_assessments,
)
from athena.queue import enqueue, publish
from athena.queue.registry import handler

log = structlog.get_logger(__name__)

BATCH = 500


@handler("intel.poll.osv")
def poll_osv(payload: dict[str, Any]) -> dict[str, Any]:
    ecosystem = payload.get("ecosystem") or "PyPI"
    limit = payload.get("limit")

    counts = {"new": 0, "revised": 0, "unchanged": 0}
    changed: list[str] = []
    records = skipped = 0
    batch: list = []

    def flush(pending: list) -> None:
        if not pending:
            return
        with session_scope() as session:
            for advisory in pending:
                outcome = upsert_advisory(session, advisory)
                counts[outcome] += 1
                if outcome in ("new", "revised"):
                    changed.append(advisory.id)
        pending.clear()

    try:
        for record_ in feeds.fetch_osv_ecosystem(ecosystem, limit=limit):
            records += 1
            parsed, skipped_here = parse_many([record_])
            skipped += skipped_here
            batch.extend(parsed)
            if len(batch) >= BATCH:
                flush(batch)
                log.info("intel.progress", ecosystem=ecosystem, records=records, **counts)
        flush(batch)
    except feeds.FeedError as exc:
        flush(batch)
        with session_scope() as session:
            record_source_result(
                session, name=f"osv:{ecosystem}".lower(), succeeded=False, error=str(exc)
            )
        log.warning("intel.fetch_failed", source="osv", ecosystem=ecosystem, error=str(exc))
        return {"status": "failed", "ecosystem": ecosystem, "error": str(exc), **counts}

    with session_scope() as session:
        record_source_result(
            session,
            name=f"osv:{ecosystem}".lower(),
            succeeded=True,
            advisories=counts["new"],
        )
        for advisory_id in changed[:5000]:
            enqueue(
                session,
                kind="correlate.advisory",
                key=advisory_id,
                payload={"vulnerability_id": advisory_id},
                priority=4,
            )

    log.info(
        "intel.ingested", source="osv", ecosystem=ecosystem,
        records=records, skipped=skipped, **counts,
    )
    return {"status": "ok", "ecosystem": ecosystem, "skipped": skipped, **counts}


@handler("intel.poll.csaf")
def poll_csaf(payload: dict[str, Any]) -> dict[str, Any]:
    settings = get_settings()
    provider = str(payload.get("provider") or "").strip()
    if provider not in settings.csaf_provider_list:
        log.warning("intel.csaf_refused", provider=provider)
        return {"status": "refused", "provider": provider, "reason": "not a configured provider"}
    limit = int(payload.get("limit") or settings.csaf_documents_per_poll)
    name = f"csaf:{csaf.provider_key(provider)}"

    with session_scope() as session:
        source = session.get(IntelSource, name)
        cursor = source.cursor if source else None

    counts = {"new": 0, "revised": 0, "unchanged": 0}
    changed: list[str] = []
    skipped: list[str] = []
    documents = 0
    error: str | None = None
    try:
        with feeds.http_client(timeout=60.0) as client:
            _, metadata = feeds.discover_csaf_provider(client, provider)
            index = feeds.csaf_document_index(client, metadata)
            pending = [e for e in index if csaf.after_cursor(e, cursor)][:limit]
            for entry in pending:
                document = feeds.fetch_csaf_document(client, entry.url)
                try:
                    with session_scope() as session:
                        outcomes = csaf.ingest_document(session, document)
                except csaf.CsafError as exc:
                    skipped.append(f"{entry.url}: {exc}")
                    outcomes = {}
                for vulnerability_id, outcome in outcomes.items():
                    counts[outcome] += 1
                    if outcome in ("new", "revised"):
                        changed.append(vulnerability_id)
                documents += 1
                cursor = entry.cursor
    except feeds.FeedError as exc:
        error = str(exc)

    with session_scope() as session:
        record_source_result(
            session, name=name, succeeded=error is None, advisories=counts["new"],
            cursor=cursor, error=error,
        )
        source = session.get(IntelSource, name)
        if error is not None:
            source.cursor = cursor
        elif skipped:
            source.last_error = (
                f"{len(skipped)} document(s) could not be read: {skipped[0]}"
            )[:2000]
        for advisory_id in dict.fromkeys(changed[:5000]):
            enqueue(
                session,
                kind="correlate.advisory",
                key=advisory_id,
                payload={"vulnerability_id": advisory_id},
                priority=4,
            )

    log.info(
        "intel.ingested", source="csaf", provider=provider, documents=documents,
        skipped=len(skipped), error=error, **counts,
    )
    return {
        "status": "failed" if error else "ok", "provider": provider, "documents": documents,
        "skipped": len(skipped), **({"error": error} if error else {}), **counts,
    }


KEV_ASSESSMENT_BATCH = 200


@handler("intel.poll.kev")
def poll_kev(payload: dict[str, Any]) -> dict[str, Any]:
    try:
        entries = feeds.fetch_kev()
    except feeds.FeedError as exc:
        with session_scope() as session:
            record_source_result(session, name="kev", succeeded=False, error=str(exc))
        return {"status": "failed", "error": str(exc)}

    with session_scope() as session:
        marked = apply_kev(session, entries)
        record_source_result(session, name="kev", succeeded=True, advisories=len(entries))
        automated = enqueue_automated_assessments(session, limit=KEV_ASSESSMENT_BATCH)
    log.info("intel.kev", entries=len(entries), newly_marked=marked,
             compromise_assessments_queued=automated)
    return {
        "status": "ok", "entries": len(entries), "newly_marked": marked,
        "automated_compromise_assessments": automated,
    }


@handler("intel.poll.epss")
def poll_epss(payload: dict[str, Any]) -> dict[str, Any]:
    try:
        scores, meta = feeds.fetch_epss()
    except feeds.FeedError as exc:
        with session_scope() as session:
            record_source_result(session, name="epss", succeeded=False, error=str(exc))
        return {"status": "failed", "error": str(exc)}

    updated = 0
    entries = list(scores.items())
    for start in range(0, len(entries), 5000):
        with session_scope() as session:
            updated += apply_epss(session, dict(entries[start : start + 5000]))

    model = meta.get("model_version")
    with session_scope() as session:
        record_source_result(
            session, name="epss", succeeded=True, advisories=len(scores),
            cursor=f"{model or 'unknown'}@{meta.get('score_date', '')}",
        )
    log.info("intel.epss", scored=len(scores), matched=updated, model=model)
    return {"status": "ok", "scored": len(scores), "matched": updated, "model": model}


VULNRICHMENT_RECHECK_DAYS = 7
VULNRICHMENT_BATCH = 200


def vulnrichment_due(session: Any, *, limit: int) -> list[str]:
    from datetime import timedelta

    from sqlalchemy import or_, select

    from athena.intel.enrichment import eligible

    cutoff = datetime.now(UTC) - timedelta(days=VULNRICHMENT_RECHECK_DAYS)
    return list(
        session.execute(
            select(Vulnerability.id)
            .where(
                *eligible(),
                or_(
                    Vulnerability.ssvc_checked_at.is_(None),
                    Vulnerability.ssvc_checked_at < cutoff,
                ),
            )
            .order_by(
                Vulnerability.ssvc_checked_at.asc().nulls_first(),
                Vulnerability.kev.desc(),
                Vulnerability.id,
            )
            .limit(limit)
        ).scalars()
    )


@handler("intel.enrich.vulnrichment")
def enrich_vulnrichment(payload: dict[str, Any]) -> dict[str, Any]:
    batch = int(payload.get("limit") or VULNRICHMENT_BATCH)
    with session_scope() as session:
        ids = vulnrichment_due(session, limit=batch)

    found = absent = failed = moved = 0
    errors: list[str] = []
    with feeds.http_client(timeout=30.0) as client:
        for cve in ids:
            try:
                record = feeds.fetch_vulnrichment(client, cve)
            except feeds.FeedError as exc:
                failed += 1
                errors.append(str(exc))
                continue
            assessment = feeds.parse_vulnrichment(record) if record else None
            with session_scope() as session:
                vulnerability = session.get(Vulnerability, cve)
                if vulnerability is None:
                    continue
                exploited = (assessment or {}).get("exploitation") in ("poc", "active")
                if assessment is not None and vulnerability.exploit_public != exploited:
                    vulnerability.exploit_public = exploited
                    moved += 1
                vulnerability.ssvc_cisa = assessment
                vulnerability.ssvc_checked_at = datetime.now(UTC)
            if assessment:
                found += 1
            else:
                absent += 1

    with session_scope() as session:
        succeeded = not ids or failed < len(ids)
        record_source_result(
            session, name="vulnrichment", succeeded=succeeded, advisories=found,
            error="; ".join(errors[:3]) if errors else None,
        )
        if succeeded and errors:
            source = session.get(IntelSource, "vulnrichment")
            source.last_error = f"{failed} of {len(ids)} lookups failed: {errors[0]}"[:2000]
        if moved:
            enqueue(
                session, kind="rescore.findings",
                key=f"vulnrichment:{datetime.now(UTC):%Y%m%d%H}", payload={}, priority=6,
            )
    log.info("intel.vulnrichment", checked=len(ids), found=found, absent=absent,
             failed=failed, exploit_signal_changed=moved)
    return {"checked": len(ids), "found": found, "absent": absent, "failed": failed,
            "exploit_signal_changed": moved}


@handler("correlate.advisory")
def correlate_one_advisory(payload: dict[str, Any]) -> dict[str, Any]:
    vulnerability_id = payload["vulnerability_id"]
    with session_scope() as session:
        result = correlate_advisory(session, vulnerability_id)
        assessments = open_compromise_assessments(session, vulnerability_id=vulnerability_id)
        if assessments:
            result["compromise_assessments"] = assessments
        automated = enqueue_automated_assessments(session, vulnerability_id=vulnerability_id)
        if automated:
            result["automated_compromise_assessments"] = automated
        if result.get("created"):
            record(
                session,
                actor="system:worker",
                action="FINDINGS_CREATED",
                subject=f"advisory:{vulnerability_id}",
                detail=result,
            )
        if changed_findings(result):
            publish(session, topic="findings", subject_id=vulnerability_id)
    return result


FINDING_CHANGES = ("created", "reopened", "unmatched", "undecided", "decided")


def changed_findings(result: dict[str, Any]) -> bool:
    return any(result.get(change) for change in FINDING_CHANGES)


@handler("correlate.asset")
def correlate_one_asset(payload: dict[str, Any]) -> dict[str, Any]:
    asset_id = payload["asset_id"]
    with session_scope() as session:
        asset = session.get(Asset, asset_id)
        if asset is None:
            return {"status": "unknown_asset"}
        result = correlate_asset(session, asset)
        assessments = open_compromise_assessments(session, asset_id=asset.id)
        if assessments:
            result["compromise_assessments"] = assessments
        automated = enqueue_automated_assessments(session, asset_id=asset.id)
        if automated:
            result["automated_compromise_assessments"] = automated
        if result.get("created"):
            record(
                session,
                actor="system:worker",
                action="FINDINGS_CREATED",
                subject=f"asset:{asset_id}",
                detail=result,
            )
        if changed_findings(result):
            publish(session, topic="findings", subject_id=str(asset_id))
    return result


@handler("correlate.stale")
def correlate_stale(payload: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as session:
        advisory_ids = stale_findings(session)
        for advisory_id in advisory_ids:
            enqueue(
                session,
                kind="correlate.advisory",
                key=f"{advisory_id}:restale",
                payload={"vulnerability_id": advisory_id},
                priority=4,
            )
    return {"status": "ok", "requeued": len(advisory_ids)}


INDICATOR_PAGE = 500
MISP_INITIAL_LOOKBACK_DAYS = 90
STIX_MAX_BYTES = 64 << 20


def _indicator_refused(source: str, reason: str) -> dict[str, Any]:
    log.warning("intel.indicators_refused", source=source, reason=reason)
    return {"status": "refused", "source": source, "reason": reason}


def _sync_records(records: list[Any], counts: Counter[str], summary: Any) -> None:
    from athena.intel.indicators import sync_record

    with session_scope() as session:
        for item in records:
            summary.add(item)
            if item.rejected:
                counts.update(
                    sync_record(
                        session, item.source, item.source_ref, [],
                        withdrawn_reason=f"no longer a supported indicator ({item.rejected})",
                    )
                )
                continue
            counts.update(
                sync_record(
                    session, item.source, item.source_ref, item.indicators,
                    withdrawn_reason=item.withdrawn_reason,
                )
            )


def _finish_indicator_poll(
    name: str,
    *,
    counts: Counter[str],
    summary: Any,
    error: str | None,
    cursor: str | None,
    partial: bool = False,
) -> dict[str, Any]:
    with session_scope() as session:
        record_source_result(
            session, name=name, succeeded=error is None, advisories=counts["new"],
            cursor=cursor, error=error,
        )
        if error is None and (summary.rejected or partial):
            source = session.get(IntelSource, name)
            notes = []
            if partial:
                notes.append("stopped at the per-poll limit; the rest follows next poll")
            if summary.rejected:
                rejected = sorted(summary.rejected.items())
                notes.append("rejected: " + ", ".join(f"{k}={v}" for k, v in rejected))
            source.last_error = "; ".join(notes)[:2000]
    out = {
        "status": "failed" if error else ("partial" if partial else "ok"),
        "source": name,
        **dict(counts),
        "rejected": dict(summary.rejected),
        "unknown_attack_ids": dict(summary.unknown_attack_ids),
    }
    if error:
        out["error"] = error
    log.info("intel.indicators", **{k: v for k, v in out.items() if k != "status"},
             outcome=out["status"])
    return out


@handler("intel.poll.misp")
def poll_misp(payload: dict[str, Any]) -> dict[str, Any]:
    from datetime import timedelta

    from athena.intel.indicator_sources import MISP, ParseSummary, parse_misp_attribute

    settings = get_settings()
    if not settings.misp_url or not settings.misp_api_key:
        return _indicator_refused(MISP, "MISP is not configured")
    if not settings.misp_url.lower().startswith("https://"):
        return _indicator_refused(MISP, "the MISP URL must use https")
    budget = int(payload.get("limit") or settings.misp_attributes_per_poll)

    with session_scope() as session:
        source = session.get(IntelSource, MISP)
        cursor = source.cursor if source else None
    initial = datetime.now(UTC) - timedelta(days=MISP_INITIAL_LOOKBACK_DAYS)
    since = int(cursor) if cursor and cursor.isdigit() else int(initial.timestamp())

    counts: Counter[str] = Counter()
    summary = ParseSummary()
    newest = since
    seen = 0
    error: str | None = None
    drained = False
    try:
        with feeds.http_client(timeout=60.0) as client:
            feeds.misp_version(client, settings.misp_url, settings.misp_api_key)
            page = 1
            while seen < budget:
                attributes = feeds.fetch_misp_attributes(
                    client, settings.misp_url, settings.misp_api_key,
                    since=since, page=page, limit=INDICATOR_PAGE,
                )
                records = [parse_misp_attribute(a) for a in attributes]
                _sync_records(records, counts, summary)
                seen += len(attributes)
                for item in records:
                    if item.asserted_at:
                        newest = max(newest, int(item.asserted_at.timestamp()))
                if len(attributes) < INDICATOR_PAGE:
                    drained = True
                    break
                page += 1
    except feeds.FeedError as exc:
        error = str(exc)

    return _finish_indicator_poll(
        MISP, counts=counts, summary=summary, error=error,
        cursor=str(newest) if drained and error is None else None,
        partial=error is None and not drained,
    )


@handler("intel.poll.opencti")
def poll_opencti(payload: dict[str, Any]) -> dict[str, Any]:
    from athena.intel.indicator_sources import OPENCTI, ParseSummary, parse_opencti_node

    settings = get_settings()
    if not settings.opencti_url or not settings.opencti_token:
        return _indicator_refused(OPENCTI, "OpenCTI is not configured")
    if not settings.opencti_url.lower().startswith("https://"):
        return _indicator_refused(OPENCTI, "the OpenCTI URL must use https")
    budget = int(payload.get("limit") or settings.opencti_indicators_per_poll)

    with session_scope() as session:
        source = session.get(IntelSource, OPENCTI)
        since = source.cursor if source else None

    counts: Counter[str] = Counter()
    summary = ParseSummary()
    newest = since
    seen = 0
    error: str | None = None
    has_next = False
    try:
        with feeds.http_client(timeout=60.0) as client:
            after = None
            while True:
                nodes, after, has_next = feeds.fetch_opencti_indicators(
                    client, settings.opencti_url, settings.opencti_token,
                    since=since, after=after, first=min(INDICATOR_PAGE, budget - seen),
                )
                records = [parse_opencti_node(n) for n in nodes]
                _sync_records(records, counts, summary)
                seen += len(nodes)
                for node in nodes:
                    stamp = node.get("updated_at")
                    if isinstance(stamp, str) and (newest is None or stamp > newest):
                        newest = stamp
                if not has_next or seen >= budget or not nodes:
                    break
    except feeds.FeedError as exc:
        error = str(exc)

    return _finish_indicator_poll(
        OPENCTI, counts=counts, summary=summary, error=error,
        cursor=newest if error is None else None,
        partial=error is None and has_next,
    )


@handler("intel.import.cisa_stix")
def import_cisa_stix(payload: dict[str, Any]) -> dict[str, Any]:
    import hashlib
    import json
    from pathlib import Path

    from athena.intel.indicator_sources import IndicatorRecord, ParseSummary
    from athena.intel.stix import StixPatternError, parse_bundle

    name = "cisa_stix"
    settings = get_settings()
    if not settings.stix_import_dir:
        return _indicator_refused(name, "no STIX import directory is configured")
    root = Path(settings.stix_import_dir).resolve()
    requested = str(payload.get("file") or "")
    target = (root / requested).resolve()
    if not requested or not target.is_relative_to(root) or not target.is_file():
        return _indicator_refused(name, "the file is not in the STIX import directory")
    if target.stat().st_size > STIX_MAX_BYTES:
        return _indicator_refused(name, f"the file is larger than {STIX_MAX_BYTES} bytes")

    raw = target.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    counts: Counter[str] = Counter()
    summary = ParseSummary()
    try:
        bundle = parse_bundle(json.loads(raw), source=name)
    except (ValueError, StixPatternError) as exc:
        return _finish_indicator_poll(
            name, counts=counts, summary=summary, error=f"{target.name}: {exc}"[:500],
            cursor=None,
        )
    summary.rejected.update(bundle.rejected)
    summary.unknown_attack_ids.update(bundle.unknown_attack_ids)
    records = [
        IndicatorRecord(
            source=name, source_ref=ref, indicators=items,
            withdrawn_reason=bundle.withdrawn.get(ref),
        )
        for ref, items in bundle.records.items()
    ]
    for start in range(0, len(records), INDICATOR_PAGE):
        _sync_records(records[start : start + INDICATOR_PAGE], counts, ParseSummary())
    result = _finish_indicator_poll(
        name, counts=counts, summary=summary, error=None, cursor=f"{target.name}@{digest[:16]}",
    )
    with session_scope() as session:
        record(
            session, actor="system:worker", action="INDICATORS_IMPORTED",
            subject=f"stix:{target.name}",
            detail={"sha256": digest, **{k: v for k, v in result.items() if k != "source"}},
        )
    return result
