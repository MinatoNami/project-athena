from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import structlog

from athena.audit import record
from athena.config import get_settings
from athena.correlation import correlate_advisory, correlate_asset
from athena.correlation.engine import stale_findings
from athena.db.base import session_scope
from athena.db.models import Asset, IntelSource, Vulnerability
from athena.findings.malicious import changed, sync_malicious_packages
from athena.intel import csaf, csaf_integrity, csaf_ledger, eol, feeds, nvd
from athena.intel.ingest import (
    apply_epss,
    apply_kev,
    record_source_result,
    upsert_advisory,
)
from athena.intel.osv import parse_many
from athena.investigation.compromise import open_compromise_assessments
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


# Each request without an answer can take a minute, so a run of them ends a CSAF poll.
CSAF_MAX_NO_ANSWER = 5


@handler("intel.poll.csaf")
def poll_csaf(payload: dict[str, Any]) -> dict[str, Any]:
    settings = get_settings()
    provider = str(payload.get("provider") or "").strip()
    if provider not in settings.csaf_provider_list:
        log.warning("intel.csaf_refused", provider=provider)
        return {"status": "refused", "provider": provider, "reason": "not a configured provider"}
    limit = int(payload.get("limit") or settings.csaf_documents_per_poll)
    require_signature = settings.csaf_requires_signature(provider)
    name = f"csaf:{csaf.provider_key(provider)}"

    with session_scope() as session:
        source = session.get(IntelSource, name)
        cursor = source.cursor if source else None

    counts = {"new": 0, "revised": 0, "unchanged": 0}
    integrity_counts: dict[str, int] = {}
    changed: list[str] = []
    skipped: list[str] = []
    rejected: list[str] = []
    retracted: list[str] = []
    documents = 0
    error: str | None = None
    start_cursor = cursor
    listing_complete = False

    def tally(outcomes: dict[str, str]) -> None:
        for vulnerability_id, outcome in outcomes.items():
            counts[outcome] += 1
            if outcome in ("new", "revised"):
                changed.append(vulnerability_id)

    try:
        with feeds.http_client(timeout=60.0) as client:
            _, metadata = feeds.discover_csaf_provider(client, provider)
            index, listing_complete = feeds.csaf_document_listing(client, metadata)
            with session_scope() as session:
                csaf_ledger.record_listing(session, name, index, cursor=cursor)
                retraction = (
                    csaf_ledger.retract_missing(session, name, index)
                    if listing_complete
                    else None
                )
            if retraction is not None:
                retracted = retraction.documents
                tally(retraction.outcomes)
            else:
                skipped.append("listing: not read in full, retraction skipped")
            keys = csaf_integrity.ProviderKeys(client, metadata)
            with session_scope() as session:
                fresh, failed = csaf_ledger.backlog(session, name, index)

            def fail(entry: csaf.IndexEntry, integrity: str, reason: str) -> None:
                with session_scope() as session:
                    csaf_ledger.record_failure(
                        session, name, entry, integrity=integrity, reason=reason
                    )

            no_answer = 0
            for entry in csaf_ledger.select_for_poll(fresh, failed, limit):
                outcomes: dict[str, str] = {}
                unanswered = False
                try:
                    raw = feeds.fetch_csaf_raw(client, entry.url)
                    integrity = csaf_integrity.check(
                        client, entry, raw, keys, require_signature=require_signature
                    )
                    integrity_counts[integrity.status] = (
                        integrity_counts.get(integrity.status, 0) + 1
                    )
                    if integrity.accepted:
                        document = feeds.csaf_json_object(raw, entry.url)
                        with session_scope() as session:
                            record_, outcomes = csaf.ingest(session, document)
                            csaf_ledger.record_read(
                                session, name, entry.url, integrity=integrity.status,
                                detail=integrity.detail, source_record=record_,
                                revision=entry.updated,
                            )
                    else:
                        rejected.append(f"{entry.url}: {integrity.detail}")
                        fail(entry, csaf_ledger.REJECTED, integrity.detail)
                except feeds.RedirectRefused as exc:
                    rejected.append(f"{entry.url}: {exc}")
                    fail(entry, csaf_ledger.REJECTED, str(exc))
                except (
                    csaf.CsafError, feeds.DocumentError, feeds.IntegrityFileUnavailable
                ) as exc:
                    unanswered = getattr(exc, "no_answer", False)
                    skipped.append(f"{entry.url}: {exc}")
                    fail(entry, csaf_ledger.UNREADABLE, str(exc))
                except feeds.FeedError as exc:
                    # The provider is failing, so stop, but try other documents first next time.
                    fail(entry, csaf_ledger.UNREADABLE, str(exc))
                    raise
                tally(outcomes)
                documents += 1
                cursor = csaf.later_cursor(cursor, entry)
                no_answer = no_answer + 1 if unanswered else 0
                if no_answer >= CSAF_MAX_NO_ANSWER:
                    raise feeds.FeedError(
                        f"CSAF provider {provider}: no answer for the integrity files of"
                        f" {no_answer} documents in a row; {skipped[-1]}"
                    )
    except feeds.FeedError as exc:
        error = str(exc)

    # The ledger decides what is read next. The cursor only says how far a fully understood listing
    # was followed, so it does not move past rows that could not be read.
    cursor = cursor if listing_complete else start_cursor
    with session_scope() as session:
        record_source_result(
            session, name=name, succeeded=error is None, advisories=counts["new"],
            cursor=cursor, error=error,
        )
        source = session.get(IntelSource, name)
        if error is not None:
            source.cursor = cursor
        elif rejected:
            source.last_error = (
                f"{len(rejected)} document(s) failed integrity checks: {rejected[0]}"
            )[:2000]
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
        skipped=len(skipped), rejected=len(rejected), retracted=len(retracted),
        integrity=integrity_counts, error=error, **counts,
    )
    return {
        "status": "failed" if error else "ok", "provider": provider, "documents": documents,
        "skipped": len(skipped), "rejected": len(rejected), "retracted": len(retracted),
        "integrity": integrity_counts, **({"error": error} if error else {}), **counts,
    }


NVD_SOURCE = "nvd"


def nvd_client(client: Any) -> feeds.NvdClient:
    return feeds.NvdClient(client, api_key=get_settings().nvd_api_key)


@handler("intel.poll.nvd")
def poll_nvd(payload: dict[str, Any]) -> dict[str, Any]:
    settings = get_settings()
    if not settings.nvd_enabled:
        return {"status": "disabled"}
    now = datetime.now(UTC)
    with session_scope() as session:
        source = session.get(IntelSource, NVD_SOURCE)
        cursor = nvd.parse_cursor(source.cursor if source else None)
    start = cursor or now - timedelta(days=settings.nvd_backfill_days)
    limit = int(payload.get("windows") or settings.nvd_windows_per_poll)

    counts = {"new": 0, "revised": 0, "unchanged": 0}
    changed: list[str] = []
    skipped = windows = 0
    reached = cursor
    error: str | None = None
    try:
        with feeds.http_client(timeout=60.0) as http:
            client = nvd_client(http)
            for window in nvd.windows(
                start, now, size=timedelta(days=settings.nvd_window_days), limit=limit
            ):
                for page in client.window(window.params(), page_size=nvd.MAX_PAGE):
                    parsed, skipped_here = nvd.parse_page(page)
                    skipped += skipped_here
                    with session_scope() as session:
                        for advisory in parsed:
                            outcome = upsert_advisory(session, advisory)
                            counts[outcome] += 1
                            if outcome in ("new", "revised"):
                                changed.append(advisory.id)
                reached = window.end
                windows += 1
    except feeds.FeedError as exc:
        error = str(exc)

    stamp = nvd.stamp(reached) if reached else None
    with session_scope() as session:
        record_source_result(
            session, name=NVD_SOURCE, succeeded=error is None, advisories=counts["new"],
            cursor=stamp, error=error,
        )
        if error is not None and stamp:
            session.get(IntelSource, NVD_SOURCE).cursor = stamp
        for advisory_id in dict.fromkeys(changed[:5000]):
            enqueue(
                session,
                kind="correlate.advisory",
                key=advisory_id,
                payload={"vulnerability_id": advisory_id},
                priority=4,
            )

    log.info("intel.ingested", source=NVD_SOURCE, windows=windows, skipped=skipped,
             cursor=stamp, error=error, **counts)
    return {
        "status": "failed" if error else "ok", "windows": windows, "skipped": skipped,
        "cursor": stamp, **({"error": error} if error else {}), **counts,
    }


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
    log.info("intel.kev", entries=len(entries), newly_marked=marked)
    return {"status": "ok", "entries": len(entries), "newly_marked": marked}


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


@handler("intel.poll.eol")
def poll_eol(payload: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as session:
        wanted = sorted(
            {
                product
                for asset in eol.targets(session)
                if (product := eol.product_for(eol.os_of(asset)[0])) is not None
            }
        )

    products: dict[str, dict[str, eol.Cycle] | None] = {}
    errors: list[str] = []
    with feeds.http_client(timeout=30.0) as client:
        for product in wanted:
            try:
                products[product] = eol.parse_product(feeds.fetch_eol_product(client, product))
            except (feeds.FeedError, eol.EolError) as exc:
                products[product] = None
                errors.append(f"{product}: {exc}")

    today = datetime.now(UTC).date()
    states: dict[str, int] = {}
    changes = {"created": 0, "regressed": 0, "resolved": 0}
    with session_scope() as session:
        for asset in eol.targets(session):
            distro, release = eol.os_of(asset)
            evaluation = eol.evaluate(distro, release, products, today)
            states[evaluation.state] = states.get(evaluation.state, 0) + 1
            for change, count in eol.apply(session, asset, evaluation, today).items():
                changes[change] += count
        succeeded = not wanted or len(errors) < len(wanted)
        record_source_result(
            session, name=eol.SOURCE, succeeded=succeeded,
            advisories=sum(1 for cycles in products.values() if cycles),
            error="; ".join(errors[:3]) if errors else None,
        )
        if succeeded and errors:
            source = session.get(IntelSource, eol.SOURCE)
            source.last_error = (
                f"{len(errors)} of {len(wanted)} products failed: {errors[0]}"
            )[:2000]
        if any(changes.values()):
            record(
                session,
                actor="system:worker",
                action="EOL_EVALUATED",
                subject=f"intel_source:{eol.SOURCE}",
                detail={"states": states, **changes, "failed_products": len(errors)},
            )
            publish(session, topic="findings", subject_id=eol.SOURCE)

    log.info("intel.eol", products=len(wanted), failed=len(errors), states=states, **changes)
    return {
        "status": "ok" if succeeded else "failed", "products": len(wanted),
        "failed": len(errors), "states": states, **changes,
    }


VULNRICHMENT_RECHECK_DAYS = 7
VULNRICHMENT_BATCH = 200


ADP_RECHECK_DAYS = 7
ADP_BATCH = 200
ADP_SOURCE = "cisa-adp"


def cisa_adp_due(session: Any, *, limit: int) -> list[str]:
    from sqlalchemy import or_, select

    from athena.intel.enrichment import eligible

    cutoff = datetime.now(UTC) - timedelta(days=ADP_RECHECK_DAYS)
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


vulnrichment_due = cisa_adp_due


@handler("intel.enrich.cisa_adp")
def enrich_cisa_adp(payload: dict[str, Any]) -> dict[str, Any]:
    from athena.intel import adp

    batch = int(payload.get("limit") or ADP_BATCH)
    url = get_settings().cve_services_url
    with session_scope() as session:
        ids = cisa_adp_due(session, limit=batch)

    found = absent = failed = moved = 0
    fields: dict[str, int] = {}
    errors: list[str] = []
    with feeds.http_client(timeout=30.0) as client:
        for cve in ids:
            try:
                record_ = feeds.fetch_cve_record(client, cve, url=url)
            except feeds.FeedError as exc:
                failed += 1
                errors.append(str(exc))
                continue
            parsed = adp.parse(record_)
            with session_scope() as session:
                vulnerability = session.get(Vulnerability, cve)
                if vulnerability is None:
                    continue
                changed = adp.apply(vulnerability, parsed)
            for name in changed:
                fields[name] = fields.get(name, 0) + 1
            moved += int(bool(changed))
            if parsed is not None:
                found += 1
            else:
                absent += 1

    with session_scope() as session:
        succeeded = not ids or failed < len(ids)
        record_source_result(
            session, name=ADP_SOURCE, succeeded=succeeded, advisories=found,
            error="; ".join(errors[:3]) if errors else None,
        )
        if succeeded and errors:
            source = session.get(IntelSource, ADP_SOURCE)
            source.last_error = f"{failed} of {len(ids)} lookups failed: {errors[0]}"[:2000]
        if moved:
            enqueue(
                session, kind="rescore.findings",
                key=f"cisa-adp:{datetime.now(UTC):%Y%m%d%H}", payload={}, priority=6,
            )
    log.info("intel.cisa_adp", checked=len(ids), found=found, absent=absent,
             failed=failed, changed=fields)
    return {"checked": len(ids), "found": found, "absent": absent, "failed": failed,
            "exploit_signal_changed": fields.get("exploit_public", 0), "changed": fields}


@handler("intel.enrich.vulnrichment")
def enrich_vulnrichment(payload: dict[str, Any]) -> dict[str, Any]:
    return enrich_cisa_adp(payload)


ALIAS_RECHECK_DAYS = 7
ALIAS_BATCH = 100


def aliases_due(session: Any, *, limit: int) -> list[str]:
    from sqlalchemy import or_, select

    from athena.intel.enrichment import eligible

    cutoff = datetime.now(UTC) - timedelta(days=ALIAS_RECHECK_DAYS)
    return list(
        session.execute(
            select(Vulnerability.id)
            .where(
                *eligible(),
                or_(
                    Vulnerability.aliases_checked_at.is_(None),
                    Vulnerability.aliases_checked_at < cutoff,
                ),
            )
            .order_by(Vulnerability.aliases_checked_at.asc().nulls_first(), Vulnerability.id)
            .limit(limit)
        ).scalars()
    )


@handler("intel.enrich.aliases")
def enrich_aliases(payload: dict[str, Any]) -> dict[str, Any]:
    from athena.intel import aliases

    settings = get_settings()
    if not settings.vulnerability_lookup_url.strip():
        return {"status": "disabled"}
    batch = int(payload.get("limit") or ALIAS_BATCH)
    with session_scope() as session:
        ids = aliases_due(session, limit=batch)

    found = added = removed = failed = 0
    errors: list[str] = []
    try:
        with feeds.http_client(timeout=30.0) as http:
            client = aliases.VulnerabilityLookup(
                http, settings.vulnerability_lookup_url,
                api_key=settings.vulnerability_lookup_api_key,
            )
            for cve in ids:
                try:
                    result = client.aliases(cve)
                except feeds.FeedError as exc:
                    failed += 1
                    errors.append(str(exc))
                    continue
                with session_scope() as session:
                    if session.get(Vulnerability, cve) is None:
                        continue
                    new, gone = aliases.store(session, cve, result)
                found += int(bool(result))
                added += new
                removed += gone
    except feeds.FeedError as exc:
        failed = len(ids)
        errors.append(str(exc))

    with session_scope() as session:
        succeeded = not ids or failed < len(ids)
        record_source_result(
            session, name=aliases.SOURCE, succeeded=succeeded, advisories=added,
            error="; ".join(errors[:3]) if errors else None,
        )
        if succeeded and errors:
            source = session.get(IntelSource, aliases.SOURCE)
            source.last_error = f"{failed} of {len(ids)} lookups failed: {errors[0]}"[:2000]
    log.info("intel.aliases", checked=len(ids), with_aliases=found, added=added,
             removed=removed, failed=failed)
    return {"status": "ok" if succeeded else "failed", "checked": len(ids),
            "with_aliases": found, "added": added, "removed": removed, "failed": failed}


@handler("correlate.advisory")
def correlate_one_advisory(payload: dict[str, Any]) -> dict[str, Any]:
    vulnerability_id = payload["vulnerability_id"]
    with session_scope() as session:
        result = correlate_advisory(session, vulnerability_id)
        malicious = changed(sync_malicious_packages(session, vulnerability_id=vulnerability_id))
        if malicious:
            result["malicious_packages"] = malicious
        assessments = open_compromise_assessments(session, vulnerability_id=vulnerability_id)
        if assessments:
            result["compromise_assessments"] = assessments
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


FINDING_CHANGES = (
    "created", "reopened", "unmatched", "undecided", "decided", "malicious_packages",
)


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
        malicious = changed(sync_malicious_packages(session, asset_id=asset.id))
        if malicious:
            result["malicious_packages"] = malicious
        assessments = open_compromise_assessments(session, asset_id=asset.id)
        if assessments:
            result["compromise_assessments"] = assessments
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
