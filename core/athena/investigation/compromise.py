from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime, time
from typing import Any

import structlog
from sqlalchemy import Integer, and_, func, or_, select
from sqlalchemy.orm import Session

from athena.audit import record
from athena.db.models import (
    VULNERABILITY,
    Asset,
    AssetComponent,
    Component,
    Evidence,
    EvidenceRequestRecord,
    Finding,
    HostAuthEvent,
    HostBinary,
    HostFile,
    HostService,
    InvestigationRecord,
    Vulnerability,
)
from athena.findings.incidents import evaluate_compromise as evaluate_incident
from athena.investigation.evidence import (
    COMPROMISE_JOB,
    COMPROMISE_REQUESTER,
    file_evidence_request,
    node_for_asset,
)
from athena.investigation.sources import (
    FOUND,
    answered,
    event_source,
    indicator_source,
    outcome,
)
from athena.investigation.tools import MAX_ROWS
from athena.llm.policy import CallLedger, InvestigationScope
from athena.nodes.evidence_queries import EVIDENCE_QUERIES
from athena.notify import emit
from athena.notify.service import URGENT
from athena.queue import enqueue, publish

log = structlog.get_logger(__name__)

ASSESSMENT_KIND = "compromise_assessment"
ANSWER_KIND = "compromise_answer"

NOT_ASSESSED_STATES = ("unmatched", "false_positive")


@dataclass(frozen=True)
class Question:
    key: str
    prompt: str
    options: tuple[tuple[str, str], ...]


QUESTIONS: tuple[Question, ...] = (
    Question(
        key="code_ran",
        prompt=(
            "Did the package's install or startup code run on this asset? Installed "
            "means it ran; declared in a manifest but never installed means it did not."
        ),
        options=(
            ("installed", "Installed, so its install or startup code ran"),
            ("declared_only", "Only declared in a manifest, never installed"),
            ("unknown", "Not known"),
        ),
    ),
    Question(
        key="credentials",
        prompt="Does this asset hold credentials, tokens or CI secrets?",
        options=(
            ("yes", "Yes"),
            ("no", "No"),
            ("unknown", "Not known"),
        ),
    ),
    Question(
        key="network_reach",
        prompt="What network can this asset reach?",
        options=(
            ("internet", "The internet"),
            ("internal", "Internal networks only"),
            ("isolated", "Nothing beyond itself"),
            ("unknown", "Not known"),
        ),
    ),
)

QUESTION_BY_KEY = {q.key: q for q in QUESTIONS}


class AssessmentError(ValueError):
    pass


def _hash(value: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def _assessment_of(session: Session, finding_id: Any) -> Evidence | None:
    return session.execute(
        select(Evidence)
        .where(Evidence.finding_id == finding_id, Evidence.kind == ASSESSMENT_KIND)
        .order_by(Evidence.observed_at)
        .limit(1)
    ).scalar_one_or_none()


def _answers_of(session: Session, finding_id: Any) -> dict[str, Evidence]:
    rows = (
        session.execute(
            select(Evidence)
            .where(Evidence.finding_id == finding_id, Evidence.kind == ANSWER_KIND)
            .order_by(Evidence.observed_at)
        )
        .scalars()
        .all()
    )
    return {row.value.get("question"): row for row in rows if row.value.get("question")}


def open_compromise_assessments(
    session: Session,
    *,
    vulnerability_id: str | None = None,
    asset_id: Any = None,
    states: tuple[str, ...] | None = None,
    limit: int | None = None,
) -> int:
    candidates = (
        select(Finding.id)
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .where(
            Finding.kind == VULNERABILITY,
            Vulnerability.malicious.is_(True),
            Finding.state.notin_(NOT_ASSESSED_STATES),
            ~select(Evidence.id)
            .where(Evidence.finding_id == Finding.id, Evidence.kind == ASSESSMENT_KIND)
            .exists(),
        )
    )
    if vulnerability_id is not None:
        candidates = candidates.where(Finding.vulnerability_id == vulnerability_id)
    if asset_id is not None:
        candidates = candidates.where(Finding.asset_id == asset_id)
    if states is not None:
        candidates = candidates.where(Finding.state.in_(states))
    if limit is not None:
        candidates = candidates.order_by(Finding.first_seen, Finding.id).limit(limit)

    opened = 0
    for finding_id in session.execute(candidates).scalars().all():
        if _open_one(session, finding_id):
            opened += 1
    return opened


def _open_one(session: Session, finding_id: Any) -> bool:
    finding = session.execute(
        select(Finding).where(Finding.id == finding_id).with_for_update()
    ).scalar_one_or_none()
    if finding is None or finding.state in NOT_ASSESSED_STATES:
        return False
    if _assessment_of(session, finding.id) is not None:
        return False

    vulnerability = session.get(Vulnerability, finding.vulnerability_id)
    if vulnerability is None or not vulnerability.malicious:
        return False
    asset = session.get(Asset, finding.asset_id)

    value = {
        "status": "open",
        "vulnerability_id": vulnerability.id,
        "advisory_revision": finding.advisory_revision,
        "questions": [q.key for q in QUESTIONS],
    }
    session.add(
        Evidence(
            finding_id=finding.id,
            kind=ASSESSMENT_KIND,
            claim=(
                "Compromise assessment opened: removing a malicious package does not "
                "undo code that ran at install or startup."
            ),
            value=value,
            source_ref="system:compromise-assessment",
            content_hash=_hash({"finding": str(finding.id), **value}),
        )
    )
    session.flush()

    emit(
        session,
        kind="finding.compromise_assessment",
        group_key=f"finding.compromise_assessment:{finding.id}",
        title=f"Assess possible compromise: {vulnerability.id} on "
        f"{asset.display_name if asset else 'an asset'}",
        body=(
            "A malicious package matched. Say whether its install or startup code ran, "
            "whether the asset holds credentials, tokens or CI secrets, and what network "
            "it can reach."
        ),
        subject=asset.display_name if asset else None,
        urgency=URGENT,
    )
    record(
        session,
        actor="system:compromise-assessment",
        action="COMPROMISE_ASSESSMENT_OPENED",
        subject=f"finding:{finding.id}",
        detail={
            "vulnerability_id": vulnerability.id,
            "advisory_revision": finding.advisory_revision,
            "questions": [q.key for q in QUESTIONS],
        },
    )
    publish(session, topic="findings", subject_id=str(finding.id))
    return True


def answer_compromise_assessment(
    session: Session,
    finding: Finding,
    answers: dict[str, str],
    *,
    actor: str,
) -> dict[str, Any]:
    if _assessment_of(session, finding.id) is None:
        raise AssessmentError("This finding has no compromise assessment.")
    if not answers:
        raise AssessmentError("No answers given.")
    for key, choice in answers.items():
        question = QUESTION_BY_KEY.get(key)
        if question is None:
            raise AssessmentError(f"Unknown question: {key}")
        if choice not in {option for option, _ in question.options}:
            raise AssessmentError(f"Not an answer to {key}: {choice}")

    existing = _answers_of(session, finding.id)
    replaced: dict[str, str] = {}
    for key, choice in answers.items():
        question = QUESTION_BY_KEY[key]
        previous = existing.get(key)
        if previous is not None:
            if previous.value.get("answer") == choice:
                continue
            replaced[key] = previous.value.get("answer")
            session.delete(previous)
        label = dict(question.options)[choice]
        value = {"question": key, "answer": choice, "answered_by": actor}
        session.add(
            Evidence(
                finding_id=finding.id,
                kind=ANSWER_KIND,
                claim=f"{question.prompt} {label}.",
                value=value,
                source_ref=actor,
                content_hash=_hash({"finding": str(finding.id), **value}),
            )
        )
    session.flush()

    record(
        session,
        actor=actor,
        action="COMPROMISE_ASSESSMENT_ANSWERED",
        subject=f"finding:{finding.id}",
        detail={"answers": dict(answers), "replaced": replaced},
    )
    publish(session, topic="findings", subject_id=str(finding.id))
    return compromise_assessment_of(session, finding)


def compromise_assessment_of(session: Session, finding: Finding) -> dict[str, Any] | None:
    opened = _assessment_of(session, finding.id)
    automated = automated_assessment_of(session, finding)
    if opened is None:
        if automated is None:
            return None
        return {
            "opened_at": None,
            "status": "automated",
            "still_open": [],
            "questions": [],
            "automated": automated,
        }
    answers = _answers_of(session, finding.id)
    questions = []
    for question in QUESTIONS:
        answered = answers.get(question.key)
        questions.append(
            {
                "key": question.key,
                "prompt": question.prompt,
                "options": [{"value": v, "label": label} for v, label in question.options],
                "answer": answered.value.get("answer") if answered else None,
                "answered_by": answered.value.get("answered_by") if answered else None,
                "answered_at": answered.observed_at if answered else None,
            }
        )
    still_open = [q["key"] for q in questions if q["answer"] is None]
    return {
        "opened_at": opened.observed_at,
        "status": "open" if still_open else "answered",
        "still_open": still_open,
        "questions": questions,
        "automated": automated,
    }


AUTOMATED_KIND = "compromise_automated"
AUTOMATED_ACTOR = COMPROMISE_REQUESTER
ASSESS_JOB = COMPROMISE_JOB

EVIDENCE_FOUND = "evidence_found"
NO_EVIDENCE = "no_evidence"
INSUFFICIENT_TELEMETRY = "insufficient_telemetry"
OUTCOMES = (EVIDENCE_FOUND, NO_EVIDENCE, INSUFFICIENT_TELEMETRY)

APPLICABLE_KEV = "applicable_kev"
MALICIOUS_PACKAGE = "malicious_package"

UNKNOWN_START = "unknown_start"
COMPONENT_FIRST_SEEN = "component_first_seen"

PERSISTENCE_QUERIES = (
    "running_process_binaries",
    "listening_sockets_by_process",
    "non_vendor_systemd_units",
    "ssh_authorized_keys",
    "recent_system_binary_changes",
)
CASE_QUERIES: dict[str, tuple[str, ...]] = {
    APPLICABLE_KEV: (*PERSISTENCE_QUERIES, "setuid_binaries"),
    MALICIOUS_PACKAGE: (*PERSISTENCE_QUERIES, "cron_entries"),
}

QUERY_GAPS = {
    "pending": "requested but no result has arrived yet",
    "denied": "policy refused the request",
    "unavailable": "the node could not observe it",
    "incomplete": "the result was cut short; absent rows are not evidence of absence",
    "missing": "never requested because no enrolled node owns this asset",
}

MAX_INDICATORS = 500
MIN_INDICATOR_CHARS = 4
MAX_HOST_ROWS = 4_096
MAX_LISTED_GAPS = 32


def _applicable(session: Session, finding: Finding) -> bool:
    if finding.state == "confirmed":
        return True
    if finding.investigation_id is None:
        return False
    answered_by = session.get(InvestigationRecord, finding.investigation_id)
    return answered_by is not None and answered_by.verdict == "applicable"


def automated_case(
    session: Session, finding: Finding, vulnerability: Vulnerability | None
) -> str | None:
    if vulnerability is None or finding.kind != VULNERABILITY:
        return None
    if finding.state in NOT_ASSESSED_STATES:
        return None
    if vulnerability.malicious:
        return MALICIOUS_PACKAGE
    if vulnerability.kev and _applicable(session, finding):
        return APPLICABLE_KEV
    return None


def _revision(finding: Finding) -> int:
    return int(finding.advisory_revision or 0)


def enqueue_automated_assessments(
    session: Session,
    *,
    finding_id: Any = None,
    vulnerability_id: str | None = None,
    asset_id: Any = None,
    limit: int | None = None,
) -> int:
    applicable = or_(
        Finding.state == "confirmed",
        select(InvestigationRecord.id)
        .where(
            InvestigationRecord.id == Finding.investigation_id,
            InvestigationRecord.verdict == "applicable",
        )
        .exists(),
    )
    assessed = (
        select(Evidence.id)
        .where(
            Evidence.finding_id == Finding.id,
            Evidence.kind == AUTOMATED_KIND,
            Evidence.value["advisory_revision"].astext.cast(Integer)
            == func.coalesce(Finding.advisory_revision, 0),
        )
        .exists()
    )
    candidates = (
        select(Finding.id, Finding.advisory_revision, Vulnerability.malicious)
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .where(
            Finding.kind == VULNERABILITY,
            Finding.state.notin_(NOT_ASSESSED_STATES),
            or_(
                Vulnerability.malicious.is_(True),
                and_(Vulnerability.kev.is_(True), applicable),
            ),
            ~assessed,
        )
    )
    if finding_id is not None:
        candidates = candidates.where(Finding.id == uuid.UUID(str(finding_id)))
    if vulnerability_id is not None:
        candidates = candidates.where(Finding.vulnerability_id == vulnerability_id)
    if asset_id is not None:
        candidates = candidates.where(Finding.asset_id == asset_id)
    candidates = candidates.order_by(Finding.first_seen, Finding.id)
    if limit is not None:
        candidates = candidates.limit(limit)

    queued = 0
    for found_id, revision, malicious in session.execute(candidates).all():
        revision = int(revision or 0)
        case = MALICIOUS_PACKAGE if malicious else APPLICABLE_KEV
        job = enqueue(
            session,
            kind=ASSESS_JOB,
            key=f"{found_id}:{revision}",
            payload={"finding_id": str(found_id), "advisory_revision": revision},
            priority=4,
        )
        if job is None:
            continue
        record(
            session,
            actor=AUTOMATED_ACTOR,
            action="COMPROMISE_AUTOMATED_QUEUED",
            subject=f"finding:{found_id}",
            detail={"case": case, "advisory_revision": revision, "job_id": str(job.id)},
        )
        queued += 1
    return queued


def _as_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, date):
        return datetime.combine(value, time(), tzinfo=UTC)
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None


def component_first_seen(session: Session, finding: Finding) -> datetime:
    earliest = session.execute(
        select(func.min(Finding.first_seen)).where(
            Finding.asset_id == finding.asset_id,
            Finding.component_id == finding.component_id,
        )
    ).scalar_one_or_none()
    observed = session.execute(
        select(func.min(AssetComponent.observed_at)).where(
            AssetComponent.asset_id == finding.asset_id,
            AssetComponent.component_id == finding.component_id,
        )
    ).scalar_one_or_none()
    times = [t for t in (earliest, observed, finding.first_seen) if t is not None]
    return min(_as_datetime(t) for t in times)


def lookback(session: Session, finding: Finding, vulnerability: Vulnerability) -> dict[str, Any]:
    first_seen = component_first_seen(session, finding)
    candidates: dict[str, datetime] = {}
    if (added := _as_datetime(vulnerability.kev_date_added)) is not None:
        candidates["kev_date_added"] = added
    ssvc = vulnerability.ssvc_cisa if isinstance(vulnerability.ssvc_cisa, dict) else {}
    if ssvc.get("exploitation") == "active":
        if (assessed_at := _as_datetime(ssvc.get("timestamp"))) is not None:
            candidates["cisa_ssvc_exploitation_active"] = assessed_at
    if vulnerability.malicious:
        if (published := _as_datetime(vulnerability.published_at)) is not None:
            candidates["malware_advisory_published"] = published
        candidates[COMPONENT_FIRST_SEEN] = first_seen

    if candidates:
        source, start = min(candidates.items(), key=lambda item: (item[1], item[0]))
        known = True
    else:
        source, start, known = UNKNOWN_START, first_seen, False
    return {
        "start": start.isoformat(),
        "set_by": source,
        "start_known": known,
        "widened_to": None if known else COMPONENT_FIRST_SEEN,
        "candidates": {name: at.isoformat() for name, at in sorted(candidates.items())},
        "component_first_seen": first_seen.isoformat(),
    }


def _safe_answer(call, **kwargs) -> dict[str, Any]:
    try:
        answer = call(**kwargs)
    except Exception as exc:  # noqa: BLE001
        log.warning("compromise.source_failed", error=str(exc)[:200])
        return {"source": "error", "reason": f"the source failed: {str(exc)[:200]}"}
    return answer if isinstance(answer, dict) else {"source": "error", "reason": "no answer"}


def _covers(answer: dict[str, Any], start: datetime) -> bool:
    covers_from = _as_datetime(answer.get("covers_from"))
    return covers_from is not None and covers_from <= start


def _indicator_values(answer: dict[str, Any]) -> set[str]:
    values: set[str] = set()
    indicators = answer.get("indicators")
    if not isinstance(indicators, list):
        return values
    for item in indicators[:MAX_INDICATORS]:
        raw = item.get("value") if isinstance(item, dict) else item
        if isinstance(raw, str) and len(raw.strip()) >= MIN_INDICATOR_CHARS:
            values.add(raw.strip().lower())
    return values


def _ioc_hits(
    session: Session, finding: Finding, values: set[str], results: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
    if not values:
        return []
    hits: list[dict[str, Any]] = []
    for query_id, result in sorted(results.items()):
        for row in result.get("rows") or []:
            if not isinstance(row, dict):
                continue
            for column, cell in row.items():
                if isinstance(cell, str) and cell.strip().lower() in values:
                    hits.append({"source": f"evidence:{query_id}", "field": column, "value": cell})
    files = session.execute(
        select(HostFile.category, HostFile.path, HostFile.sha256)
        .where(HostFile.asset_id == finding.asset_id)
        .limit(MAX_HOST_ROWS)
    ).all()
    for category, path, sha256 in files:
        for field, cell in (("path", path), ("sha256", sha256)):
            if cell and cell.lower() in values:
                hits.append({"source": f"inventory:host_file:{category}", "field": field,
                             "value": cell})
    binaries = session.execute(
        select(HostBinary.path, HostBinary.build_id)
        .where(HostBinary.asset_id == finding.asset_id)
        .limit(MAX_HOST_ROWS)
    ).all()
    for path, build_id in binaries:
        for field, cell in (("path", path), ("build_id", build_id)):
            if cell and cell.lower() in values:
                hits.append({"source": "inventory:host_binary", "field": field, "value": cell})
    return hits[:MAX_LISTED_GAPS]


def _inventory(session: Session, finding: Finding, start: datetime) -> dict[str, Any]:
    component = session.get(Component, finding.component_id)
    installs = session.execute(
        select(AssetComponent.scope, AssetComponent.install_path, AssetComponent.is_running,
               AssetComponent.observed_at)
        .where(
            AssetComponent.asset_id == finding.asset_id,
            AssetComponent.component_id == finding.component_id,
        )
        .order_by(AssetComponent.scope)
    ).all()
    running = [row.is_running for row in installs]
    services_active = session.execute(
        select(func.count()).select_from(HostService).where(
            HostService.asset_id == finding.asset_id, HostService.active == "active"
        )
    ).scalar_one()
    pth = session.execute(
        select(func.count(), func.count().filter(HostFile.first_seen >= start))
        .select_from(HostFile)
        .where(HostFile.asset_id == finding.asset_id, HostFile.category == "pth")
    ).one()
    unpackaged = session.execute(
        select(func.count()).select_from(HostBinary).where(
            HostBinary.asset_id == finding.asset_id, HostBinary.package.is_(None)
        )
    ).scalar_one()
    auth = session.execute(
        select(
            func.count().filter(HostAuthEvent.occurred_at >= start),
            func.count().filter(
                HostAuthEvent.occurred_at >= start, HostAuthEvent.outcome != "success"
            ),
            func.min(HostAuthEvent.occurred_at),
        ).where(HostAuthEvent.asset_id == finding.asset_id)
    ).one()
    earliest_auth = _as_datetime(auth[2])
    return {
        "component": (
            {"name": component.name, "version": component.version,
             "ecosystem": component.ecosystem}
            if component else None
        ),
        "installs": [
            {"scope": row.scope, "install_path": row.install_path,
             "is_running": row.is_running,
             "last_observed": row.observed_at.isoformat() if row.observed_at else None}
            for row in installs
        ],
        "running": True if any(r is True for r in running) else (
            False if running and all(r is False for r in running) else None
        ),
        "active_services": services_active,
        "pth_files": pth[0],
        "pth_files_since_start": pth[1],
        "unpackaged_binaries": unpackaged,
        "auth_events_since_start": auth[0],
        "auth_failures_since_start": auth[1],
        "auth_events_cover_window": earliest_auth is not None and earliest_auth <= start,
    }


def decide(
    *,
    node_present: bool,
    queries: dict[str, str],
    indicators: dict[str, Any],
    events: dict[str, Any],
    window: dict[str, Any],
    ioc_hits: list[dict[str, Any]],
) -> tuple[str, list[dict[str, str]], list[dict[str, Any]]]:
    found: list[dict[str, Any]] = []
    if outcome(indicators, key="sightings") == FOUND:
        found.append({"source": "indicators", "detail": f"{len(indicators['sightings'])} "
                      "indicator sighting(s) on this asset"})
    if outcome(events, key="events") == FOUND:
        found.append({"source": "events", "detail": f"{len(events['events'])} "
                      "exploitation event(s) on this asset"})
    found.extend(
        {"source": hit["source"], "detail": f"{hit['field']} matches a vendor indicator"}
        for hit in ioc_hits
    )

    gaps: list[dict[str, str]] = []
    if not node_present:
        gaps.append({"source": "node", "reason": "no enrolled node owns this asset"})
    for query_id, status in sorted(queries.items()):
        if status != "ok":
            gaps.append({
                "source": f"evidence:{query_id}",
                "reason": QUERY_GAPS.get(status, f"status {status}"),
            })
    if not answered(indicators):
        gaps.append({
            "source": "indicators",
            "reason": str(indicators.get("reason") or "no indicator source answered completely"),
        })
    if not answered(events):
        gaps.append({
            "source": "events",
            "reason": str(events.get("reason") or "no event source answered completely"),
        })
    elif not _covers(events, datetime.fromisoformat(window["start"])):
        gaps.append({
            "source": "window",
            "reason": "the event source does not reach back to the start of the window",
        })
    if not window.get("start_known"):
        gaps.append({
            "source": "window",
            "reason": "unknown start: no exploitation date is known, so the window was "
            "widened to the component's first sighting, which may be after it arrived",
        })

    if found:
        return EVIDENCE_FOUND, gaps, found
    if gaps:
        return INSUFFICIENT_TELEMETRY, gaps, found
    return NO_EVIDENCE, gaps, found


def _latest_automated(session: Session, finding_id: Any) -> Evidence | None:
    return session.execute(
        select(Evidence)
        .where(Evidence.finding_id == finding_id, Evidence.kind == AUTOMATED_KIND)
        .order_by(Evidence.observed_at.desc(), Evidence.id.desc())
        .limit(1)
    ).scalar_one_or_none()


def _file_requests(
    session: Session,
    finding: Finding,
    wanted: tuple[str, ...],
    filed: dict[str, str],
) -> dict[str, str]:
    missing = [query_id for query_id in wanted if query_id not in filed]
    if not missing:
        return filed
    scope = InvestigationScope.for_finding(
        asset_id=str(finding.asset_id),
        component_id=str(finding.component_id),
        vulnerability_id=finding.vulnerability_id,
        allowed_tools=(),
        max_calls=0,
        evidence_ids=wanted,
        max_evidence_requests=len(wanted),
    )
    ledger = CallLedger()
    filed = dict(filed)
    for query_id in missing:
        result = file_evidence_request(
            session,
            finding_id=finding.id,
            asset_id=str(finding.asset_id),
            query_id=query_id,
            requested_by=AUTOMATED_ACTOR,
            scope=scope,
            ledger=ledger,
        )
        if result.request_id:
            filed[query_id] = result.request_id
    return filed


def _query_results(
    session: Session, filed: dict[str, str]
) -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
    statuses: dict[str, str] = {}
    results: dict[str, dict[str, Any]] = {}
    for query_id, request_id in filed.items():
        row = session.get(EvidenceRequestRecord, uuid.UUID(request_id))
        if row is None:
            statuses[query_id] = "missing"
        elif row.status == "denied":
            statuses[query_id] = "denied"
        elif row.status != "completed":
            statuses[query_id] = "pending"
        else:
            statuses[query_id] = row.outcome or "unavailable"
            stored = session.get(Evidence, row.evidence_id) if row.evidence_id else None
            if stored is not None:
                results[query_id] = stored.value or {}
    return statuses, results


def evaluate_compromise(session: Session, finding_id: Any) -> dict[str, Any]:
    finding = session.execute(
        select(Finding).where(Finding.id == uuid.UUID(str(finding_id))).with_for_update()
    ).scalar_one_or_none()
    if finding is None:
        return {"status": "skipped", "reason": "no such finding"}
    vulnerability = session.get(Vulnerability, finding.vulnerability_id)
    case = automated_case(session, finding, vulnerability)
    if case is None:
        return {"status": "skipped", "reason": "the finding does not qualify"}

    revision = _revision(finding)
    latest = _latest_automated(session, finding.id)
    current = (
        latest if latest is not None and latest.value.get("advisory_revision") == revision
        else None
    )
    window = lookback(session, finding, vulnerability)
    start = datetime.fromisoformat(window["start"])

    node = node_for_asset(session, finding.asset_id)
    platform = getattr(node, "platform", None)
    wanted = tuple(
        query_id
        for query_id in CASE_QUERIES[case]
        if query_id in EVIDENCE_QUERIES
        and (platform is None or platform in EVIDENCE_QUERIES[query_id].platforms)
    )
    filed = dict((current.value.get("requests") or {}) if current is not None else {})
    if node is not None:
        filed = _file_requests(session, finding, wanted, filed)
    statuses, results = _query_results(session, filed)
    for query_id in CASE_QUERIES[case]:
        statuses.setdefault(query_id, "missing")

    asset_id = str(finding.asset_id)
    indicators = _safe_answer(
        indicator_source().lookup, session=session, asset_id=asset_id,
        vulnerability_id=finding.vulnerability_id,
    )
    events = _safe_answer(
        event_source().query, session=session, asset_id=asset_id,
        vulnerability_id=finding.vulnerability_id, limit=MAX_ROWS,
    )
    hits = _ioc_hits(session, finding, _indicator_values(indicators), results)
    result, gaps, found = decide(
        node_present=node is not None,
        queries=statuses,
        indicators=indicators,
        events=events,
        window=window,
        ioc_hits=hits,
    )

    state = {
        "finding": str(finding.id),
        "case": case,
        "advisory_revision": revision,
        "outcome": result,
        "window_start": window["start"],
        "window_set_by": window["set_by"],
        "requests": filed,
        "queries": statuses,
        "gaps": gaps[:MAX_LISTED_GAPS],
        "found": found,
    }
    content_hash = _hash(state)
    if current is not None and current.content_hash == content_hash:
        return {"status": "unchanged", "outcome": result}

    previous = current.value.get("outcome") if current is not None else None
    now = datetime.now(UTC)
    value = {
        **{k: v for k, v in state.items() if k != "finding"},
        "vulnerability_id": finding.vulnerability_id,
        "window": {**window, "end": now.isoformat()},
        "inventory": _inventory(session, finding, start),
        "indicator_source": str(indicators.get("source") or "none"),
        "event_source": str(events.get("source") or "none"),
        "ioc_hits": hits,
        "previous_outcome": previous,
        "evaluated_at": now.isoformat(),
    }
    session.add(
        Evidence(
            finding_id=finding.id,
            kind=AUTOMATED_KIND,
            claim=_claim(result, gaps, found),
            value=value,
            source_ref=AUTOMATED_ACTOR,
            content_hash=content_hash,
            observed_at=now,
        )
    )
    session.flush()
    record(
        session,
        actor=AUTOMATED_ACTOR,
        action="COMPROMISE_ASSESSMENT_EVALUATED",
        subject=f"finding:{finding.id}",
        detail={
            "case": case,
            "advisory_revision": revision,
            "outcome": result,
            "previous_outcome": previous,
            "window_start": window["start"],
            "window_set_by": window["set_by"],
            "gaps": [gap["source"] for gap in gaps][:MAX_LISTED_GAPS],
            "found": [item["source"] for item in found],
        },
    )
    if result == EVIDENCE_FOUND and previous != EVIDENCE_FOUND:
        _notify_evidence(session, finding, vulnerability, found)
        evaluate_incident(session, finding, result)
    publish(session, topic="findings", subject_id=str(finding.id))
    log.info("compromise.evaluated", finding=str(finding.id), outcome=result, gaps=len(gaps))
    return {"status": "evaluated", "outcome": result, "gaps": len(gaps)}


def _claim(result: str, gaps: list[dict[str, str]], found: list[dict[str, Any]]) -> str:
    if result == EVIDENCE_FOUND:
        return (
            "Automated compromise assessment: evidence of compromise found ("
            + ", ".join(sorted({item["source"] for item in found}))
            + ")."
        )
    if result == NO_EVIDENCE:
        return (
            "Automated compromise assessment: no evidence of compromise, with every required "
            "source answering completely for the whole window."
        )
    return (
        "Automated compromise assessment: insufficient telemetry, so this is not a clean "
        "result. Gaps: " + ", ".join(sorted({gap["source"] for gap in gaps})) + "."
    )


def _notify_evidence(
    session: Session,
    finding: Finding,
    vulnerability: Vulnerability | None,
    found: list[dict[str, Any]],
) -> None:
    asset = session.get(Asset, finding.asset_id)
    name = asset.display_name if asset else "an asset"
    emit(
        session,
        kind="finding.compromise_evidence",
        group_key=f"finding.compromise_evidence:{finding.id}",
        title=f"Evidence of compromise: {finding.vulnerability_id} on {name}",
        body=(
            "The automated compromise assessment found evidence on this asset ("
            + ", ".join(sorted({item["source"] for item in found}))
            + "). Treat the asset as compromised until it is investigated."
        ),
        subject=asset.display_name if asset else None,
        urgency=URGENT,
    )


def automated_assessment_of(session: Session, finding: Finding) -> dict[str, Any] | None:
    latest = _latest_automated(session, finding.id)
    if latest is None:
        return None
    value = latest.value or {}
    return {
        "outcome": value.get("outcome"),
        "case": value.get("case"),
        "advisory_revision": value.get("advisory_revision"),
        "current": value.get("advisory_revision") == _revision(finding),
        "window": value.get("window"),
        "queries": value.get("queries") or {},
        "gaps": value.get("gaps") or [],
        "found": value.get("found") or [],
        "inventory": value.get("inventory"),
        "indicator_source": value.get("indicator_source"),
        "event_source": value.get("event_source"),
        "evaluated_at": latest.observed_at,
        "claim": latest.claim,
    }
