from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import select, text

from athena.audit import record
from athena.codefindings.reachability import reachability_for, reachable_in_code
from athena.control import Halted
from athena.db.base import session_scope
from athena.db.models import (
    VULNERABILITY,
    Asset,
    AssetComponent,
    AssetEdge,
    Component,
    Evidence,
    Finding,
    InvestigationRecord,
    Vulnerability,
)
from athena.investigation.loop import (
    EVIDENCE_SOURCE,
    SEED_SOURCE,
    context_fingerprint,
    fit_evidence,
    investigate,
    record_flagged,
    screening_key,
)
from athena.investigation.mandate import (
    MandateRejected,
    MandateSigner,
    MandateVerifier,
    ScopeDecision,
    record_rejection,
    request_mandate,
    scope_for_investigation,
)
from athena.investigation.sources import (
    FOUND,
    NOT_FOUND,
    UNKNOWN,
    event_source,
    indicator_source,
    outcome,
)
from athena.investigation.tools import (
    MAX_ROWS,
    get_asset,
    get_component,
    list_listening_ports,
)
from athena.investigation.verdict import Signal, Verdict
from athena.llm.screen import screen
from athena.queue import publish
from athena.queue.registry import handler
from athena.risk import Signals, component_role, score
from athena.risk.scoring import MATCH_FLOOR

log = structlog.get_logger(__name__)

MANDATE_ACTOR = "system:investigation"

VERDICT_STATE = {
    "applicable": "confirmed",
    "not_applicable": "false_positive",
    "uncertain": "discovered",
}


def match_is_current(finding: Finding, vulnerability: Vulnerability) -> bool:
    return finding.advisory_revision >= vulnerability.revision


def state_for(verdict: str, *, malicious: bool) -> str:
    if malicious and verdict == "not_applicable":
        return "discovered"
    return VERDICT_STATE.get(verdict, "discovered")


def _is_malware(session: Any, finding: Finding) -> bool:
    vulnerability = session.get(Vulnerability, finding.vulnerability_id)
    return bool(vulnerability and vulnerability.malicious)


@handler("investigate.finding")
def investigate_finding(payload: dict[str, Any]) -> dict[str, Any]:
    result = _investigate_once(payload)
    if result["status"] == "discarded" and payload.get("evidence_request_id"):
        log.info("investigation.evidence_retry", finding=payload["finding_id"])
        result = _investigate_once(payload)
    return result


def _investigate_once(payload: dict[str, Any]) -> dict[str, Any]:
    finding_id = payload["finding_id"]
    evidence_request_id = payload.get("evidence_request_id")
    context = (
        _load(finding_id, evidence_request_id=evidence_request_id)
        if evidence_request_id
        else _load(finding_id)
    )
    if context is None:
        return {"status": "skipped"}

    if (cached := _lookup_cache(context["fingerprint"])) is not None:
        verdict, investigation_id, model = cached
        if (seed_screening := context["seed_screening"]).flagged:
            record_flagged(
                seed_screening,
                subject=f"finding:{finding_id}",
                context={k: context[k] for k in ("asset_id", "vulnerability_id")},
                step=None,
            )
        outcome = _apply(
            finding_id, verdict, model=model, investigation_id=investigation_id,
            tokens=0, from_cache=True, advisory_revision=context["advisory_revision"],
        )
        log.info("investigation.cache_hit", finding=finding_id,
                 fingerprint=context["fingerprint"][:12])
        return {
            "status": "discarded" if outcome.get("discarded") else "cached",
            "verdict": verdict.verdict,
        }

    mandated = _mandated_scope(finding_id, context)
    if mandated.scope is None:
        _reset(finding_id, to=context["return_state"])
        log.warning("investigation.mandate_refused", finding=finding_id, reason=mandated.refused)
        return {"status": "inconclusive", "reason": f"no valid mandate: {mandated.refused}"}

    with session_scope() as session:
        result = investigate(
            session,
            scope=mandated.scope,
            asset_id=context["asset_id"],
            component_id=context["component_id"],
            vulnerability_id=context["vulnerability_id"],
            seed_facts=context["seed"],
            established=context["established"],
            advisory_describes_flaw=context["advisory_describes_flaw"],
            finding_id=str(finding_id),
            evidence_ids=context["evidence_ids"],
            max_evidence_requests=context["max_evidence_requests"],
            evidence_results=context["evidence_results"],
            shown_evidence=context["shown_evidence"],
        )

    if not result.succeeded:
        _reset(finding_id, to=context["return_state"])
        log.warning("investigation.inconclusive", finding=finding_id,
                    reason=result.stopped_because)
        return {"status": "inconclusive", "reason": result.stopped_because}

    investigation_id = _store(context, result)
    outcome = _apply(
        finding_id, result.verdict, model=result.model,
        investigation_id=investigation_id,
        advisory_revision=context["advisory_revision"],
        tokens=result.prompt_tokens + result.completion_tokens,
        from_cache=False,
    )
    return {"status": "discarded" if outcome.get("discarded") else "investigated", **outcome}


EVIDENCE_REINVESTIGATION_STATES = ("discovered", "investigating", "confirmed", "false_positive")


def _evidence_is_new(session, finding: Finding, evidence_request_id: Any) -> bool:
    from athena.db.models import EvidenceRequestRecord

    if evidence_request_id is None:
        return False
    try:
        request = session.get(EvidenceRequestRecord, uuid.UUID(str(evidence_request_id)))
    except ValueError:
        return False
    if request is None or request.finding_id != finding.id or request.status != "completed":
        return False
    if finding.investigation_id is None:
        return True
    answered = session.get(InvestigationRecord, finding.investigation_id)
    if answered is None or answered.consumed_evidence_ids is None:
        return True
    return str(request.evidence_id) not in answered.consumed_evidence_ids


def mandate_signer() -> MandateSigner:
    from athena.signing.client import MandateSigner as SignerServiceMandates

    return SignerServiceMandates()


def mandate_verifier() -> MandateVerifier:
    return MandateVerifier.from_settings()


HALT_STATUS = 423


def _halted_by_signer(exc: MandateRejected) -> bool:
    from athena.signing.client import SignerError

    return isinstance(exc.cause, SignerError) and exc.cause.status == HALT_STATUS


def _hold_for_halt(finding_id: Any, context: dict[str, Any], reason: str) -> Halted:
    _reset(finding_id, to=context["return_state"])
    return Halted(reason)


def _mandated_scope(finding_id: Any, context: dict[str, Any]) -> ScopeDecision:
    from athena.control import is_investigation_blocked

    fid = uuid.UUID(str(finding_id))
    with session_scope() as session:
        if is_investigation_blocked(session, fid):
            raise _hold_for_halt(
                finding_id, context, "investigation is halted or paused; no mandate requested"
            )
    try:
        verifier = mandate_verifier()
        signer = mandate_signer()
    except (MandateRejected, ValueError) as exc:
        reason = exc.reason if isinstance(exc, MandateRejected) else str(exc)
        record_rejection(actor=MANDATE_ACTOR, finding_id=str(fid), reason=reason, mandate=None)
        return ScopeDecision(scope=None, refused=reason)
    try:
        with session_scope() as session:
            mandate = request_mandate(
                session,
                session.get(Finding, fid),
                signer=signer,
                verifier=verifier,
                actor=MANDATE_ACTOR,
                evidence_ids=context["evidence_ids"],
                max_evidence_requests=context["max_evidence_requests"],
            )
    except MandateRejected as exc:
        if _halted_by_signer(exc):
            raise _hold_for_halt(
                finding_id, context, "the signer is halted; the investigation waits for resume"
            ) from None
        return ScopeDecision(scope=None, refused=exc.reason)
    with session_scope() as session:
        return scope_for_investigation(
            session,
            session.get(Finding, fid),
            mandate=mandate,
            verifier=verifier,
            actor=MANDATE_ACTOR,
        )


def evidence_grant(session, *, asset_id: Any, finding_id: Any) -> tuple[frozenset[str], int]:
    from athena.investigation.evidence import evidence_scope

    return evidence_scope(session, asset_id=asset_id, finding_id=finding_id)


def _load(finding_id: str, *, evidence_request_id: Any = None) -> dict[str, Any] | None:
    with session_scope() as session:
        finding = session.get(Finding, finding_id)
        if finding is None or finding.kind != VULNERABILITY:
            return None
        fresh_evidence = _evidence_is_new(session, finding, evidence_request_id)
        allowed_states = (
            EVIDENCE_REINVESTIGATION_STATES if fresh_evidence else ("discovered", "investigating")
        )
        if finding.state not in allowed_states:
            return None
        return_state = finding.state if finding.state in ("confirmed", "false_positive") else (
            "discovered"
        )

        vuln_for_guard = session.get(Vulnerability, finding.vulnerability_id)
        if vuln_for_guard is not None and not match_is_current(finding, vuln_for_guard):
            return None

        if (
            not fresh_evidence
            and finding.investigation_id is not None
            and vuln_for_guard is not None
        ):
            answered = session.get(InvestigationRecord, finding.investigation_id)
            if answered is None or answered.advisory_revision >= vuln_for_guard.revision:
                return None

        asset = session.get(Asset, finding.asset_id)
        component = session.get(Component, finding.component_id)
        vulnerability = session.get(Vulnerability, finding.vulnerability_id)
        if not (asset and component and vulnerability):
            return None

        finding.state = "investigating"
        finding.state_changed_at = datetime.now(UTC)

        established: dict[str, Any] = {"component_present": True}
        if finding.match_confidence >= MATCH_FLOOR:
            established["version_in_range"] = True
        system = system_facts(
            session, asset_id=asset.id, component_id=component.id,
            vulnerability_id=vulnerability.id,
        )
        if (reach := reachable_in_code(system["reachability"])) is not None:
            established["reachable_in_code"] = reach
        established["indicator_match"] = system["indicator_match"]
        established["exploitation_events"] = system["exploitation_events"]

        from athena.investigation.evidence import evidence_results_for

        evidence_ids, max_evidence_requests = evidence_grant(
            session, asset_id=asset.id, finding_id=finding.id
        )
        evidence_results = evidence_results_for(
            session, finding.id, request_id=evidence_request_id
        )
        shown_evidence = fit_evidence(evidence_results)
        evidence_fingerprint = (
            {
                "evidence_shown": shown_evidence,
                "evidence_screened": sorted(r["content_hash"] for r in evidence_results),
                "evidence_screening": screening_key(
                    screen({"evidence_results": evidence_results}, source=EVIDENCE_SOURCE),
                    evidence_results,
                ),
            }
            if evidence_results else {}
        )
        seed = {
            "asset": {
                "name": asset.display_name, "kind": asset.kind, "tier": asset.tier,
                "exposure": asset.exposure,
                "os": asset.attributes.get("os_version"),
            },
            "component": {
                "name": component.name, "version": component.version,
                "ecosystem": component.ecosystem,
            },
            "advisory": {
                "id": vulnerability.id, "summary": vulnerability.summary,
                "severity": vulnerability.severity, "cvss": vulnerability.cvss_score,
                "known_exploited": vulnerability.kev,
                "fixed_in": finding.fixed_version,
                **({"malicious": True} if vulnerability.malicious else {}),
            },
            "match": {
                "method": finding.match_method,
                "confidence": finding.match_confidence,
            },
        }
        seed_screening = screen(seed, source=SEED_SOURCE)
        shared_seed = {
            **seed, "asset": {k: v for k, v in seed["asset"].items() if k != "name"}
        }

        return {
            "return_state": return_state,
            "evidence_ids": sorted(evidence_ids),
            "max_evidence_requests": max_evidence_requests,
            "evidence_results": evidence_results,
            "shown_evidence": shown_evidence,
            "consumed_evidence_ids": [r["evidence_id"] for r in shown_evidence],
            "asset_id": str(asset.id),
            "component_id": str(component.id),
            "vulnerability_id": vulnerability.id,
            "advisory_revision": vulnerability.revision,
            "established": established,
            "advisory_describes_flaw": bool(
                vulnerability.cvss_score is not None
                or vulnerability.severity
                or vulnerability.cwe
                or vulnerability.details
            ),
            "seed": seed,
            "seed_screening": seed_screening,
            "fingerprint": context_fingerprint(
                {
                    "vulnerability": vulnerability.id,
                    "revision": vulnerability.revision,
                    "purl": component.purl,
                    "tier": asset.tier,
                    "exposure": asset.exposure,
                    "release": asset.attributes.get("distro_release"),
                    "fixed_in": finding.fixed_version,
                    "seed": shared_seed,
                    "seed_screening": screening_key(seed_screening, seed),
                    "evidence_menu": [sorted(evidence_ids), max_evidence_requests],
                    "established": sorted(established),
                    "system_facts": system,
                    "advisory_describes_flaw": bool(
                        vulnerability.cvss_score is not None
                        or vulnerability.severity
                        or vulnerability.cwe
                        or vulnerability.details
                    ),
                    **evidence_fingerprint,
                }
            ),
        }


def _reset(finding_id: str, *, to: str = "discovered") -> None:
    with session_scope() as session:
        finding = session.get(Finding, finding_id)
        if finding is not None and finding.state == "investigating":
            finding.state = to
            finding.state_changed_at = datetime.now(UTC)


def _lookup_cache(fingerprint: str) -> tuple[Verdict, Any, str] | None:
    with session_scope() as session:
        cached = session.execute(
            select(InvestigationRecord).where(InvestigationRecord.fingerprint == fingerprint)
        ).scalar_one_or_none()
        if cached is None:
            return None
        cached.reused += 1
        return _verdict_of(cached), cached.id, cached.model


def _verdict_of(cached: InvestigationRecord) -> Verdict:
    return Verdict(
        signals={
            name: Signal(
                value=data.get("value", "unknown"),
                confidence=float(data.get("confidence") or 0.0),
                evidence=list(data.get("evidence") or []),
            )
            for name, data in (cached.signals or {}).items()
        },
        verdict=cached.verdict,
        verdict_confidence=cached.verdict_confidence,
        rationale=cached.rationale or "",
        uncertainties=list(cached.uncertainties or []),
        corrections=list(cached.corrections or []),
    )


def _store(context: dict[str, Any], result) -> Any:
    verdict = result.verdict
    with session_scope() as session:
        stored = InvestigationRecord(
            fingerprint=context["fingerprint"],
            vulnerability_id=context["vulnerability_id"],
            advisory_revision=context["advisory_revision"],
            verdict=verdict.verdict,
            verdict_confidence=verdict.verdict_confidence,
            signals={
                name: {"value": s.value, "confidence": s.confidence, "evidence": s.evidence}
                for name, s in verdict.signals.items()
            },
            rationale=verdict.rationale,
            uncertainties=verdict.uncertainties,
            corrections=verdict.corrections,
            model=result.model,
            prompt_hash=result.prompt_hash,
            tool_calls=result.tool_calls,
            prompt_tokens=result.prompt_tokens,
            completion_tokens=result.completion_tokens,
            duration_ms=result.duration_ms,
            consumed_evidence_ids=context["consumed_evidence_ids"],
        )
        session.add(stored)
        session.flush()
        return stored.id


def _apply(
    finding_id: str,
    verdict: Verdict,
    *,
    model: str,
    investigation_id: Any,
    tokens: int,
    from_cache: bool,
    advisory_revision: int,
) -> dict[str, Any]:
    with session_scope() as session:
        finding = session.execute(
            select(Finding)
            .where(Finding.id == finding_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if finding is None:
            return {}
        vulnerability = session.get(Vulnerability, finding.vulnerability_id)
        current = vulnerability.revision if vulnerability is not None else None
        revised = current != advisory_revision or finding.advisory_revision != advisory_revision
        if finding.state != "investigating" or revised:
            return _discard(
                session, finding, verdict, model=model,
                revised=revised, advisory_revision=advisory_revision,
            )

        risk = score(signals_for(session, finding, verdict))

        _notify_if_worth_it(session, finding, verdict, risk)

        finding.risk_score = risk.value
        finding.risk_band = str(risk.band)
        finding.confidence = verdict.verdict_confidence
        finding.investigation_id = investigation_id
        finding.state = state_for(verdict.verdict, malicious=_is_malware(session, finding))
        finding.state_changed_at = datetime.now(UTC)
        finding.last_evaluated_at = datetime.now(UTC)

        _attach(session, finding, verdict, risk, model=model)
        _queue_compromise_assessment(session, finding)

        record(
            session,
            actor=f"model:{model}",
            action="FINDING_INVESTIGATED",
            subject=f"finding:{finding.id}",
            detail={
                "verdict": verdict.verdict,
                "confidence": round(verdict.verdict_confidence, 3),
                "band": str(risk.band),
                "score": risk.value,
                "corrections": verdict.corrections,
                "tokens": tokens,
                "from_cache": from_cache,
            },
        )
        publish(session, topic="findings", subject_id=str(finding.id))

        return {
            "verdict": verdict.verdict,
            "band": str(risk.band),
            "score": risk.value,
            "corrections": len(verdict.corrections),
        }


def _queue_compromise_assessment(session: Any, finding: Finding) -> None:
    from athena.investigation.compromise import enqueue_automated_assessments

    session.flush()
    enqueue_automated_assessments(session, finding_id=finding.id)


def _discard(
    session: Any,
    finding: Finding,
    verdict: Verdict,
    *,
    model: str,
    revised: bool,
    advisory_revision: int,
) -> dict[str, Any]:
    reset = finding.state == "investigating"
    if reset:
        finding.state = "discovered"
        finding.state_changed_at = datetime.now(UTC)
    record(
        session,
        actor=f"model:{model}",
        action="INVESTIGATION_DISCARDED",
        subject=f"finding:{finding.id}",
        detail={
            "verdict": verdict.verdict,
            "reason": "advisory revised" if revised else f"finding is now {finding.state}",
            "investigated_revision": advisory_revision,
            "returned_to_discovered": reset,
        },
    )
    if reset:
        publish(session, topic="findings", subject_id=str(finding.id))
    return {"verdict": verdict.verdict, "discarded": True}


_WORTH_TELLING = {"critical", "high", "medium"}


def _notify_if_worth_it(session, finding: Finding, verdict: Verdict, risk) -> None:
    from athena.db.models import Asset, Vulnerability
    from athena.notify import emit

    band = str(risk.band)
    if band not in _WORTH_TELLING:
        return
    was = finding.risk_band
    if was == band or (was in _WORTH_TELLING and _RANK.get(was, 0) >= _RANK.get(band, 0)):
        return

    asset = session.get(Asset, finding.asset_id)
    vulnerability = session.get(Vulnerability, finding.vulnerability_id)
    urgent = bool(vulnerability and vulnerability.kev) or band == "critical"

    emit(
        session,
        kind="finding.assessed",
        group_key=f"finding.assessed:{finding.vulnerability_id}",
        title=f"{finding.vulnerability_id} scored {band}",
        body=(vulnerability.summary or "")[:400] if vulnerability else "",
        subject=asset.display_name if asset else None,
        urgency="urgent" if urgent else "routine",
    )


_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


def _attach(session, finding: Finding, verdict: Verdict, risk, *, model: str) -> None:
    session.query(Evidence).filter(
        Evidence.finding_id == finding.id,
        Evidence.kind.in_(("model_claim", "verdict", "uncertainty",
                           "grounding_correction", "risk")),
    ).delete(synchronize_session=False)

    def add(kind: str, claim: str, value: dict[str, Any]) -> None:
        blob = json.dumps(value, sort_keys=True, default=str)
        session.add(
            Evidence(
                finding_id=finding.id, kind=kind, claim=claim, value=value,
                source_ref=f"model:{model}",
                content_hash=hashlib.sha256(blob.encode()).hexdigest(),
            )
        )

    for name, signal in verdict.signals.items():
        if signal.value == "unknown" and signal.confidence == 0.0 and not signal.evidence:
            continue
        add("model_claim", f"{name.replace('_', ' ')}: {signal.value}",
            {"confidence": signal.confidence, "evidence": signal.evidence})

    add("verdict", verdict.rationale or verdict.verdict,
        {"verdict": verdict.verdict, "confidence": verdict.verdict_confidence})

    for uncertainty in verdict.uncertainties:
        add("uncertainty", uncertainty, {})

    for correction in verdict.corrections:
        add("grounding_correction", correction, {})

    add("risk", f"Scored {risk.value} ({risk.band})", risk.explain())


def signals_for(session, finding: Finding, verdict: Verdict) -> Signals:
    asset = session.get(Asset, finding.asset_id)
    vulnerability = session.get(Vulnerability, finding.vulnerability_id)
    component = session.get(Component, finding.component_id)
    scope = session.execute(
        select(AssetComponent.scope).where(
            AssetComponent.asset_id == finding.asset_id,
            AssetComponent.component_id == finding.component_id,
        )
    ).scalars().first()
    running = _running(verdict)
    if running is not True and component is not None and _listening(
        session, asset_id=finding.asset_id, name=component.name
    ):
        running = True

    return Signals(
        cvss_score=vulnerability.cvss_score if vulnerability else None,
        severity=vulnerability.severity if vulnerability else None,
        kev=bool(vulnerability and vulnerability.kev),
        epss=vulnerability.epss_score if vulnerability else None,
        exploit_public=bool(vulnerability and vulnerability.exploit_public),
        exposure=asset.exposure if asset else "unknown",
        service_running=running,
        component_role=component_role(component.ecosystem if component else None, scope),
        tier=asset.tier if asset else "unknown",
        criticality=asset.criticality if asset else None,
        reachable_in_code=_reach(verdict.signal_value("reachable_in_code")),
        match_confidence=finding.match_confidence,
        verdict_confidence=verdict.verdict_confidence,
        verdict=verdict.verdict,
        fix_available=bool(finding.fixed_version),
        fix_requires_entitlement=(finding.fix_channel or "standard") != "standard",
        malicious=bool(vulnerability and vulnerability.malicious),
        untrusted_instructions=verdict.signal_value("untrusted_instructions") is True,
        indicator_match=_telemetry(verdict.signal_value("indicator_match")),
        exploitation_events=_telemetry(verdict.signal_value("exploitation_events")),
    )


def system_facts(
    session, *, asset_id: Any, component_id: Any, vulnerability_id: str
) -> dict[str, Any]:
    reachability = reachability_for(
        session, asset_id=asset_id, component_id=component_id,
        vulnerability_id=vulnerability_id,
    )
    indicators = indicator_source().lookup(
        session, asset_id=str(asset_id), vulnerability_id=vulnerability_id
    )
    events = event_source().query(
        session, asset_id=str(asset_id), vulnerability_id=vulnerability_id,
        limit=MAX_ROWS,
    )
    tool_text = screen(
        {
            "get_asset": get_asset(session, asset_id=asset_id),
            "get_component": get_component(session, component_id=component_id),
            "list_listening_ports": list_listening_ports(session, asset_id=asset_id),
            "get_reachability": reachability,
            "lookup_indicator": indicators,
            "query_events": events,
        },
        source="tool_text",
    )
    return {
        "tool_text": screening_key(tool_text, str(asset_id)),
        "reachability": reachability["status"],
        "indicator_match": outcome(indicators, key="sightings"),
        "exploitation_events": outcome(events, key="events"),
    }


def _telemetry(value: Any) -> str:
    return value if value in (FOUND, NOT_FOUND) else UNKNOWN


def _listening(session, *, asset_id: Any, name: str) -> bool:
    wanted = (name or "").strip().lower()
    if not wanted:
        return False
    services = session.execute(
        select(Asset.display_name, Asset.attributes)
        .join(AssetEdge, AssetEdge.src_id == Asset.id)
        .where(AssetEdge.dst_id == asset_id, Asset.kind == "service")
        .limit(200)
    ).all()
    for display_name, attributes in services:
        process = str((attributes or {}).get("process") or "").strip().lower()
        if wanted in (process, str(display_name or "").strip().lower()):
            return True
    return False


def _running(verdict: Verdict) -> bool | None:
    signal = verdict.signals.get("service_running")
    if signal is None:
        return None
    if signal.value is not False:
        return _tri(signal.value)
    if signal.downgraded or not signal.evidence:
        return None
    return False


def _tri(value: Any) -> bool | None:
    if value is True or value is False:
        return value
    return None


def _reach(value: Any) -> str:
    if isinstance(value, str) and value in {
        "confirmed", "likely", "unknown", "unlikely", "no"
    }:
        return value
    if value is True:
        return "likely"
    if value is False:
        return "unlikely"
    return "unknown"


@handler("triage.finding")
def triage_finding(payload: dict[str, Any]) -> dict[str, Any]:
    from athena.investigation.triage import triage

    finding_id = payload["finding_id"]
    context = _load_for_triage(finding_id)
    if context is None:
        return {"status": "skipped"}

    from athena.control import Halted, is_investigation_blocked, lock_controls

    with session_scope() as session:
        if is_investigation_blocked(session, uuid.UUID(str(finding_id))):
            raise Halted("investigation is halted or paused; triage waits for resume")

    outcome = triage(context["facts"])

    with session_scope() as session:
        finding = session.get(Finding, finding_id)
        if finding is None:
            return {"status": "gone"}

        lock_controls(session, exclusive=False)
        if is_investigation_blocked(session, finding.id):
            raise Halted("investigation was halted or paused during triage; verdict not recorded")
        job_id = payload.get("job_id")
        if job_id is not None:
            still_open = session.execute(
                text("SELECT 1 FROM job WHERE id = :id AND finished_at IS NULL"),
                {"id": job_id},
            ).first()
            if still_open is None:
                return {"status": "cancelled"}

        finding.triage_disposition = outcome.disposition
        finding.triage_reason = outcome.reason
        finding.triage_confidence = outcome.confidence
        finding.triaged_at = datetime.now(UTC)

        _add_evidence(
            session, finding,
            kind="triage",
            claim=f"Triaged as {outcome.disposition}: {outcome.reason}",
            value={
                "disposition": outcome.disposition,
                "confidence": outcome.confidence,
                "forced_by_policy": outcome.forced,
                "tokens": outcome.tokens,
            },
            source="triage",
        )

        if outcome.disposition == "investigate":
            from athena.queue import enqueue

            enqueue(
                session,
                kind="investigate.finding",
                key=str(finding.id),
                payload={"finding_id": str(finding.id)},
                priority=5,
            )

        record(
            session,
            actor="system:triage",
            action="FINDING_TRIAGED",
            subject=f"finding:{finding.id}",
            detail={
                "disposition": outcome.disposition,
                "confidence": round(outcome.confidence, 3),
                "forced": outcome.forced,
                "tokens": outcome.tokens,
            },
        )

    return {
        "status": "triaged",
        "disposition": outcome.disposition,
        "confidence": round(outcome.confidence, 3),
        "forced": outcome.forced,
        "tokens": outcome.tokens,
    }


def _load_for_triage(finding_id: str) -> dict[str, Any] | None:
    with session_scope() as session:
        finding = session.get(Finding, finding_id)
        if finding is None or finding.kind != VULNERABILITY:
            return None
        if finding.state != "discovered":
            return None
        if finding.triage_disposition is not None:
            return None

        asset = session.get(Asset, finding.asset_id)
        component = session.get(Component, finding.component_id)
        vulnerability = session.get(Vulnerability, finding.vulnerability_id)
        if not (asset and component and vulnerability):
            return None
        if not match_is_current(finding, vulnerability):
            return None

        return {
            "facts": {
                "asset": {
                    "name": asset.display_name, "kind": asset.kind, "tier": asset.tier,
                    "exposure": asset.exposure,
                    "os": asset.attributes.get("os_version"),
                },
                "component": {
                    "name": component.name, "version": component.version,
                    "ecosystem": component.ecosystem,
                },
                "advisory": {
                    "id": vulnerability.id,
                    "summary": (vulnerability.summary or "")[:600],
                    "severity": vulnerability.severity,
                    "cvss": vulnerability.cvss_score,
                    "epss": vulnerability.epss_score,
                    "known_exploited": vulnerability.kev,
                    **({"malicious": True} if vulnerability.malicious else {}),
                },
                "fix": {
                    "fixed_version": finding.fixed_version,
                    "channel": finding.fix_channel,
                },
            }
        }


def _add_evidence(session, finding, *, kind: str, claim: str, value: dict, source: str) -> None:
    blob = json.dumps(value, sort_keys=True, default=str)
    session.query(Evidence).filter(
        Evidence.finding_id == finding.id, Evidence.kind == kind
    ).delete(synchronize_session=False)
    session.add(
        Evidence(
            finding_id=finding.id, kind=kind, claim=claim, value=value,
            source_ref=source,
            content_hash=hashlib.sha256(blob.encode()).hexdigest(),
        )
    )


DETECTION_OPEN_STATES = ("discovered", "investigating", "confirmed", "regressed")


@handler("investigate.detection")
def investigate_detection(payload: dict[str, Any]) -> dict[str, Any]:
    from athena.control import Halted, is_investigation_blocked
    from athena.detection.investigation import (
        CONTEXT_KIND,
        CONTEXT_SOURCE,
        assemble,
        claim_of,
        notify,
    )

    finding_id = uuid.UUID(str(payload["finding_id"]))
    with session_scope() as session:
        if is_investigation_blocked(session, finding_id):
            raise Halted("investigation is halted or paused; the detection waits for resume")
        finding = session.execute(
            select(Finding).where(Finding.id == finding_id).with_for_update()
        ).scalar_one_or_none()
        if finding is None or finding.kind != "detection":
            return {"status": "skipped"}
        if finding.state not in DETECTION_OPEN_STATES:
            return {"status": "skipped", "reason": f"finding is {finding.state}"}
        value = assemble(session, finding)
        _add_evidence(
            session,
            finding,
            kind=CONTEXT_KIND,
            claim=claim_of(value),
            value=value,
            source=CONTEXT_SOURCE,
        )
        notify(session, finding, value)
        record(
            session,
            actor="system:detection",
            action="DETECTION_INVESTIGATED",
            subject=f"finding:{finding.id}",
            detail={
                "events": len(value["events"]),
                "events_missing": value["events_missing"],
                "events_complete": value["events_complete"],
                "screen_flagged_events": value["screen_flagged_events"],
                "techniques": [t["id"] for t in value["techniques"]],
            },
        )
        publish(session, topic="findings", subject_id=str(finding.id))
    return {
        "status": "investigated",
        "events": len(value["events"]),
        "events_complete": value["events_complete"],
    }
