from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from sqlalchemy import select, text

import athena.investigation.loop as loop
import athena.workers.investigate as worker
from athena.control import Halted, set_halt
from athena.db.base import session_scope
from athena.db.models import (
    Asset,
    AuditEvent,
    Component,
    EvidenceRequestRecord,
    Finding,
    InvestigationMandate,
    Job,
    Vulnerability,
)
from athena.investigation.mandate import issue_narrowed
from athena.investigation.tools import TOOL_DESCRIPTIONS
from athena.queue import enqueue
from evals.mandate_signer import InProcessSigner
from tests.mandate_signer import InMemoryMandateSigner

pytestmark = pytest.mark.usefixtures("engine")

QUERY = "listening_sockets_by_process"


@pytest.fixture
def finding_id():
    vid = f"CVE-2099-{uuid.uuid4().int % 10**9}"
    now = datetime.now(UTC)
    with session_scope() as session:
        session.add(Vulnerability(id=vid, content_hash=f"h{vid}", revision=1, cvss_score=9.8))
        asset = Asset(
            kind="host",
            identity_key=f"h-{uuid.uuid4().hex}",
            display_name="h",
            tier="production",
            exposure="internet",
        )
        component = Component(ecosystem="pypi", name=f"p-{uuid.uuid4().hex[:6]}", version="1.0")
        session.add_all([asset, component])
        session.flush()
        finding = Finding(
            group_key=vid,
            vulnerability_id=vid,
            asset_id=asset.id,
            component_id=component.id,
            state="discovered",
            match_method="purl_exact_range",
            match_confidence=0.95,
            fixed_version="2.0",
            advisory_revision=1,
            first_seen=now,
            state_changed_at=now,
        )
        session.add(finding)
        session.flush()
        ids = (finding.id, asset.id, component.id, vid)
    yield ids[0]
    with session_scope() as session:
        session.execute(
            text("DELETE FROM job WHERE payload->>'finding_id' = :f"), {"f": str(ids[0])}
        )
        session.execute(text("DELETE FROM finding WHERE id = :id"), {"id": ids[0]})
        session.execute(text("DELETE FROM asset WHERE id = :id"), {"id": ids[1]})
        session.execute(text("DELETE FROM component WHERE id = :id"), {"id": ids[2]})
        session.execute(text("DELETE FROM vulnerability WHERE id = :id"), {"id": ids[3]})


@pytest.fixture
def model(monkeypatch):
    calls: list[dict] = []
    replies: list[dict] = []

    def complete_json(**kwargs):
        calls.append(kwargs)
        reply = replies.pop(0) if replies else _verdict()
        return reply, SimpleNamespace(prompt_tokens=1, completion_tokens=1, model="fake")

    monkeypatch.setattr(loop, "complete_json", complete_json)
    monkeypatch.setattr(worker, "_notify_if_worth_it", lambda *a, **kw: None)
    return SimpleNamespace(calls=calls, replies=replies)


@pytest.fixture
def scopes(monkeypatch):
    seen: list = []
    real = worker.investigate

    def capturing(*args, **kwargs):
        seen.append(kwargs.get("scope"))
        return real(*args, **kwargs)

    monkeypatch.setattr(worker, "investigate", capturing)
    return seen


@pytest.fixture
def in_process(monkeypatch):
    signer = InProcessSigner()
    monkeypatch.setattr(worker, "mandate_signer", signer.signer)
    monkeypatch.setattr(worker, "mandate_verifier", signer.verifier)
    return signer


@pytest.fixture
def unhalt():
    yield
    with session_scope() as session:
        set_halt(session, halted=False, reason=None, actor="test")


def _verdict() -> dict:
    signals = {
        name: {"value": "unknown", "confidence": 0.0, "evidence": []}
        for name in loop.VERDICT_SCHEMA["properties"]["signals"]["properties"]
    }
    return {
        "signals": signals,
        "verdict": "uncertain",
        "verdict_confidence": 0.4,
        "rationale": "not settled",
        "uncertainties": ["unclear"],
    }


def _actions(finding_id, *names: str) -> list[AuditEvent]:
    with session_scope() as session:
        return list(
            session.execute(
                select(AuditEvent)
                .where(
                    AuditEvent.action.in_(names),
                    AuditEvent.subject == f"finding:{finding_id}",
                )
                .order_by(AuditEvent.seq)
            ).scalars()
        )


def _state(finding_id) -> str:
    with session_scope() as session:
        return session.get(Finding, finding_id).state


def _mandates(finding_id) -> list[InvestigationMandate]:
    with session_scope() as session:
        return list(
            session.execute(
                select(InvestigationMandate)
                .where(InvestigationMandate.finding_id == finding_id)
                .order_by(InvestigationMandate.issued_at)
            ).scalars()
        )


def test_an_investigation_runs_under_the_signed_mandates_scope(
    finding_id, model, scopes, in_process
):
    outcome = worker.investigate_finding({"finding_id": str(finding_id)})

    assert outcome["status"] == "investigated"
    [row] = _mandates(finding_id)
    [scope] = scopes
    assert scope.mandate_id == str(row.mandate_id)
    assert scope.allowed_tools == frozenset(TOOL_DESCRIPTIONS)
    assert len(in_process.requests) == 1
    assert in_process.requests[0] == row.canonical_body.encode()
    [issued] = _actions(finding_id, "MANDATE_ISSUED")
    assert issued.detail["mandate_id"] == str(row.mandate_id)
    with session_scope() as session:
        signed = session.execute(
            select(AuditEvent).where(
                AuditEvent.action == "MANDATE_SIGNED",
                AuditEvent.detail["mandate_id"].astext == str(row.mandate_id),
            )
        ).scalar_one()
    assert signed.actor == "signer"
    assert len(model.calls) == 1


class _Unconfigured(InProcessSigner):
    def __init__(self) -> None:
        super().__init__()
        self.service.mandate_key = None


def _refusing(monkeypatch):
    signer = _Unconfigured()
    monkeypatch.setattr(worker, "mandate_signer", signer.signer)
    monkeypatch.setattr(worker, "mandate_verifier", signer.verifier)
    return "no mandate key is configured"


def _signed_by_another_key(monkeypatch):
    pinned = InMemoryMandateSigner()
    other = InMemoryMandateSigner(key_id=pinned.key_id)
    monkeypatch.setattr(worker, "mandate_signer", lambda: other)
    monkeypatch.setattr(worker, "mandate_verifier", pinned.verifier)
    return "signature does not verify"


def _no_public_key(monkeypatch):
    from athena.config import get_settings
    from athena.investigation.mandate import MandateVerifier

    monkeypatch.setattr(get_settings(), "mandate_public_key_file", None)
    monkeypatch.setattr(worker, "mandate_verifier", MandateVerifier.from_settings)
    return "No mandate public key"


def _unreachable(monkeypatch):
    from athena.signing.client import SignerError

    class Down:
        def sign(self, body):
            raise SignerError(502, "the signer is unreachable: ConnectError")

    monkeypatch.setattr(worker, "mandate_signer", Down)
    return "unreachable"


@pytest.mark.parametrize(
    "break_the_mandate", [_refusing, _signed_by_another_key, _no_public_key, _unreachable]
)
def test_a_refused_or_invalid_mandate_skips_the_model(
    finding_id, model, scopes, monkeypatch, break_the_mandate
):
    reason = break_the_mandate(monkeypatch)

    outcome = worker.investigate_finding({"finding_id": str(finding_id)})

    assert outcome["status"] == "inconclusive"
    assert reason in outcome["reason"]
    assert model.calls == []
    assert scopes == []
    assert _mandates(finding_id) == []
    assert _state(finding_id) == "discovered"
    [rejected] = _actions(finding_id, "MANDATE_REJECTED")
    assert reason in rejected.detail["reason"]


def test_a_mandate_that_verifies_but_was_never_recorded_skips_the_model(
    finding_id, model, scopes, monkeypatch
):
    import athena.investigation.mandate as mandates

    monkeypatch.setattr(mandates, "_is_recorded", lambda session, mandate: False)

    outcome = worker.investigate_finding({"finding_id": str(finding_id)})

    assert outcome["status"] == "inconclusive"
    assert "never recorded" in outcome["reason"]
    assert model.calls == []
    assert _state(finding_id) == "discovered"
    assert len(_actions(finding_id, "MANDATE_REJECTED")) == 1


def test_a_narrower_mandate_narrows_what_the_loop_offers(
    finding_id, model, scopes, test_mandate_signer, monkeypatch
):
    real_request = worker.request_mandate

    def narrowed(session, finding, *, signer, verifier, **kwargs):
        parent = real_request(session, finding, signer=signer, verifier=verifier, **kwargs)
        return issue_narrowed(
            session,
            parent,
            signer=signer,
            verifier=verifier,
            actor="system:test",
            allowed_tools={"get_asset"},
            evidence_ids={QUERY},
            max_evidence_requests=1,
        )

    monkeypatch.setattr(worker, "request_mandate", narrowed)
    monkeypatch.setattr(
        worker, "evidence_grant", lambda session, **kw: (frozenset({QUERY, "cron_entries"}), 3)
    )
    with session_scope() as session:
        asset_id = str(session.get(Finding, finding_id).asset_id)
    model.replies.extend(
        [
            {"tool": "get_component", "arguments": {"component_id": "x"}},
            {"evidence_request": {"query_id": QUERY, "asset_id": asset_id}},
            _verdict(),
        ]
    )

    outcome = worker.investigate_finding({"finding_id": str(finding_id)})

    assert outcome["status"] == "investigated"
    parent, child = _mandates(finding_id)
    assert child.parent_mandate_id == parent.mandate_id
    [scope] = scopes
    assert scope.mandate_id == str(child.mandate_id)
    assert scope.allowed_tools == frozenset({"get_asset"})
    assert scope.evidence_ids == frozenset({QUERY})
    first = model.calls[0]
    [tool_choice] = [
        option for option in first["schema"]["anyOf"] if "tool" in option.get("properties", {})
    ]
    assert tool_choice["properties"]["tool"]["enum"] == ["get_asset"]
    assert "- get_asset:" in first["prompt"]
    assert "- get_component:" not in first["prompt"]
    assert "(at most 1)" in first["prompt"]
    assert "cron_entries" not in first["prompt"]
    denied = _actions(finding_id, "TOOL_CALL_DENIED")
    assert [d.detail["tool"] for d in denied] == ["get_component"]
    with session_scope() as session:
        [filed] = session.execute(
            select(EvidenceRequestRecord).where(EvidenceRequestRecord.finding_id == finding_id)
        ).scalars()
    assert filed.mandate_id == str(child.mandate_id)


def test_a_halt_holds_the_investigation_before_any_mandate_is_requested(
    finding_id, model, in_process, unhalt
):
    with session_scope() as session:
        set_halt(session, halted=True, reason="drill", actor="user:test")

    with pytest.raises(Halted):
        worker.investigate_finding({"finding_id": str(finding_id)})

    assert in_process.requests == []
    assert model.calls == []
    assert _state(finding_id) == "discovered"


def test_a_signer_halt_keeps_the_job_queued(finding_id, model, in_process, unhalt, monkeypatch):
    import athena.control as control
    import athena.workers.worker as runner

    with session_scope() as session:
        job = enqueue(
            session,
            kind="investigate.finding",
            key=f"mandate-halt-{finding_id}",
            payload={"finding_id": str(finding_id)},
        )
        job.attempts = 1
        job_id = job.id
        set_halt(session, halted=True, reason="drill", actor="user:test")
    monkeypatch.setattr(control, "is_investigation_blocked", lambda session, fid: False)
    monkeypatch.setattr(runner, "claim", lambda session, **kw: session.get(Job, job_id))

    assert runner._run_one() is True

    with session_scope() as session:
        held = session.get(Job, job_id)
        assert held.finished_at is None
        assert held.attempts == 0
        assert held.run_after > datetime.now(UTC)
        assert held.last_error is None
    assert len(in_process.requests) == 1
    assert model.calls == []
    assert _mandates(finding_id) == []
    assert _state(finding_id) == "discovered"
    [rejected] = _actions(finding_id, "MANDATE_REJECTED")
    assert "halted" in rejected.detail["reason"]
