from __future__ import annotations

import json
import uuid
from dataclasses import fields
from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from athena.config import get_settings
from athena.db.models import AuditEvent, Finding, InvestigationMandate
from athena.investigation import mandate as mandates
from athena.investigation.loop import MAX_CALLS_PER_TOOL, MAX_TOOL_CALLS
from athena.investigation.mandate import (
    BODY_FIELDS,
    BUDGET_FIELDS,
    SET_FIELDS,
    Mandate,
    MandateKeyUnavailable,
    MandateRejected,
    MandateVerifier,
    MandateWidened,
    issue_narrowed,
    narrow,
    request_mandate,
    scope_for_investigation,
)
from athena.investigation.tools import TOOL_DESCRIPTIONS
from athena.llm.policy import InvestigationScope
from tests.mandate_signer import InMemoryMandateSigner

NOW = datetime(2026, 12, 21, 10, 0, 0, tzinfo=UTC)
ASSET = "aaaaaaaa-1111-4111-8111-111111111111"
COMPONENT = "33333333-3333-4333-8333-333333333333"
VULN = "CVE-2026-0001"


def _clock(moment: datetime = NOW):
    return lambda: moment


def _body(**overrides) -> dict:
    body = {
        "mandate_id": str(uuid.uuid4()),
        "finding_id": str(uuid.uuid4()),
        "asset_ids": [ASSET],
        "component_ids": [COMPONENT],
        "vulnerability_ids": [VULN],
        "allowed_tools": sorted(TOOL_DESCRIPTIONS),
        "evidence_ids": ["listening_ports", "process_tree"],
        "max_calls": 8,
        "max_calls_per_tool": 3,
        "max_evidence_requests": 2,
        "issued_at": NOW.isoformat(),
        "expires_at": (NOW + timedelta(minutes=15)).isoformat(),
        "parent_mandate_id": None,
        "key_id": "",
    }
    body.update(overrides)
    return body


def _signed(signer: InMemoryMandateSigner, **overrides) -> Mandate:
    mandate = Mandate.from_body(_body(key_id=signer.key_id, **overrides))
    signature, _ = signer.sign(mandate.canonical_body())
    return mandate.signed(signature)


@pytest.fixture
def signer() -> InMemoryMandateSigner:
    return InMemoryMandateSigner()


@pytest.fixture
def verifier(signer) -> MandateVerifier:
    return signer.verifier(clock=_clock())


def test_the_canonical_body_is_sorted_compact_json_without_the_signature(signer):
    mandate = _signed(signer)
    raw = mandate.canonical_body()
    parsed = json.loads(raw)
    assert set(parsed) == BODY_FIELDS
    assert "signature" not in parsed
    assert raw == json.dumps(parsed, sort_keys=True, separators=(",", ":")).encode()
    assert parsed["evidence_ids"] == ["listening_ports", "process_tree"]
    assert parsed["issued_at"] == "2026-12-21T10:00:00+00:00"


def test_a_signed_mandate_round_trips_through_its_canonical_body(signer, verifier):
    mandate = _signed(signer)
    again = Mandate.from_canonical(mandate.canonical_body(), mandate.signature)
    assert again == mandate
    assert again.signature == mandate.signature
    assert verifier.verify(again) is again


def test_times_in_other_zones_are_normalised_to_utc(signer):
    plus_two = NOW.astimezone(timezone(timedelta(hours=2)))
    mandate = _replace(Mandate.from_body(_body(key_id=signer.key_id)), issued_at=plus_two)
    assert json.loads(mandate.canonical_body())["issued_at"] == "2026-12-21T10:00:00+00:00"


def test_a_mandate_signed_by_another_key_is_rejected(signer):
    mandate = _signed(signer)
    other = InMemoryMandateSigner(key_id=signer.key_id)
    with pytest.raises(MandateRejected, match="signature does not verify"):
        other.verifier(key_id=signer.key_id, clock=_clock()).verify(mandate)


def test_a_mandate_naming_an_untrusted_key_id_is_rejected(signer):
    mandate = _signed(signer)
    with pytest.raises(MandateRejected, match="does not trust"):
        signer.verifier(key_id="someone-else", clock=_clock()).verify(mandate)


@pytest.mark.parametrize(
    "tamper",
    [
        {"asset_ids": frozenset({ASSET, "bbbbbbbb-1111-4111-8111-111111111111"})},
        {"allowed_tools": frozenset({*TOOL_DESCRIPTIONS, "run_shell"})},
        {"evidence_ids": frozenset({"listening_ports", "process_tree", "shadow_file"})},
        {"max_calls": 80},
        {"max_evidence_requests": 9},
        {"expires_at": NOW + timedelta(minutes=50)},
        {"finding_id": str(uuid.uuid4())},
        {"parent_mandate_id": str(uuid.uuid4())},
    ],
)
def test_a_tampered_body_is_rejected(signer, verifier, tamper):
    mandate = _signed(signer)
    forged = Mandate(**{**{f.name: getattr(mandate, f.name) for f in fields(Mandate)}, **tamper})
    with pytest.raises(MandateRejected, match="signature does not verify"):
        verifier.verify(forged)


def test_an_unsigned_mandate_is_rejected(signer, verifier):
    with pytest.raises(MandateRejected, match="not signed"):
        verifier.verify(Mandate.from_body(_body(key_id=signer.key_id)))


def test_an_expired_mandate_is_rejected(signer):
    mandate = _signed(signer)
    late = signer.verifier(clock=_clock(NOW + timedelta(minutes=15)))
    with pytest.raises(MandateRejected, match="expired"):
        late.verify(mandate)


def test_a_mandate_from_the_future_beyond_the_skew_is_rejected(signer):
    mandate = _signed(signer)
    early = signer.verifier(clock=_clock(NOW - timedelta(seconds=31)))
    with pytest.raises(MandateRejected, match="in the future"):
        early.verify(mandate)


def test_a_mandate_within_the_clock_skew_is_accepted(signer):
    mandate = _signed(signer)
    assert signer.verifier(clock=_clock(NOW - timedelta(seconds=29))).verify(mandate)


def test_a_mandate_that_lives_too_long_is_rejected(signer):
    mandate = _signed(signer, expires_at=(NOW + timedelta(hours=2)).isoformat())
    with pytest.raises(MandateRejected, match="lifetime"):
        signer.verifier(clock=_clock()).verify(mandate)


def test_a_mandate_that_expires_before_it_is_issued_is_rejected(signer):
    mandate = _signed(signer, expires_at=NOW.isoformat())
    with pytest.raises(MandateRejected, match="expires before"):
        signer.verifier(clock=_clock()).verify(mandate)


def test_a_verifier_with_a_naive_clock_refuses():
    signer = InMemoryMandateSigner()
    mandate = _signed(signer)
    with pytest.raises(MandateRejected, match="timezone"):
        signer.verifier(clock=lambda: datetime(2026, 12, 21, 10, 0)).verify(mandate)


@pytest.mark.parametrize(
    "overrides",
    [
        {"asset_ids": [ASSET, COMPONENT]},
        {"evidence_ids": ["a", "a"]},
        {"issued_at": "2026-12-21T10:00:00Z"},
        {"issued_at": "2026-12-21T10:00:00"},
        {"max_calls": -1},
        {"max_calls": True},
        {"max_calls": "8"},
        {"mandate_id": "not-a-uuid"},
        {"mandate_id": str(uuid.uuid4()).upper()},
        {"finding_id": ""},
        {"allowed_tools": "get_asset"},
        {"allowed_tools": [7]},
        {"key_id": ""},
        {"smuggled": True},
    ],
)
def test_a_body_that_is_not_canonical_or_well_formed_is_rejected(overrides):
    with pytest.raises(MandateRejected):
        Mandate.from_body(_body(**{"key_id": "k", **overrides}))


@pytest.mark.parametrize("missing", sorted(BODY_FIELDS))
def test_a_body_missing_any_field_is_rejected(missing):
    body = _body(key_id="k")
    del body[missing]
    with pytest.raises(MandateRejected, match="missing"):
        Mandate.from_body(body)


def test_canonical_bytes_with_extra_whitespace_are_rejected(signer):
    mandate = _signed(signer)
    loose = json.dumps(mandate.body(), sort_keys=True, indent=1)
    with pytest.raises(MandateRejected, match="canonical"):
        Mandate.from_canonical(loose, mandate.signature)


def test_to_scope_matches_the_policy_contract(signer):
    mandate = _signed(signer)
    scope = mandate.to_scope()
    assert scope == InvestigationScope(
        asset_ids=frozenset({ASSET}),
        component_ids=frozenset({COMPONENT}),
        vulnerability_ids=frozenset({VULN}),
        allowed_tools=frozenset(TOOL_DESCRIPTIONS),
        max_calls=8,
        max_calls_per_tool=3,
        evidence_ids=frozenset({"listening_ports", "process_tree"}),
        max_evidence_requests=2,
        mandate_id=mandate.mandate_id,
    )


def test_the_scope_contract_fields_default_so_old_callers_still_work():
    scope = InvestigationScope.for_finding(
        asset_id=ASSET,
        component_id=COMPONENT,
        vulnerability_id=VULN,
        allowed_tools=TOOL_DESCRIPTIONS,
        max_calls=8,
    )
    assert scope.evidence_ids == frozenset()
    assert scope.max_evidence_requests == 0
    assert scope.mandate_id is None
    given = InvestigationScope.for_finding(
        asset_id=ASSET,
        component_id=COMPONENT,
        vulnerability_id=VULN,
        allowed_tools=TOOL_DESCRIPTIONS,
        max_calls=8,
        evidence_ids=("listening_ports",),
        max_evidence_requests=1,
        mandate_id="m",
    )
    assert (given.evidence_ids, given.max_evidence_requests, given.mandate_id) == (
        frozenset({"listening_ports"}),
        1,
        "m",
    )


def test_narrowing_yields_an_unsigned_child_that_records_its_parent(signer):
    parent = _signed(signer)
    child = narrow(
        parent,
        now=NOW + timedelta(minutes=1),
        allowed_tools={"get_asset"},
        evidence_ids=set(),
        max_calls=2,
        expires_at=NOW + timedelta(minutes=5),
    )
    assert child.signature is None
    assert child.parent_mandate_id == parent.mandate_id
    assert child.mandate_id != parent.mandate_id
    assert child.finding_id == parent.finding_id
    assert child.key_id == parent.key_id
    assert child.allowed_tools == frozenset({"get_asset"})
    assert child.evidence_ids == frozenset()
    assert child.max_calls == 2
    assert child.max_calls_per_tool == parent.max_calls_per_tool
    assert child.asset_ids == parent.asset_ids
    assert child.issued_at == NOW + timedelta(minutes=1)
    assert child.expires_at == NOW + timedelta(minutes=5)


def test_narrowing_with_no_changes_keeps_the_parent_scope(signer):
    parent = _signed(signer)
    child = narrow(parent, now=NOW)
    assert child.to_scope().allowed_tools == parent.allowed_tools
    assert child.expires_at == parent.expires_at


WIDER = {
    "asset_ids": {ASSET, "bbbbbbbb-1111-4111-8111-111111111111"},
    "component_ids": {COMPONENT, "cccccccc-1111-4111-8111-111111111111"},
    "vulnerability_ids": {VULN, "CVE-2026-9999"},
    "allowed_tools": {"get_asset", "run_shell"},
    "evidence_ids": {"listening_ports", "shadow_file"},
}


@pytest.mark.parametrize("name", SET_FIELDS)
def test_narrowing_refuses_to_widen_any_set(signer, name):
    with pytest.raises(MandateWidened, match=name):
        narrow(_signed(signer), now=NOW, **{name: WIDER[name]})


@pytest.mark.parametrize("name", BUDGET_FIELDS)
def test_narrowing_refuses_to_raise_any_budget(signer, name):
    parent = _signed(signer)
    with pytest.raises(MandateWidened, match=name):
        narrow(parent, now=NOW, **{name: getattr(parent, name) + 1})


@pytest.mark.parametrize("name", BUDGET_FIELDS)
@pytest.mark.parametrize("value", [-1, True, "1", 1.0])
def test_narrowing_refuses_a_malformed_budget(signer, name, value):
    with pytest.raises(MandateWidened, match=name):
        narrow(_signed(signer), now=NOW, **{name: value})


def test_narrowing_refuses_a_later_expiry(signer):
    with pytest.raises(MandateWidened, match="expires_at"):
        narrow(_signed(signer), now=NOW, expires_at=NOW + timedelta(minutes=16))


def test_narrowing_refuses_a_naive_expiry(signer):
    with pytest.raises(MandateWidened, match="timezone"):
        narrow(_signed(signer), now=NOW, expires_at=datetime(2026, 12, 21, 10, 5))


def test_narrowing_an_expired_parent_is_refused(signer):
    with pytest.raises(MandateWidened, match="already have expired"):
        narrow(_signed(signer), now=NOW + timedelta(minutes=20))


@pytest.mark.parametrize(
    "name", ["finding_id", "mandate_id", "key_id", "parent_mandate_id", "issued_at", "signature"]
)
def test_narrowing_cannot_change_identity_fields(signer, name):
    with pytest.raises(MandateWidened, match=name):
        narrow(_signed(signer), now=NOW, **{name: str(uuid.uuid4())})


@pytest.mark.parametrize("value", ["get_asset", [7], None])
def test_narrowing_refuses_a_set_that_is_not_identifiers(signer, value):
    with pytest.raises(MandateWidened, match="allowed_tools"):
        narrow(_signed(signer), now=NOW, allowed_tools=value)


def test_the_public_key_is_read_from_the_configured_file(signer, tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    raw = tmp_path / "mandate.pub"
    raw.write_bytes(signer.public_key)
    pem = tmp_path / "mandate.pem"
    pem.write_bytes(
        Ed25519PublicKey.from_public_bytes(signer.public_key).public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
    )
    mandate = _signed(signer)
    for path in (raw, pem):
        monkeypatch.setattr(get_settings(), "mandate_public_key_file", str(path))
        assert MandateVerifier.from_settings(clock=_clock()).verify(mandate)


@pytest.mark.parametrize("content", [None, b"", b"not a key"])
def test_a_missing_or_malformed_public_key_is_unavailable(tmp_path, monkeypatch, content):
    path = tmp_path / "mandate.pub"
    if content is not None:
        path.write_bytes(content)
    monkeypatch.setattr(get_settings(), "mandate_public_key_file", str(path))
    with pytest.raises(MandateKeyUnavailable):
        MandateVerifier.from_settings()


def _finding() -> Finding:
    return Finding(
        id=uuid.uuid4(),
        asset_id=uuid.UUID(ASSET),
        component_id=uuid.UUID(COMPONENT),
        vulnerability_id=VULN,
    )


def _audit(session, action: str, finding: Finding) -> list[AuditEvent]:
    return list(
        session.execute(
            select(AuditEvent)
            .where(AuditEvent.action == action, AuditEvent.subject == f"finding:{finding.id}")
            .order_by(AuditEvent.seq)
        ).scalars()
    )


def _stored(session, mandate_id: str) -> InvestigationMandate | None:
    return session.get(InvestigationMandate, uuid.UUID(mandate_id))


def test_request_mandate_builds_from_the_finding_stores_and_audits(session, signer):
    finding = _finding()
    verifier = signer.verifier()
    mandate = request_mandate(session, finding, signer=signer, verifier=verifier)
    session.commit()

    assert mandate.finding_id == str(finding.id)
    assert mandate.asset_ids == frozenset({ASSET})
    assert mandate.component_ids == frozenset({COMPONENT})
    assert mandate.vulnerability_ids == frozenset({VULN})
    assert mandate.allowed_tools == frozenset(TOOL_DESCRIPTIONS)
    assert mandate.evidence_ids == frozenset()
    assert (mandate.max_calls, mandate.max_calls_per_tool, mandate.max_evidence_requests) == (
        MAX_TOOL_CALLS,
        MAX_CALLS_PER_TOOL,
        0,
    )
    assert mandate.key_id == verifier.key_id
    assert mandate.parent_mandate_id is None
    assert signer.bodies == [mandate.canonical_body()]

    row = _stored(session, mandate.mandate_id)
    assert row.canonical_body.encode() == mandate.canonical_body()
    assert bytes(row.signature) == mandate.signature
    assert mandates.load(session, mandate.mandate_id) == mandate

    [issued] = _audit(session, "MANDATE_ISSUED", finding)
    assert issued.detail["mandate_id"] == mandate.mandate_id
    assert issued.detail["body_sha256"] == mandate.body_sha256()


class _WrongKeySigner(InMemoryMandateSigner):
    def __init__(self, pinned: InMemoryMandateSigner) -> None:
        super().__init__(key_id=pinned.key_id)


class _OtherKeyIdSigner(InMemoryMandateSigner):
    def sign(self, body: bytes) -> tuple[bytes, str]:
        signature, _ = super().sign(body)
        return signature, "another-key"


class _BrokenSigner:
    def sign(self, body: bytes) -> tuple[bytes, str]:
        raise ConnectionError("signer unreachable")


@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (lambda pinned: _WrongKeySigner(pinned), "signature does not verify"),
        (lambda pinned: _OtherKeyIdSigner(), "key other than the pinned one"),
        (lambda pinned: _BrokenSigner(), "signer refused"),
    ],
)
def test_a_mandate_that_does_not_verify_is_rejected_audited_and_not_stored(
    session, signer, make, reason
):
    finding = _finding()
    with pytest.raises(MandateRejected, match=reason):
        request_mandate(session, finding, signer=make(signer), verifier=signer.verifier())
    assert (
        session.execute(
            select(InvestigationMandate).where(InvestigationMandate.finding_id == finding.id)
        ).first()
        is None
    )
    [rejected] = _audit(session, "MANDATE_REJECTED", finding)
    assert reason in rejected.detail["reason"]
    assert _audit(session, "MANDATE_ISSUED", finding) == []


def test_issue_narrowed_signs_stores_and_audits_the_child(session, signer):
    finding = _finding()
    verifier = signer.verifier()
    parent = request_mandate(session, finding, signer=signer, verifier=verifier)
    child = issue_narrowed(
        session,
        parent,
        signer=signer,
        verifier=verifier,
        actor="system:test",
        allowed_tools={"get_asset"},
        max_calls=2,
    )
    session.commit()

    assert verifier.verify(child)
    assert child.parent_mandate_id == parent.mandate_id
    row = _stored(session, child.mandate_id)
    assert row.parent_mandate_id == uuid.UUID(parent.mandate_id)
    [narrowed] = _audit(session, "MANDATE_NARROWED", finding)
    assert narrowed.detail["parent_mandate_id"] == parent.mandate_id
    assert narrowed.detail["body"]["allowed_tools"] == ["get_asset"]


def test_a_widening_narrow_is_rejected_and_audited(session, signer):
    finding = _finding()
    verifier = signer.verifier()
    parent = request_mandate(session, finding, signer=signer, verifier=verifier)
    session.commit()
    with pytest.raises(MandateWidened):
        issue_narrowed(
            session,
            parent,
            signer=signer,
            verifier=verifier,
            actor="system:test",
            max_calls=parent.max_calls + 1,
        )
    [rejected] = _audit(session, "MANDATE_REJECTED", finding)
    assert "max_calls" in rejected.detail["reason"]
    assert _audit(session, "MANDATE_NARROWED", finding) == []


def test_narrowing_an_unrecorded_parent_is_rejected(session, signer):
    finding = _finding()
    parent = _signed(
        signer,
        finding_id=str(finding.id),
        issued_at=datetime.now(UTC).replace(microsecond=0).isoformat(),
        expires_at=(datetime.now(UTC).replace(microsecond=0) + timedelta(minutes=5)).isoformat(),
    )
    with pytest.raises(MandateRejected, match="never recorded"):
        issue_narrowed(
            session,
            parent,
            signer=signer,
            verifier=signer.verifier(),
            actor="system:test",
            max_calls=1,
        )
    assert len(_audit(session, "MANDATE_REJECTED", finding)) == 1


def test_without_a_mandate_the_scope_is_the_loops_default(session):
    finding = _finding()
    decision = scope_for_investigation(session, finding, mandate=None)
    assert decision.allowed
    assert decision.mandate_id is None
    assert decision.scope == InvestigationScope.for_finding(
        asset_id=ASSET,
        component_id=COMPONENT,
        vulnerability_id=VULN,
        allowed_tools=TOOL_DESCRIPTIONS,
        max_calls=MAX_TOOL_CALLS,
        max_calls_per_tool=MAX_CALLS_PER_TOOL,
    )


def test_a_verified_mandate_supplies_the_scope(session, signer):
    finding = _finding()
    verifier = signer.verifier()
    parent = request_mandate(session, finding, signer=signer, verifier=verifier)
    child = issue_narrowed(
        session,
        parent,
        signer=signer,
        verifier=verifier,
        actor="system:test",
        allowed_tools={"get_asset"},
    )
    session.commit()
    decision = scope_for_investigation(session, finding, mandate=child, verifier=verifier)
    assert decision.allowed
    assert decision.scope == child.to_scope()
    assert decision.scope.allowed_tools == frozenset({"get_asset"})
    assert decision.mandate_id == child.mandate_id


def _replace(mandate: Mandate, **changes) -> Mandate:
    return Mandate(**{**{f.name: getattr(mandate, f.name) for f in fields(Mandate)}, **changes})


@pytest.mark.parametrize(
    ("spoil", "reason"),
    [
        (lambda m, f, s: (_replace(m, max_calls=99), f), "signature does not verify"),
        (lambda m, f, s: (m, _finding()), "different finding"),
        (lambda m, f, s: (_replace(m, signature=None), f), "not signed"),
        (
            lambda m, f, s: (
                _signed(
                    s,
                    finding_id=str(f.id),
                    issued_at=m.issued_at.isoformat(),
                    expires_at=m.expires_at.isoformat(),
                ),
                f,
            ),
            "never recorded",
        ),
    ],
)
def test_an_invalid_mandate_fails_closed_and_is_audited(session, signer, spoil, reason):
    finding = _finding()
    verifier = signer.verifier()
    mandate = request_mandate(session, finding, signer=signer, verifier=verifier)
    session.commit()
    presented, for_finding = spoil(mandate, finding, signer)
    decision = scope_for_investigation(session, for_finding, mandate=presented, verifier=verifier)
    assert not decision.allowed
    assert decision.scope is None
    assert reason in decision.refused
    [rejected] = _audit(session, "MANDATE_REJECTED", for_finding)
    assert rejected.detail["reason"] == decision.refused


def test_an_expired_mandate_fails_closed(session, signer):
    finding = _finding()
    mandate = request_mandate(session, finding, signer=signer, verifier=signer.verifier())
    session.commit()
    later = signer.verifier(clock=_clock(datetime.now(UTC) + timedelta(hours=1)))
    decision = scope_for_investigation(session, finding, mandate=mandate, verifier=later)
    assert decision.scope is None
    assert "expired" in decision.refused


def test_a_mandate_without_a_configured_public_key_fails_closed(session, signer, monkeypatch):
    finding = _finding()
    mandate = request_mandate(session, finding, signer=signer, verifier=signer.verifier())
    session.commit()
    monkeypatch.setattr(get_settings(), "mandate_public_key_file", None)
    decision = scope_for_investigation(session, finding, mandate=mandate)
    assert decision.scope is None
    assert "No mandate public key" in decision.refused


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE investigation_mandate SET key_id = 'forged' WHERE mandate_id = :id",
        "UPDATE investigation_mandate SET expires_at = expires_at + interval '1 day' "
        "WHERE mandate_id = :id",
        "DELETE FROM investigation_mandate WHERE mandate_id = :id",
        "TRUNCATE investigation_mandate CASCADE",
    ],
)
def test_stored_mandates_are_immutable(engine, session, signer, statement):
    mandate = request_mandate(session, _finding(), signer=signer, verifier=signer.verifier())
    session.commit()
    with engine.connect() as connection:
        with pytest.raises(DBAPIError, match="immutable"):
            connection.execute(text(statement), {"id": mandate.mandate_id})
        connection.rollback()
    assert mandates.load(session, mandate.mandate_id) == mandate
