from __future__ import annotations

import base64
import json
import threading
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from athena.db.roles import API, SIGNER
from athena_signer.keys import GrantKey
from athena_signer.service import SignerRefusal, SignerService
from athena_signer.webauthn import EDDSA, ES256
from tests.signer_support import (
    RELYING_PARTY,
    FakeAuthenticator,
    MovableClock,
    make_change_record,
    make_user,
    noop_plan,
    wipe_signer_state,
)
from tests.test_db_roles import _denied


@dataclass
class People:
    requester: uuid.UUID
    approver: uuid.UUID
    admin: uuid.UUID
    outsider: uuid.UUID


@pytest.fixture
def people(engine):
    with engine.begin() as connection:
        wipe_signer_state(connection)
        made = People(
            requester=make_user(connection, "operator"),
            approver=make_user(connection, "approver"),
            admin=make_user(connection, "admin"),
            outsider=make_user(connection, "viewer"),
        )
    yield made
    with engine.begin() as connection:
        wipe_signer_state(connection)
        connection.execute(
            text("DELETE FROM app_user WHERE id = ANY(:ids)"),
            {"ids": [made.requester, made.approver, made.admin, made.outsider]},
        )
        connection.execute(text("UPDATE control_state SET halted = false, reason = NULL"))


@pytest.fixture
def clock():
    return MovableClock()


@pytest.fixture
def grant_key():
    return GrantKey(Ed25519PrivateKey.generate())


@pytest.fixture
def signer(role_engines, clock, grant_key):
    return SignerService(
        key=grant_key,
        relying_party=RELYING_PARTY,
        session_factory=sessionmaker(bind=role_engines[SIGNER], expire_on_commit=False),
        clock=clock,
        challenge_ttl=timedelta(minutes=2),
        grant_ttl=timedelta(minutes=5),
    )


@pytest.fixture
def enrolled(signer, people):
    admin = FakeAuthenticator(EDDSA)
    signer.enroll_first_admin(people.admin, admin.registration(), label="admin key")
    approver = FakeAuthenticator(ES256)
    issued = signer.request_enrolment_challenge(
        admin_id=people.admin,
        user_id=people.approver,
        role="approver",
        registration=approver.registration(),
    )
    signer.submit_enrolment(uuid.UUID(issued["challenge_id"]), admin.assertion(issued["challenge"]))
    return {"admin": admin, "approver": approver}


@pytest.fixture
def change(engine, people):
    with engine.begin() as connection:
        return make_change_record(connection, people.requester)


def _grants(engine, change_record_id=None):
    with engine.connect() as connection:
        if change_record_id is None:
            return connection.execute(text("SELECT id FROM approval_grant")).all()
        return connection.execute(
            text("SELECT id, state FROM approval_grant WHERE change_record_id = :id"),
            {"id": change_record_id},
        ).all()


def _audit_actions(engine, subject):
    with engine.connect() as connection:
        return [
            row.action
            for row in connection.execute(
                text("SELECT action FROM audit_event WHERE subject = :s ORDER BY seq"),
                {"s": subject},
            )
        ]


def _approve(signer, people, enrolled, change):
    issued = signer.request_approval_challenge(change, people.approver)
    assertion = enrolled["approver"].assertion(issued["challenge"])
    return issued, signer.submit_approval(uuid.UUID(issued["challenge_id"]), change, assertion)


def _verifier(grant_key, clock):
    from athena_executor.grants import GrantVerifier

    return GrantVerifier(grant_key.public_key, clock=clock)


def _admit(grant, grant_key, clock):
    return _verifier(grant_key, clock).admit(
        json.loads(grant["payload"]), base64.b64decode(grant["signature"])
    )


def test_an_approved_change_yields_a_grant_the_executor_admits(
    engine, signer, people, enrolled, change, grant_key, clock
):
    from athena_executor.actions.base import ActionRequest
    from athena_executor.registry import default_registry
    from athena_executor.runner import Runner, RunStatus

    _, grant = _approve(signer, people, enrolled, change)
    verified = _admit(grant, grant_key, clock)

    assert verified.action == "noop"
    assert verified.target == "asset:fixture"
    assert verified.key_id == grant_key.key_id
    assert verified.payload["change_record_id"] == str(change)
    assert verified.payload["approver"] == f"user:{people.approver}"
    runner = Runner(default_registry())
    planned = runner.dry_run("noop", ActionRequest(target=verified.target))
    assert planned.digest == verified.dry_run_hash
    assert runner.run(verified).status is RunStatus.VERIFIED

    with engine.connect() as connection:
        row = connection.execute(
            text(
                "SELECT g.state, g.key_id, g.payload, c.state AS record_state, s.consumed_at "
                "FROM approval_grant g JOIN change_record c ON c.id = g.change_record_id "
                "JOIN signer_challenge s ON s.id = g.challenge_id WHERE g.id = :id"
            ),
            {"id": uuid.UUID(grant["grant_id"])},
        ).one()
    assert row.state == "issued"
    assert row.record_state == "approved"
    assert row.consumed_at is not None
    assert row.payload == grant["payload"]
    assert "GRANT_ISSUED" in _audit_actions(engine, f"change_record:{change}")


def test_the_executor_refuses_tampered_expired_replayed_and_foreign_grants(
    signer, people, enrolled, change, grant_key, clock
):
    from athena_executor.grants import GrantRejected, GrantVerifier

    _, grant = _approve(signer, people, enrolled, change)
    body = json.loads(grant["payload"])
    signature = base64.b64decode(grant["signature"])

    with pytest.raises(GrantRejected, match="signature"):
        _verifier(grant_key, clock).admit({**body, "target": "asset:elsewhere"}, signature)
    with pytest.raises(GrantRejected, match="signature"):
        _verifier(grant_key, clock).admit({**body, "dry_run_hash": "0" * 64}, signature)

    other = GrantKey(Ed25519PrivateKey.generate())
    with pytest.raises(GrantRejected):
        GrantVerifier(other.public_key, clock=clock).admit(body, signature)

    verifier = _verifier(grant_key, clock)
    verifier.admit(body, signature)
    with pytest.raises(GrantRejected, match="nonce"):
        verifier.admit(body, signature)

    clock.advance(minutes=6)
    with pytest.raises(GrantRejected, match="expired"):
        _verifier(grant_key, clock).admit(body, signature)


def test_a_grant_whose_dry_run_differs_is_refused_by_the_runner(
    engine, signer, people, enrolled, grant_key, clock
):
    from athena_executor.registry import default_registry
    from athena_executor.runner import Runner, RunStatus

    with engine.begin() as connection:
        drifted = make_change_record(
            connection, people.requester, plan={**noop_plan(), "changes": ["unexpected"]}
        )
    _, grant = _approve(signer, people, enrolled, drifted)
    result = Runner(default_registry()).run(_admit(grant, grant_key, clock))
    assert result.status is RunStatus.REFUSED
    assert "dry run" in result.reason


def test_state_the_api_can_write_never_yields_a_grant(
    engine, role_engines, signer, people, enrolled, change
):
    with role_engines[API].begin() as connection:
        connection.execute(
            text("UPDATE app_user SET role = 'admin' WHERE id = :id"), {"id": people.outsider}
        )
        connection.execute(
            text(
                "INSERT INTO app_session (id, user_id, token_hash, expires_at, step_up_at) "
                "VALUES (gen_random_uuid(), :u, :t, now() + interval '1 hour', now())"
            ),
            {"u": people.outsider, "t": uuid.uuid4().hex},
        )
    for statement in (
        "INSERT INTO approver_credential (user_id, role, credential_id, public_key, algorithm, "
        "enrolled_by) VALUES (:u, 'admin', 'forged-credential-0001', '\\x00', -8, 'api')",
        "INSERT INTO signer_challenge (purpose, nonce, challenge, binding_hash, binding, "
        "subject_user_id, expires_at) VALUES ('enrol', '\\x00', '\\x00', '0', '{}', :u, now())",
        "INSERT INTO approval_grant (change_record_id) VALUES (gen_random_uuid())",
        "UPDATE change_record SET state = 'approved'",
    ):
        _denied(role_engines[API], statement, {"u": people.outsider})

    with pytest.raises(SignerRefusal, match="no approver credential"):
        signer.request_approval_challenge(change, people.outsider)

    issued = signer.request_approval_challenge(change, people.approver)
    impostor = FakeAuthenticator(ES256)
    impostor.credential_id = enrolled["approver"].credential_id
    with pytest.raises(SignerRefusal, match="does not verify"):
        signer.submit_approval(
            uuid.UUID(issued["challenge_id"]), change, impostor.assertion(issued["challenge"])
        )
    stranger = FakeAuthenticator(ES256)
    with pytest.raises(SignerRefusal, match="not enrolled"):
        signer.submit_approval(
            uuid.UUID(issued["challenge_id"]), change, stranger.assertion(issued["challenge"])
        )
    assert _grants(engine) == []
    assert "GRANT_REFUSED" in _audit_actions(engine, f"change_record:{change}")


def test_a_challenge_row_forged_by_the_owner_still_needs_a_valid_proof(
    engine, signer, people, enrolled, change
):
    import hashlib
    import os

    nonce = os.urandom(32)
    with engine.begin() as connection:
        forged = connection.execute(
            text(
                "INSERT INTO signer_challenge (purpose, nonce, challenge, binding_hash, binding, "
                "change_record_id, subject_user_id, expires_at) VALUES ('approve', :n, :c, :h, "
                "'{}'::jsonb, :r, :u, now() + interval '1 minute') RETURNING id"
            ),
            {
                "n": nonce,
                "c": hashlib.sha256(nonce).digest(),
                "h": "a" * 64,
                "r": change,
                "u": people.approver,
            },
        ).scalar_one()
    from athena_signer.canonical import b64url_encode

    assertion = enrolled["approver"].assertion(b64url_encode(hashlib.sha256(nonce).digest()))
    with pytest.raises(SignerRefusal, match="bound to a different change"):
        signer.submit_approval(forged, change, assertion)
    assert _grants(engine) == []


def test_a_proof_bound_to_another_change_is_refused(engine, signer, people, enrolled, change):
    with engine.begin() as connection:
        elsewhere = make_change_record(connection, people.requester, target="asset:other")

    first = signer.request_approval_challenge(change, people.approver)
    second = signer.request_approval_challenge(elsewhere, people.approver)
    over_first = enrolled["approver"].assertion(first["challenge"])

    with pytest.raises(SignerRefusal, match="another change record"):
        signer.submit_approval(uuid.UUID(first["challenge_id"]), elsewhere, over_first)
    with pytest.raises(SignerRefusal, match="another challenge"):
        signer.submit_approval(uuid.UUID(second["challenge_id"]), elsewhere, over_first)
    assert _grants(engine) == []


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("action", "noop"),
        ("target", "asset:moved"),
        ("parameters", {"force": True}),
        ("dry_run_digest", "f" * 64),
    ],
)
def test_the_binding_covers_action_target_parameters_and_dry_run(field, value):
    from athena_signer.service import approval_binding

    @dataclass
    class Record:
        id: uuid.UUID
        action: str
        target: str
        parameters: dict
        finding_id: uuid.UUID | None
        advisory_revision: int | None
        dry_run_digest: str

    approver = uuid.uuid4()
    base = Record(uuid.uuid4(), "noop", "asset:1", {}, None, None, "0" * 64)
    changed = Record(**{**base.__dict__, field: value})
    if field == "action":
        changed.action = "other.action"
    from athena_signer.canonical import sha256_hex

    assert sha256_hex(approval_binding(base, approver)) != sha256_hex(
        approval_binding(changed, approver)
    )


def test_a_repeated_assertion_yields_one_grant(engine, signer, people, enrolled, change):
    issued = signer.request_approval_challenge(change, people.approver)
    assertion = enrolled["approver"].assertion(issued["challenge"])
    signer.submit_approval(uuid.UUID(issued["challenge_id"]), change, assertion)
    for _ in range(3):
        with pytest.raises(SignerRefusal, match="already used"):
            signer.submit_approval(uuid.UUID(issued["challenge_id"]), change, assertion)
    assert len(_grants(engine, change)) == 1


def test_concurrent_submissions_of_one_assertion_yield_one_grant(
    engine, signer, people, enrolled, change
):
    issued = signer.request_approval_challenge(change, people.approver)
    assertion = enrolled["approver"].assertion(issued["challenge"])
    barrier = threading.Barrier(6)
    outcomes: list[str] = []
    lock = threading.Lock()

    def submit():
        barrier.wait()
        try:
            signer.submit_approval(uuid.UUID(issued["challenge_id"]), change, assertion)
            outcome = "granted"
        except SignerRefusal as refusal:
            outcome = refusal.reason
        with lock:
            outcomes.append(outcome)

    threads = [threading.Thread(target=submit) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert outcomes.count("granted") == 1
    assert len(_grants(engine, change)) == 1


def test_an_expired_challenge_yields_no_grant(engine, signer, people, enrolled, change, clock):
    issued = signer.request_approval_challenge(change, people.approver)
    assertion = enrolled["approver"].assertion(issued["challenge"])
    clock.advance(minutes=3)
    with pytest.raises(SignerRefusal, match="expired") as caught:
        signer.submit_approval(uuid.UUID(issued["challenge_id"]), change, assertion)
    assert caught.value.status == 410
    assert _grants(engine) == []


def test_a_recurring_action_needs_a_new_challenge_and_a_fresh_assertion(
    engine, signer, people, enrolled, change
):
    first, _ = _approve(signer, people, enrolled, change)
    old = enrolled["approver"].assertion(first["challenge"])

    again = signer.request_approval_challenge(change, people.approver)
    assert again["challenge"] != first["challenge"]
    with pytest.raises(SignerRefusal, match="another challenge"):
        signer.submit_approval(uuid.UUID(again["challenge_id"]), change, old)
    signer.submit_approval(
        uuid.UUID(again["challenge_id"]),
        change,
        enrolled["approver"].assertion(again["challenge"]),
    )
    assert len(_grants(engine, change)) == 2


def test_the_requester_cannot_approve_their_own_change(engine, signer, people, enrolled):
    with engine.begin() as connection:
        own = make_change_record(connection, people.approver)
    with pytest.raises(SignerRefusal, match="own change") as caught:
        signer.request_approval_challenge(own, people.approver)
    assert caught.value.status == 403


def test_a_credential_of_another_user_cannot_answer(engine, signer, people, enrolled, change):
    issued = signer.request_approval_challenge(change, people.admin)
    with pytest.raises(SignerRefusal, match="another user"):
        signer.submit_approval(
            uuid.UUID(issued["challenge_id"]),
            change,
            enrolled["approver"].assertion(issued["challenge"]),
        )
    assert _grants(engine) == []


def test_a_disabled_approver_gets_no_grant(engine, signer, people, enrolled, change):
    issued = signer.request_approval_challenge(change, people.approver)
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE app_user SET disabled_at = now() WHERE id = :id"),
            {"id": people.approver},
        )
    with pytest.raises(SignerRefusal, match="disabled"):
        signer.submit_approval(
            uuid.UUID(issued["challenge_id"]),
            change,
            enrolled["approver"].assertion(issued["challenge"]),
        )


def test_the_signer_refuses_to_sign_while_halted(engine, signer, people, enrolled, change):
    from athena.control import set_halt

    issued = signer.request_approval_challenge(change, people.approver)
    assertion = enrolled["approver"].assertion(issued["challenge"])
    with sessionmaker(bind=engine)() as session:
        set_halt(session, halted=True, reason="drill", actor="test")
        session.commit()
    with pytest.raises(SignerRefusal, match="halted") as caught:
        signer.submit_approval(uuid.UUID(issued["challenge_id"]), change, assertion)
    assert caught.value.status == 423
    assert _grants(engine) == []
    with engine.connect() as connection:
        refused = connection.execute(
            text(
                "SELECT detail->>'reason' FROM audit_event WHERE action = 'GRANT_REFUSED' "
                "AND subject = :s ORDER BY seq DESC LIMIT 1"
            ),
            {"s": f"change_record:{change}"},
        ).scalar_one()
    assert "halted" in refused

    with sessionmaker(bind=engine)() as session:
        set_halt(session, halted=False, reason=None, actor="test")
        session.commit()
    signer.submit_approval(uuid.UUID(issued["challenge_id"]), change, assertion)
    assert len(_grants(engine, change)) == 1


def test_a_revised_advisory_makes_the_approval_stale(engine, signer, people, enrolled):
    from tests.test_control import _make_finding

    with sessionmaker(bind=engine, expire_on_commit=False)() as session:
        made, made_asset, made_component, vulnerability = _make_finding(session)
        session.commit()
    finding, asset, component, cve = made.id, made_asset.id, made_component.id, vulnerability.id
    with engine.begin() as connection:
        record = make_change_record(
            connection, people.requester, finding_id=finding, advisory_revision=1
        )
    try:
        issued = signer.request_approval_challenge(record, people.approver)
        with engine.begin() as connection:
            connection.execute(
                text("UPDATE vulnerability SET revision = 2 WHERE id = :id"), {"id": cve}
            )
        with pytest.raises(SignerRefusal, match="revised"):
            signer.submit_approval(
                uuid.UUID(issued["challenge_id"]),
                record,
                enrolled["approver"].assertion(issued["challenge"]),
            )
        assert _grants(engine, record) == []
    finally:
        with engine.begin() as connection:
            wipe_signer_state(connection)
            connection.execute(text("DELETE FROM finding WHERE id = :id"), {"id": finding})
            connection.execute(text("DELETE FROM vulnerability WHERE id = :id"), {"id": cve})
            connection.execute(text("DELETE FROM component WHERE id = :id"), {"id": component})
            connection.execute(text("DELETE FROM asset WHERE id = :id"), {"id": asset})


def test_the_first_admin_is_enrolled_only_from_an_empty_table(engine, signer, people):
    with pytest.raises(SignerRefusal, match="admin"):
        signer.enroll_first_admin(people.approver, FakeAuthenticator().registration())

    first = FakeAuthenticator(EDDSA)
    enrolled = signer.enroll_first_admin(people.admin, first.registration())
    assert enrolled["role"] == "admin"
    assert "SIGNER_FIRST_ADMIN_ENROLLED" in _audit_actions(engine, f"user:{people.admin}")

    with pytest.raises(SignerRefusal, match="already exist"):
        signer.enroll_first_admin(people.admin, FakeAuthenticator().registration())
    assert "SIGNER_FIRST_ADMIN_REFUSED" in _audit_actions(engine, f"user:{people.admin}")


def test_the_api_role_cannot_enrol_a_credential(role_engines, people):
    _denied(
        role_engines[API],
        "INSERT INTO approver_credential (user_id, role, credential_id, public_key, algorithm, "
        "enrolled_by) VALUES (:u, 'admin', 'smuggled-credential-01', '\\x00', -8, 'api')",
        {"u": people.admin},
    )


def test_enrolment_through_the_signer_needs_a_first_admin(signer, people):
    with pytest.raises(SignerRefusal, match="first admin"):
        signer.request_enrolment_challenge(
            admin_id=people.admin,
            user_id=people.approver,
            role="approver",
            registration=FakeAuthenticator().registration(),
        )


def test_later_enrolment_needs_an_admin_proof(engine, signer, people):
    admin = FakeAuthenticator(EDDSA)
    signer.enroll_first_admin(people.admin, admin.registration())
    approver = FakeAuthenticator(ES256)

    with pytest.raises(SignerRefusal, match="admin credential"):
        signer.request_enrolment_challenge(
            admin_id=people.approver,
            user_id=people.approver,
            role="approver",
            registration=approver.registration(),
        )

    issued = signer.request_enrolment_challenge(
        admin_id=people.admin,
        user_id=people.approver,
        role="approver",
        registration=approver.registration(),
    )
    impostor = FakeAuthenticator(EDDSA)
    impostor.credential_id = admin.credential_id
    with pytest.raises(SignerRefusal, match="does not verify"):
        signer.submit_enrolment(
            uuid.UUID(issued["challenge_id"]), impostor.assertion(issued["challenge"])
        )
    enrolled = signer.submit_enrolment(
        uuid.UUID(issued["challenge_id"]), admin.assertion(issued["challenge"])
    )
    assert enrolled["role"] == "approver"
    with engine.connect() as connection:
        enrolled_by = connection.execute(
            text("SELECT enrolled_by FROM approver_credential WHERE credential_id = :c"),
            {"c": approver.credential_id},
        ).scalar_one()
    assert enrolled_by == f"user:{people.admin}"
    assert "APPROVER_CREDENTIAL_ENROLLED" in _audit_actions(engine, f"user:{people.approver}")


def test_an_approver_credential_cannot_enrol_others(signer, people, enrolled):
    with pytest.raises(SignerRefusal, match="admin credential"):
        signer.request_enrolment_challenge(
            admin_id=people.approver,
            user_id=people.outsider,
            role="approver",
            registration=FakeAuthenticator().registration(),
        )


def test_issued_grants_are_signed_with_canonical_json(signer, people, enrolled, change, grant_key):
    from athena_executor.canonical import canonical_json

    _, grant = _approve(signer, people, enrolled, change)
    body = json.loads(grant["payload"])
    assert canonical_json(body).decode() == grant["payload"]
    assert datetime.fromisoformat(body["expires_at"]) - datetime.fromisoformat(
        body["issued_at"]
    ) == timedelta(minutes=5)
    assert datetime.fromisoformat(body["issued_at"]).tzinfo is not None
    assert body["key_id"] == grant_key.key_id
    assert datetime.fromisoformat(body["issued_at"]) <= datetime.now(UTC) + timedelta(seconds=5)


def test_enroll_first_admin_runs_on_the_signer_host(
    engine, role_engines, people, monkeypatch, tmp_path
):
    from cryptography.hazmat.primitives import serialization

    import athena.db.base as base
    from athena_signer.cli import main

    key_file = tmp_path / "grant_private_key"
    key_file.write_bytes(
        Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    monkeypatch.setenv("ATHENA_SIGNER_GRANT_PRIVATE_KEY_FILE", str(key_file))
    monkeypatch.setenv("ATHENA_SIGNER_MANDATE_PRIVATE_KEY_FILE", str(tmp_path / "absent"))
    monkeypatch.setenv("ATHENA_SIGNER_RP_ID", RELYING_PARTY.rp_id)
    monkeypatch.setenv("ATHENA_SIGNER_RP_ORIGINS", ",".join(RELYING_PARTY.origins))
    monkeypatch.setattr(
        base, "_factory", sessionmaker(bind=role_engines[SIGNER], expire_on_commit=False)
    )
    monkeypatch.setattr(base, "_engine", role_engines[SIGNER])

    registration = tmp_path / "registration.json"
    registration.write_text(json.dumps(FakeAuthenticator().registration()), encoding="utf-8")
    command = ["enroll-first-admin", "--user", str(people.admin), "--registration"]
    assert main([*command, str(registration)]) == 0
    assert main([*command, str(registration)]) == 1
    assert main([*command, str(tmp_path / "missing.json")]) == 2
    assert _audit_actions(engine, f"user:{people.admin}")[-2:] == [
        "SIGNER_FIRST_ADMIN_ENROLLED",
        "SIGNER_FIRST_ADMIN_REFUSED",
    ]
