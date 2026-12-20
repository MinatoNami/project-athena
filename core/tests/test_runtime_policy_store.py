from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import select, text

from athena.db.models import AuditEvent
from athena.runtime import ProtectFile, generate
from athena.runtime.store import (
    PolicyStoreError,
    create_from_document,
    create_from_spec,
    set_status,
    validate_stored,
)

FIXTURES = Path(__file__).parent / "fixtures" / "tracing_policies"


def _fixture(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _unique(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


def _audit(session, subject: str) -> list[AuditEvent]:
    return list(
        session.execute(
            select(AuditEvent).where(AuditEvent.subject == subject).order_by(AuditEvent.seq)
        ).scalars()
    )


def _make_finding(session):
    from athena.db.models import Asset, Component, Finding, Vulnerability

    cve = f"CVE-2098-{uuid.uuid4().int % 100000:05d}"
    asset = Asset(
        kind="host",
        identity_key=f"k:{uuid.uuid4()}",
        display_name=f"host-{cve}",
        tier="production",
        exposure="internet",
        last_inventoried_at=datetime.now(UTC),
    )
    component = Component(ecosystem="deb", name=f"lib-{uuid.uuid4().hex[:8]}", version="1.0.0")
    vulnerability = Vulnerability(
        id=cve, summary="s", kev=False, content_hash=f"h-{cve}", published_at=datetime.now(UTC)
    )
    session.add_all([asset, component, vulnerability])
    session.flush()
    now = datetime.now(UTC)
    finding = Finding(
        group_key=cve,
        vulnerability_id=cve,
        asset_id=asset.id,
        component_id=component.id,
        state="discovered",
        match_method="distro_advisory",
        match_confidence=0.95,
        fixed_version="1.0.1",
        fix_channel="standard",
        advisory_revision=1,
        first_seen=now,
        state_changed_at=now,
    )
    session.add(finding)
    session.flush()
    return finding


def test_create_from_spec_stores_a_draft_and_audits_it(session):
    finding = _make_finding(session)
    spec = ProtectFile(path="/etc/shadow", name=_unique("protect-shadow"))
    policy, created = create_from_spec(session, spec, actor="user:t", finding_id=finding.id)
    assert created is True
    assert policy.version == 1
    assert policy.status == "draft"
    assert policy.source == "generated"
    assert policy.finding_id == finding.id
    assert policy.document == generate(spec).document
    assert policy.content_hash == generate(spec).content_hash
    assert policy.spec["path"] == "/etc/shadow"
    events = _audit(session, f"runtime_policy:{policy.id}")
    assert [e.action for e in events] == ["RUNTIME_POLICY_CREATED"]
    assert events[0].detail["content_hash"] == policy.content_hash
    assert events[0].detail["finding_id"] == str(finding.id)
    assert events[0].detail["mode"] == "observe"


def test_same_content_is_not_a_new_version_and_new_content_is(session):
    name = _unique("versioned")
    first, created = create_from_spec(
        session, ProtectFile(path="/etc/passwd", name=name), actor="user:t"
    )
    again, created_again = create_from_spec(
        session, ProtectFile(path="/etc/passwd", name=name), actor="user:t"
    )
    assert created and not created_again
    assert again.id == first.id
    second, _ = create_from_spec(session, ProtectFile(path="/etc/group", name=name), actor="user:t")
    assert (first.version, second.version) == (1, 2)
    assert first.content_hash != second.content_hash
    assert len(_audit(session, f"runtime_policy:{first.id}")) == 1


def test_unknown_finding_is_refused(session):
    with pytest.raises(PolicyStoreError, match="finding"):
        create_from_spec(
            session, ProtectFile(path="/etc/passwd"), actor="user:t", finding_id=uuid.uuid4()
        )


def test_validation_moves_a_draft_to_validated_and_observing_is_explicit(session):
    policy, _ = create_from_spec(
        session, ProtectFile(path="/etc/sudoers", name=_unique("sudoers")), actor="user:t"
    )
    validate_stored(session, policy, actor="user:v")
    assert policy.status == "validated"
    assert policy.validation_errors == []
    assert policy.validated_at is not None
    set_status(session, policy, "observing", actor="user:o")
    assert policy.status == "observing"
    assert policy.status_changed_by == "user:o"
    set_status(session, policy, "validated", actor="user:o")
    set_status(session, policy, "draft", actor="user:o")
    actions = [e.action for e in _audit(session, f"runtime_policy:{policy.id}")]
    assert actions == [
        "RUNTIME_POLICY_CREATED",
        "RUNTIME_POLICY_VALIDATED",
        "RUNTIME_POLICY_STATUS",
        "RUNTIME_POLICY_STATUS",
        "RUNTIME_POLICY_STATUS",
    ]


@pytest.mark.parametrize("target", ["observing", "validated", "enforcing", "draft"])
def test_a_draft_cannot_skip_validation_or_enforce(session, target):
    policy, _ = create_from_spec(
        session, ProtectFile(path="/etc/hosts", name=_unique("hosts")), actor="user:t"
    )
    with pytest.raises(PolicyStoreError):
        set_status(session, policy, target, actor="user:t")
    assert policy.status == "draft"


def test_enforcing_is_never_set_by_hand(session):
    policy, _ = create_from_spec(
        session, ProtectFile(path="/etc/hosts", name=_unique("hosts")), actor="user:t"
    )
    validate_stored(session, policy, actor="user:t")
    with pytest.raises(PolicyStoreError, match="cannot move a validated policy to enforcing"):
        set_status(session, policy, "enforcing", actor="user:t")
    session.flush()
    with pytest.raises(Exception, match="check"):
        with session.begin_nested():
            session.execute(
                text("UPDATE runtime_policy SET status = 'armed' WHERE id = :id"),
                {"id": policy.id},
            )


def test_a_supplied_invalid_document_stays_draft_with_errors(session):
    document = _fixture("invalid_sigkill_in_observe.json")
    document["metadata"]["name"] = _unique("supplied-kill")
    policy, created = create_from_document(session, document, actor="user:t")
    assert created and policy.source == "supplied" and policy.spec is None
    validate_stored(session, policy, actor="user:t")
    assert policy.status == "draft"
    assert policy.validation_errors == [
        "spec.kprobes[0].selectors[0].matchActions[0].action: Sigkill is refused in observe mode"
    ]
    event = _audit(session, f"runtime_policy:{policy.id}")[-1]
    assert event.action == "RUNTIME_POLICY_VALIDATED"
    assert event.detail["ok"] is False


def test_a_valid_supplied_document_validates(session):
    document = _fixture("valid_namespaced_kprobe.json")
    document["metadata"]["name"] = _unique("supplied-ptrace")
    policy, _ = create_from_document(session, document, actor="user:t")
    validate_stored(session, policy, actor="user:t")
    assert policy.status == "validated"
    assert policy.kind == "TracingPolicyNamespaced"


def test_a_tampered_document_falls_back_to_draft(session):
    policy, _ = create_from_spec(
        session, ProtectFile(path="/etc/shadow", name=_unique("tamper")), actor="user:t"
    )
    validate_stored(session, policy, actor="user:t")
    set_status(session, policy, "observing", actor="user:t")
    session.execute(
        text(
            "UPDATE runtime_policy SET document = jsonb_set(document, '{metadata,name}', "
            "'\"other\"') WHERE id = :id"
        ),
        {"id": policy.id},
    )
    session.refresh(policy)
    validate_stored(session, policy, actor="user:t")
    assert policy.status == "draft"
    assert any("content_hash" in error for error in policy.validation_errors)


@pytest.mark.parametrize(
    "document",
    [
        {"kind": "TracingPolicy", "metadata": {"name": "Bad_Name"}, "spec": {}},
        {"kind": "Deployment", "metadata": {"name": "ok"}, "spec": {}},
        {"kind": "TracingPolicy", "spec": {}},
    ],
)
def test_supplied_documents_need_a_name_and_kind(session, document):
    with pytest.raises(PolicyStoreError):
        create_from_document(session, document, actor="user:t")


def test_migration_0084_round_trips(engine):
    from alembic import command
    from alembic.config import Config

    from tests.conftest import INTEGRATION_DSN

    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", INTEGRATION_DSN)

    def present() -> bool:
        with engine.connect() as conn:
            return bool(conn.execute(text("SELECT to_regclass('runtime_policy')")).scalar())

    command.downgrade(cfg, "0029")
    assert present() is False
    command.upgrade(cfg, "head")
    assert present() is True


def test_api_role_reads_and_writes_runtime_policies_but_never_deletes(engine):
    with engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT grantee, privilege_type FROM information_schema.role_table_grants "
                "WHERE table_name = 'runtime_policy' AND grantee LIKE 'athena_%'"
            )
        ).all()
    granted: dict[str, set[str]] = {}
    for grantee, privilege in rows:
        granted.setdefault(grantee, set()).add(privilege)
    assert granted == {
        "athena_api": {"SELECT", "INSERT", "UPDATE"},
        "athena_worker": {"SELECT", "UPDATE"},
    }
