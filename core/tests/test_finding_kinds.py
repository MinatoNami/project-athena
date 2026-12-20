from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from athena.correlation.engine import stale_findings
from athena.db.models import (
    VULNERABILITY,
    Asset,
    AuditEvent,
    Component,
    Finding,
    Node,
    Vulnerability,
)
from athena.export import vex_document
from athena.findings import FindingQuery, query_findings
from athena.findings.kinds import (
    CLASS_UID,
    RECORDABLE_KINDS,
    RESERVED_KINDS,
    FindingSpec,
    Subject,
    fingerprint,
    fingerprint_of,
    record_finding,
    resolve_absent,
    vulnerability_fingerprint,
)

pytestmark = pytest.mark.usefixtures("engine")


def _asset(session, name="host"):
    asset = Asset(
        kind="host",
        identity_key=f"kinds:{name}:{uuid.uuid4()}",
        display_name=f"{name}-{uuid.uuid4().hex[:6]}",
        last_inventoried_at=datetime.now(UTC),
    )
    session.add(asset)
    session.flush()
    return asset


def _node(session, asset):
    node = Node(
        asset_id=asset.id,
        display_name=f"node-{uuid.uuid4().hex[:6]}",
        public_key=secrets.token_bytes(32),
    )
    session.add(node)
    session.flush()
    return node


def _vulnerability_finding(session, asset):
    component = Component(ecosystem="pypi", name=f"pkg-{uuid.uuid4().hex[:8]}", version="1.0")
    vulnerability = Vulnerability(
        id=f"CVE-K-{uuid.uuid4().hex[:8]}",
        summary="kinds test advisory",
        severity="high",
        cvss_score=7.5,
        cwe=["CWE-79"],
        content_hash=uuid.uuid4().hex,
        published_at=datetime.now(UTC),
    )
    session.add_all([component, vulnerability])
    session.flush()
    now = datetime.now(UTC)
    finding = Finding(
        group_key=vulnerability.id,
        vulnerability_id=vulnerability.id,
        asset_id=asset.id,
        component_id=component.id,
        state="discovered",
        match_method="ecosystem_range",
        match_confidence=0.9,
        fixed_version="1.1",
        advisory_revision=1,
        first_seen=now,
        state_changed_at=now,
    )
    session.add(finding)
    session.flush()
    return finding, vulnerability, component


def _spec(kind, subject, key="rule-1", severity="high"):
    return FindingSpec(
        kind=kind,
        subject=subject,
        key=key,
        title=f"{kind} found",
        severity=severity,
        detail={"rule": key},
    )


def _rejected(session, statement, params):
    savepoint = session.begin_nested()
    with pytest.raises(IntegrityError):
        session.execute(text(statement), params)
        session.flush()
    savepoint.rollback()


def test_existing_vulnerability_rows_keep_their_kind_and_class(session):
    finding, _, _ = _vulnerability_finding(session, _asset(session))
    session.refresh(finding)
    assert finding.kind == VULNERABILITY
    assert finding.class_uid == 2002
    assert finding.fingerprint is None


def test_a_vulnerability_needs_its_match_columns(session):
    asset = _asset(session)
    for missing in (
        "vulnerability_id",
        "component_id",
        "match_method",
        "match_confidence",
        "advisory_revision",
        "asset_id",
    ):
        finding, _, _ = _vulnerability_finding(session, asset)
        savepoint = session.begin_nested()
        setattr(finding, missing, None)
        with pytest.raises(IntegrityError):
            session.flush()
        savepoint.rollback()


def test_other_kinds_need_a_fingerprint_and_a_subject(session):
    asset = _asset(session)
    _rejected(
        session,
        "INSERT INTO finding (id, group_key, kind, class_uid, asset_id, title, severity)"
        " VALUES (gen_random_uuid(), 'g', 'secret', 2006, :asset, 't', 'high')",
        {"asset": asset.id},
    )
    _rejected(
        session,
        "INSERT INTO finding (id, group_key, kind, class_uid, fingerprint, title, severity)"
        " VALUES (gen_random_uuid(), 'g', 'secret', 2006, :fp, 't', 'high')",
        {"fp": uuid.uuid4().hex},
    )
    _rejected(
        session,
        "INSERT INTO finding (id, group_key, kind, class_uid, asset_id, fingerprint, title,"
        " severity) VALUES (gen_random_uuid(), 'g', 'unheard_of', 2006, :asset, :fp, 't', 'h')",
        {"asset": asset.id, "fp": uuid.uuid4().hex},
    )


def test_other_kinds_are_unique_on_their_fingerprint(session):
    asset = _asset(session)
    statement = (
        "INSERT INTO finding (id, group_key, kind, class_uid, asset_id, fingerprint, title,"
        " severity) VALUES (gen_random_uuid(), 'g', 'exposure', 2003, :asset, :fp, 't', 'high')"
    )
    params = {"asset": asset.id, "fp": f"exposure:{uuid.uuid4().hex}"}
    session.execute(text(statement), params)
    _rejected(session, statement, params)


@pytest.mark.parametrize("kind", sorted(RECORDABLE_KINDS))
def test_each_kind_round_trips_through_its_fingerprint(session, kind):
    asset = _asset(session)
    node = _node(session, asset)
    subject = Subject(asset_id=asset.id, node_id=node.id)
    first, outcome = record_finding(session, _spec(kind, subject))
    assert outcome == "created"
    assert first.class_uid == CLASS_UID[kind]
    again, outcome = record_finding(session, _spec(kind, subject, severity="low"))
    assert outcome == "refreshed"
    assert again.id == first.id
    assert again.severity == "low"
    assert fingerprint_of(again) == fingerprint(kind, subject, "rule-1")
    assert fingerprint(kind, Subject(asset_id=asset.id), "rule-1") != first.fingerprint
    assert fingerprint(kind, subject, "rule-2") != first.fingerprint
    elsewhere = Subject(cloud_resource_ref=f"arn:aws:s3:::bucket-{uuid.uuid4().hex[:6]}")
    other, outcome = record_finding(session, _spec(kind, elsewhere))
    assert outcome == "created"
    assert other.id != first.id


def test_a_vulnerability_fingerprint_is_its_existing_identity(session):
    finding, vulnerability, component = _vulnerability_finding(session, _asset(session))
    assert fingerprint_of(finding) == vulnerability_fingerprint(
        vulnerability.id, finding.asset_id, component.id
    )


def test_identity_and_cloud_subjects_need_no_asset(session):
    identity = Subject(identity_ref=f"user:{uuid.uuid4().hex[:6]}@example.test")
    finding, _ = record_finding(session, _spec("exposure", identity))
    assert finding.asset_id is None
    assert finding.identity_ref == identity.identity_ref


@pytest.mark.parametrize("kind", sorted(RESERVED_KINDS | {VULNERABILITY, "nonsense"}))
def test_reserved_and_vulnerability_kinds_are_not_recorded_here(session, kind):
    with pytest.raises(ValueError):
        record_finding(session, _spec(kind, Subject(asset_id=_asset(session).id)))


def test_a_finding_needs_a_subject_and_a_known_severity(session):
    with pytest.raises(ValueError):
        record_finding(session, _spec("secret", Subject()))
    with pytest.raises(ValueError):
        record_finding(
            session, _spec("secret", Subject(asset_id=_asset(session).id), severity="dire")
        )


def test_only_a_complete_observation_resolves_and_a_return_regresses(session):
    asset = _asset(session)
    subject = Subject(asset_id=asset.id)
    kept, _ = record_finding(session, _spec("misconfiguration", subject, key="kept"))
    gone, _ = record_finding(session, _spec("misconfiguration", subject, key="gone"))
    present = {kept.fingerprint}

    assert (
        resolve_absent(
            session, kind="misconfiguration", subject=subject, present=present, complete=False
        )
        == 0
    )
    assert gone.state == "discovered"

    assert (
        resolve_absent(
            session, kind="misconfiguration", subject=subject, present=present, complete=True
        )
        == 1
    )
    assert (gone.state, kept.state) == ("resolved", "discovered")

    back, outcome = record_finding(session, _spec("misconfiguration", subject, key="gone"))
    assert (back.id, outcome, back.state) == (gone.id, "regressed", "regressed")
    actions = (
        session.execute(select(AuditEvent.action).where(AuditEvent.subject == f"finding:{gone.id}"))
        .scalars()
        .all()
    )
    assert actions == ["FINDING_RESOLVED", "FINDING_REGRESSED"]


def test_other_kinds_stay_out_of_vulnerability_views(session):
    asset = _asset(session)
    _vulnerability_finding(session, asset)
    query = FindingQuery(asset_id=str(asset.id), include_baseline=True)
    before = query_findings(session, query)
    vex_before = vex_document(session, asset_id=str(asset.id))["statements"]
    stale_before = stale_findings(session)

    for kind in sorted(RECORDABLE_KINDS):
        record_finding(session, _spec(kind, Subject(asset_id=asset.id)))

    after = query_findings(session, query)
    assert [g["group_key"] for g in after.groups] == [g["group_key"] for g in before.groups]
    assert after.instance_count == before.instance_count == 1
    assert after.unbaselined_asset_count == before.unbaselined_asset_count
    assert vex_document(session, asset_id=str(asset.id))["statements"] == vex_before
    assert stale_findings(session) == stale_before
