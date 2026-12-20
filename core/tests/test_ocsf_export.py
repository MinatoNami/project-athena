from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from athena.db.models import (
    FINDING_KINDS,
    VULNERABILITY,
    Asset,
    AuditEvent,
    Component,
    Finding,
    Node,
    Vulnerability,
)
from athena.export.ocsf import (
    CLASS_FIELDS,
    OCSF_VERSION,
    generic_event,
    ocsf_findings,
    validate,
    vulnerability_event,
)
from athena.findings.kinds import (
    CLASS_UID,
    RECORDABLE_KINDS,
    FindingSpec,
    Subject,
    record_finding,
    resolve_absent,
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


def test_ocsf_export_validates_for_every_kind(session):
    asset = _asset(session)
    node = _node(session, asset)
    _vulnerability_finding(session, asset)
    for kind in sorted(RECORDABLE_KINDS):
        record_finding(session, _spec(kind, Subject(asset_id=asset.id, node_id=node.id)))

    events = ocsf_findings(session, asset_id=str(asset.id))
    assert len(events) == 1 + len(RECORDABLE_KINDS)
    for event in events:
        assert validate(event) == [], event
        assert event["metadata"]["version"] == OCSF_VERSION
        assert event["category_uid"] == 2
    by_kind = {event["unmapped"]["athena_kind"]: event for event in events}
    assert {kind: e["class_uid"] for kind, e in by_kind.items()} == {
        kind: CLASS_UID[kind] for kind in by_kind
    }
    vuln = by_kind[VULNERABILITY]
    assert vuln["class_name"] == "Vulnerability Finding"
    assert vuln["vulnerabilities"][0]["cve"]["uid"].startswith("CVE-K-")
    assert vuln["vulnerabilities"][0]["is_fix_available"] is True
    assert vuln["severity_id"] == 4
    assert by_kind["secret"]["resources"][1]["type"] == "node"
    assert ocsf_findings(session, asset_id=str(asset.id), kind="secret") == [by_kind["secret"]]


def test_every_finding_class_has_a_field_structure():
    assert set(CLASS_UID.values()) == set(CLASS_FIELDS)
    assert set(CLASS_UID) == set(FINDING_KINDS)


def test_validation_names_what_is_wrong(session):
    asset = _asset(session)
    finding, vulnerability, component = _vulnerability_finding(session, asset)
    good = vulnerability_event(finding, vulnerability, asset, component)

    missing = {k: v for k, v in good.items() if k != "vulnerabilities"}
    assert "event.vulnerabilities is missing" in validate(missing)
    assert validate({**good, "type_uid": 200203}) == [
        "event.type_uid does not match class_uid and activity_id"
    ]
    assert validate({**good, "class_uid": 4001}) == ["event.class_uid 4001 is not a finding class"]
    assert validate({**good, "time": "now"}) == ["event.time has the wrong type"]
    wrong_version = {**good, "metadata": {**good["metadata"], "version": "1.0.0"}}
    assert validate(wrong_version) == ["event.metadata.version is not the pinned OCSF version"]

    secret, _ = record_finding(session, _spec("secret", Subject(asset_id=asset.id)))
    event = generic_event(secret, asset, None)
    del event["data_security"]
    assert validate(event) == ["event.data_security is missing"]


def test_resolved_findings_export_as_closed(session):
    asset = _asset(session)
    subject = Subject(asset_id=asset.id)
    finding, _ = record_finding(session, _spec("exposure", subject))
    resolve_absent(session, kind="exposure", subject=subject, present=set(), complete=True)
    event = generic_event(finding, asset, None)
    assert (event["activity_name"], event["status"], event["type_uid"]) == (
        "Close",
        "Resolved",
        200303,
    )


def test_the_ocsf_route_exports_and_audits(engine):
    from fastapi.testclient import TestClient
    from sqlalchemy import delete
    from sqlalchemy.orm import Session

    from athena.api.app import create_app
    from athena.api.auth import SESSION_COOKIE, hash_token
    from athena.db.models import Session_, User

    with Session(engine) as s:
        user = User(
            email=f"ocsf-{uuid.uuid4().hex[:8]}@example.test",
            password_hash=secrets.token_hex(16),
            role="admin",
        )
        s.add(user)
        s.flush()
        token = secrets.token_urlsafe(32)
        s.add(
            Session_(
                user_id=user.id,
                token_hash=hash_token(token),
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
        )
        s.commit()
        user_id = user.id
    try:
        client = TestClient(create_app(), cookies={SESSION_COOKIE: token})
        response = client.get("/api/v1/export/ocsf")
        assert response.status_code == 200, response.text
        assert isinstance(response.json(), list)
        assert all(validate(event) == [] for event in response.json())
        assert client.get("/api/v1/export/ocsf?kind=unheard_of").status_code == 422
        with Session(engine) as s:
            exported = s.execute(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.actor == f"user:{user_id}", AuditEvent.action == "OCSF_EXPORTED")
            ).scalar_one()
        assert exported == 1
    finally:
        with Session(engine) as s:
            s.execute(delete(User).where(User.id == user_id))
            s.commit()
