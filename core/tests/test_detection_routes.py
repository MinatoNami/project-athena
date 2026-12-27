from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from athena.api import auth as A
from athena.api.app import create_app
from athena.db.models import DetectionRule, DetectionSuppression, Finding, User
from athena.detection import service as detection
from athena.detection.rules import set_status
from athena.telemetry.service import ingest_records
from tests.detection_fixtures import clear_detection_side_effects, tetragon_exec

PASSWORD = "correct-horse-battery"  # noqa: S105
SHADOW = uuid.UUID("6b1d3c2e-5a0f-4e7b-9d61-0c8a2f4e1a01")


@pytest.fixture
def people(engine):
    app = create_app()
    made: list[uuid.UUID] = []

    def signed_in(role: str, *, step_up: bool = True) -> TestClient:
        with Session(engine) as s:
            user = User(
                email=f"det-{role}-{uuid.uuid4().hex[:10]}@example.com",
                password_hash=A.hash_password(PASSWORD),
                role=role,
            )
            s.add(user)
            s.commit()
            made.append(user.id)
            email = user.email
        client = TestClient(app, base_url="https://testserver")
        body = {"email": email, "password": PASSWORD}
        assert client.post("/api/v1/auth/login", json=body).status_code == 200
        if step_up:
            assert client.post("/api/v1/auth/step-up", json=body).status_code == 200
        return client

    with Session(engine) as s:
        detection.ensure_rules_synced(s)
        s.commit()
    yield signed_in
    with Session(engine) as s:
        set_status(s, SHADOW, "enabled", actor="test:cleanup")
        s.execute(delete(User).where(User.id.in_(made)))
        s.commit()
    clear_detection_side_effects(engine)


def test_coverage_keeps_the_panel_shape(people):
    response = people("viewer", step_up=False).get("/api/v1/detection/coverage")
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"tactics"}
    for row in body["tactics"]:
        assert set(row) == {"tactic", "techniques_total", "techniques_covered", "rules"}
    impact = next(t for t in body["tactics"] if t["tactic"] == "impact")
    assert impact["rules"] >= 2 and impact["techniques_covered"] >= 1


def test_rules_are_listed_with_attack_names(people):
    client = people("viewer", step_up=False)
    rules = client.get("/api/v1/detection/rules").json()["rules"]
    shadow = next(r for r in rules if r["id"] == str(SHADOW))
    assert shadow["attack"][0] == {
        "id": "T1490",
        "name": "Inhibit System Recovery",
        "tactics": ["impact"],
    }
    assert "yaml" not in shadow
    detail = client.get(f"/api/v1/detection/rules/{SHADOW}").json()
    assert "vssadmin" in detail["yaml"] and detail["versions"][0]["version"] >= 1
    assert client.get(f"/api/v1/detection/rules/{uuid.uuid4()}").status_code == 404
    assert client.get("/api/v1/detection/rules/not-a-uuid").status_code == 404


def test_only_an_admin_with_step_up_changes_a_rule_and_it_is_audited(engine, people):
    path = f"/api/v1/detection/rules/{SHADOW}/status"
    assert people("operator").post(path, json={"status": "disabled"}).status_code == 403
    assert people("admin", step_up=False).post(path, json={"status": "disabled"}).status_code in (
        401,
        403,
    )
    admin = people("admin")
    assert admin.post(path, json={"status": "bogus"}).status_code == 422
    response = admin.post(path, json={"status": "disabled"})
    assert response.status_code == 200 and response.json()["status"] == "disabled"
    with Session(engine) as s:
        row = s.get(DetectionRule, SHADOW)
        assert row.status == "disabled" and row.status_set_by.startswith("user:")
        audited = s.execute(
            text(
                "SELECT detail FROM audit_event WHERE action = 'DETECTION_RULE_STATUS_SET' "
                "AND subject = :s ORDER BY seq DESC LIMIT 1"
            ),
            {"s": f"detection_rule:{SHADOW}"},
        ).scalar_one()
    assert audited["to"] == "disabled"
    assert admin.post(path, json={"status": "enabled"}).status_code == 200


def test_an_operator_suppresses_a_detection_and_revokes_it(engine, people):
    node = f"det-{uuid.uuid4().hex[:10]}"
    moment = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=20)
    with Session(engine) as s:
        batch = uuid.uuid4()
        ingest_records(
            s,
            batch_id=batch,
            source_id=f"det.{uuid.uuid4().hex[:8]}",
            fmt="tetragon",
            records=[
                tetragon_exec(
                    "/usr/bin/vssadmin", "delete shadows", node=node, time=moment.isoformat()
                )
            ],
            now=moment,
        )
        detection.run_batch(s, batch)
        finding_id = s.execute(
            select(Finding.id).where(
                Finding.kind == "detection", Finding.identity_ref == f"host:{node}"
            )
        ).scalar_one()
        s.commit()
    operator = people("operator")
    path = f"/api/v1/detection/findings/{finding_id}/suppress"
    body = {"reason_code": "false_positive", "reason": "Snapshot pruning job on this host"}
    assert people("viewer").post(path, json=body).status_code == 403
    created = operator.post(path, json=body)
    assert created.status_code == 201, created.text
    suppression = created.json()
    assert suppression["subject_ref"] == f"host:{node}" and suppression["active"]
    assert operator.post(path, json=body).status_code == 422
    listed = operator.get("/api/v1/detection/suppressions").json()["suppressions"]
    assert suppression["id"] in {s["id"] for s in listed}
    revoke = f"/api/v1/detection/suppressions/{suppression['id']}/revoke"
    assert operator.post(revoke).status_code == 200
    assert operator.post(revoke).status_code == 409
    assert (
        operator.post(f"/api/v1/detection/findings/{uuid.uuid4()}/suppress", json=body).status_code
        == 404
    )
    with Session(engine) as s:
        s.execute(
            delete(DetectionSuppression).where(
                DetectionSuppression.id == uuid.UUID(suppression["id"])
            )
        )
        s.commit()
