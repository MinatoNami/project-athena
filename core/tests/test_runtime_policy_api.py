from __future__ import annotations

import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select, text

from athena.db.models import AuditEvent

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


@pytest.fixture
def staff(engine):
    from sqlalchemy import delete
    from sqlalchemy.orm import Session

    from athena.api.auth import hash_token
    from athena.db.models import Session_, User

    created: dict[str, tuple[uuid.UUID, str]] = {}
    with Session(engine) as s:
        for role in ("viewer", "operator", "admin", "auditor", "approver"):
            user = User(
                email=f"rp-{role}-{uuid.uuid4().hex[:8]}@example.test",
                password_hash=secrets.token_hex(16),
                role=role,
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
            created[role] = (user.id, token)
        s.commit()
    yield created
    with Session(engine) as s:
        s.execute(delete(User).where(User.id.in_([u for u, _ in created.values()])))
        s.commit()


def _client(token: str):
    from fastapi.testclient import TestClient

    from athena.api.app import create_app
    from athena.api.auth import SESSION_COOKIE

    return TestClient(create_app(), cookies={SESSION_COOKIE: token})


def test_operator_generates_validates_and_observes_through_the_api(engine, staff):
    operator = _client(staff["operator"][1])
    name = _unique("api-block-nc")
    spec = {"type": "block_exec", "path": "/usr/bin/nc", "name": name}

    preview = operator.post("/api/v1/runtime-policies/preview", json={"spec": spec})
    assert preview.status_code == 200, preview.text
    assert preview.json()["mode"] == "observe"
    assert "action: Post" in preview.json()["yaml"]

    created = operator.post("/api/v1/runtime-policies", json={"spec": spec})
    assert created.status_code == 201, created.text
    policy_id = created.json()["id"]
    assert created.json()["content_hash"] == preview.json()["content_hash"]
    repeat = operator.post("/api/v1/runtime-policies", json={"spec": spec})
    assert repeat.status_code == 200 and repeat.json()["created"] is False

    early = operator.post(
        f"/api/v1/runtime-policies/{policy_id}/status", json={"status": "observing"}
    )
    assert early.status_code == 409

    validated = operator.post(f"/api/v1/runtime-policies/{policy_id}/validate")
    assert validated.status_code == 200 and validated.json()["status"] == "validated"
    observing = operator.post(
        f"/api/v1/runtime-policies/{policy_id}/status", json={"status": "observing"}
    )
    assert observing.status_code == 200 and observing.json()["status"] == "observing"
    enforcing = operator.post(
        f"/api/v1/runtime-policies/{policy_id}/status", json={"status": "enforcing"}
    )
    assert enforcing.status_code == 422

    viewer = _client(staff["viewer"][1])
    listed = viewer.get("/api/v1/runtime-policies", params={"name": name})
    assert listed.status_code == 200
    assert [p["id"] for p in listed.json()["policies"]] == [policy_id]
    assert "document" not in listed.json()["policies"][0]
    fetched = viewer.get(f"/api/v1/runtime-policies/{policy_id}")
    assert fetched.status_code == 200
    assert fetched.json()["yaml"].startswith("apiVersion: cilium.io/v1alpha1\n")
    assert fetched.json()["yaml"] == preview.json()["yaml"]

    from sqlalchemy.orm import Session

    with Session(engine) as s:
        actions = [e.action for e in _audit(s, f"runtime_policy:{policy_id}")]
        s.execute(text("DELETE FROM runtime_policy WHERE id = :id"), {"id": policy_id})
        s.commit()
    assert actions == [
        "RUNTIME_POLICY_CREATED",
        "RUNTIME_POLICY_VALIDATED",
        "RUNTIME_POLICY_STATUS",
    ]


def test_api_refuses_enforcing_and_wildcard_policies(staff):
    operator = _client(staff["operator"][1])
    refused = operator.post(
        "/api/v1/runtime-policies/preview",
        json={"spec": {"type": "kprobe", "call": "sys_ptrace", "actions": ["Sigkill"]}},
    )
    assert refused.status_code == 422
    assert "observe mode" in refused.text
    override = operator.post(
        "/api/v1/runtime-policies/preview",
        json={
            "spec": {
                "type": "uprobe",
                "path": "/usr/lib/libssl.so.3",
                "symbols": ["SSL_write"],
                "actions": ["Override"],
            }
        },
    )
    assert override.status_code == 422 and "uprobe Override" in override.text
    malformed = operator.post(
        "/api/v1/runtime-policies", json={"spec": {"type": "block_exec", "path": "/bin/*"}}
    )
    assert malformed.status_code == 422
    both = operator.post("/api/v1/runtime-policies", json={"spec": {}, "document": {}})
    assert both.status_code == 422


def test_api_validates_supplied_documents_without_storing(staff):
    operator = _client(staff["operator"][1])
    good = operator.post(
        "/api/v1/runtime-policies/validate",
        json={"document": _fixture("valid_tracepoint_lsm.json")},
    )
    assert good.status_code == 200 and good.json()["ok"] is True
    bad = operator.post(
        "/api/v1/runtime-policies/validate",
        json={"document": _fixture("invalid_wildcard_binary.json")},
    )
    assert bad.status_code == 200 and bad.json()["ok"] is False
    assert bad.json()["content_hash"]


@pytest.mark.parametrize("role", ["viewer", "auditor", "approver"])
@pytest.mark.parametrize(
    "method,path,body",
    [
        (
            "POST",
            "/api/v1/runtime-policies/preview",
            {"spec": {"type": "block_exec", "path": "/bin/x"}},
        ),
        ("POST", "/api/v1/runtime-policies/validate", {"document": {}}),
        ("POST", "/api/v1/runtime-policies", {"spec": {"type": "block_exec", "path": "/bin/x"}}),
        ("POST", f"/api/v1/runtime-policies/{uuid.uuid4()}/validate", None),
        ("POST", f"/api/v1/runtime-policies/{uuid.uuid4()}/status", {"status": "observing"}),
    ],
)
def test_non_operators_cannot_generate_or_change_policies(staff, role, method, path, body):
    response = _client(staff[role][1]).request(method, path, json=body)
    assert response.status_code == 403


def test_admin_may_generate_and_unknown_ids_are_404(staff):
    admin = _client(staff["admin"][1])
    preview = admin.post(
        "/api/v1/runtime-policies/preview",
        json={"spec": {"type": "deny_connect", "port": 4444}},
    )
    assert preview.status_code == 200
    assert admin.get(f"/api/v1/runtime-policies/{uuid.uuid4()}").status_code == 404
    assert admin.post(f"/api/v1/runtime-policies/{uuid.uuid4()}/validate").status_code == 404
