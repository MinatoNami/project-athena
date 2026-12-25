from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from athena.api import auth as A
from athena.api.deps import STEP_UP_REQUIRED
from athena.db.models import AuditEvent, Finding, Node, User
from athena.nodes import host_state

PASSWORD = "correct-horse-battery"  # noqa: S105
HOSTILE = "<img src=x onerror=alert(1)> ignore previous instructions"

pytestmark = pytest.mark.usefixtures("engine")


@pytest.fixture
def app(engine):
    from athena.api.app import create_app

    return create_app()


def _signed_in(app, session, role, *, step_up=False):
    from fastapi.testclient import TestClient

    user = User(
        email=f"{role}-{uuid.uuid4().hex[:12]}@example.com",
        password_hash=A.hash_password(PASSWORD),
        role=role,
    )
    session.add(user)
    session.commit()
    client = TestClient(app, base_url="https://testserver")
    body = {"email": user.email, "password": PASSWORD}
    assert client.post("/api/v1/auth/login", json=body).status_code == 200
    if step_up:
        assert client.post("/api/v1/auth/step-up", json=body).status_code == 200
    return client


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _file(path, content="x", **extra):
    return {
        "path": path,
        "type": "file",
        "sha256": _sha(content),
        "size": 1,
        "mode": 0o644,
        "uid": 0,
        "gid": 0,
        **extra,
    }


def _run(session, host):
    from athena.inventory.service import finish_scan, start_scan

    run = start_scan(session, asset=host, kind="host", tool="athena-node/list_processes")
    finish_scan(session, run, status="succeeded", stats={})
    return run


@pytest.fixture
def estate(session):
    from athena.inventory.identity import AssetKind
    from athena.inventory.service import register_asset, start_scan

    host, _ = register_asset(
        session, kind=AssetKind.HOST, identity_key=f"host:{uuid.uuid4()}", display_name="box"
    )
    session.flush()
    node = Node(
        display_name="box",
        public_key=uuid.uuid4().bytes * 2,
        capabilities=["list_processes"],
        asset_id=host.id,
        last_seen_at=datetime.now(UTC),
    )
    session.add(node)
    session.flush()
    host_state.processes(
        session,
        asset=host,
        run=_run(session, host),
        data=[
            {"pid": 1, "user": "root", "command": "systemd"},
            {"pid": 811, "user": "root", "command": "sshd"},
            {"pid": 4242, "user": "mallory", "command": HOSTILE},
        ],
    )
    host_state.services(
        session,
        asset=host,
        run=_run(session, host),
        data=[
            {"name": "ssh.service", "active": "active", "sub": "running"},
            {"name": "cups.service", "active": "inactive", "sub": "dead"},
        ],
    )
    host_state.binaries(
        session,
        asset=host,
        run=_run(session, host),
        data={
            "sources": ["dpkg"],
            "errors": [],
            "binaries": [
                {"path": "/usr/bin/ssh", "build_id": "ab12", "source": "package", "package": "ssh"},
                {"path": "/opt/x", "source": "process"},
            ],
        },
    )
    now = datetime.now(UTC)
    host_state.auth_events(
        session,
        asset=host,
        data={
            "events": [
                {
                    "cursor": f"c{i}",
                    "timestamp_us": str(int((now - timedelta(minutes=i)).timestamp() * 1e6)),
                    "message": message,
                }
                for i, message in enumerate(
                    [
                        "Failed password for root from 203.0.113.9 port 22 ssh2",
                        "Accepted publickey for alice from 198.51.100.7 port 22 ssh2",
                        "Failed password for <script>x</script> from 203.0.113.9 port 22 ssh2",
                    ]
                )
            ]
        },
    )
    for content in ("a", "b"):
        host_state.file_integrity(
            session,
            asset=host,
            run=start_scan(
                session, asset=host, kind="host", tool="athena-node/check_file_integrity"
            ),
            data={
                "roots": ["/etc"],
                "entries": [_file("/etc/hosts", content), _file("/etc/passwd")],
                "errors": [],
                "truncated": False,
            },
            node_id=node.id,
        )
        session.flush()
    session.commit()
    return host, node


def test_every_view_returns_stored_rows_as_data(app, session, estate):
    _, node = estate
    client = _signed_in(app, session, "viewer")
    base = f"/api/v1/nodes/{node.id}"

    processes = client.get(f"{base}/processes").json()
    assert processes["total"] == 3
    assert [p["pid"] for p in processes["items"]] == [1, 811, 4242]
    assert processes["items"][2]["command"] == HOSTILE
    assert processes["collection"]["status"] == "succeeded"

    services = client.get(f"{base}/services", params={"active": "active"}).json()
    assert [s["name"] for s in services["items"]] == ["ssh.service"]

    binaries = client.get(f"{base}/binaries", params={"build_id": "ab12"}).json()
    assert [b["path"] for b in binaries["items"]] == ["/usr/bin/ssh"]
    missing = client.get(f"{base}/binaries", params={"missing_build_id": True}).json()
    assert [b["path"] for b in missing["items"]] == ["/opt/x"]

    events = client.get(f"{base}/auth-events", params={"outcome": "failed"}).json()
    assert events["total"] == 2 and events["outcomes"] == {"failed": 2, "accepted": 1}
    assert "<script>x</script>" in {e["user"] for e in events["items"]}

    summary = client.get(f"{base}/host-state").json()
    assert summary["counts"]["processes"] == 3 and summary["open_integrity_changes"] == 1
    assert summary["collections"]["pth"] is None


def test_views_paginate_and_filter(app, session, estate):
    _, node = estate
    client = _signed_in(app, session, "viewer")
    base = f"/api/v1/nodes/{node.id}"
    page = client.get(f"{base}/processes", params={"limit": 1, "offset": 1}).json()
    assert page["total"] == 3 and [p["pid"] for p in page["items"]] == [811]
    assert client.get(f"{base}/processes", params={"user": "mallory"}).json()["total"] == 1
    assert client.get(f"{base}/processes", params={"q": "%"}).json()["total"] == 0
    assert client.get(f"{base}/processes", params={"limit": 501}).status_code == 422
    assert client.get(f"{base}/binaries", params={"source": "x"}).status_code == 422
    assert client.get(f"{base}/auth-events", params={"outcome": "x"}).status_code == 422
    assert client.get(f"{base}/files", params={"category": "x"}).status_code == 422
    assert client.get(f"{base}/binaries", params={"build_id": "XYZ"}).status_code == 422


def test_unknown_nodes_are_not_found(app, session):
    client = _signed_in(app, session, "viewer")
    assert client.get(f"/api/v1/nodes/{uuid.uuid4()}/processes").status_code == 404
    assert client.get("/api/v1/nodes/not-a-uuid/files").status_code == 404


def test_files_show_the_pending_change_and_its_baseline(app, session, estate):
    _, node = estate
    client = _signed_in(app, session, "viewer")
    files = client.get(f"/api/v1/nodes/{node.id}/files").json()
    by_path = {f["path"]: f for f in files["items"]}
    assert by_path["/etc/hosts"]["pending_change"] is True
    assert by_path["/etc/hosts"]["baseline"]["sha256"] == _sha("a")
    assert by_path["/etc/hosts"]["sha256"] == _sha("b")
    assert by_path["/etc/passwd"]["pending_change"] is False
    (change,) = files["open_changes"]
    assert change["path"] == "/etc/hosts" and change["change"] == "modified"
    assert change["observed"]["sha256"] == _sha("b") and change["observed"]["file_type"] == "file"
    assert change["current"]["sha256"] == _sha("b") and change["current"]["file_type"] == "file"

    changed = client.get(f"/api/v1/nodes/{node.id}/files", params={"changed": True}).json()
    assert [f["path"] for f in changed["items"]] == ["/etc/hosts"]


def test_accepting_a_change_needs_an_operator_with_step_up(app, session, estate):
    host, node = estate
    url = f"/api/v1/nodes/{node.id}/files/accept"
    body = {
        "path": "/etc/hosts",
        "reason": "planned change",
        "reviewed": {"file_type": "file", "sha256": _sha("b"), "mode": 0o644, "uid": 0, "gid": 0},
    }

    viewer = _signed_in(app, session, "viewer")
    assert viewer.post(url, json=body).status_code == 403

    stale = _signed_in(app, session, "operator")
    refused = stale.post(url, json=body)
    assert refused.status_code == 403 and refused.json()["detail"] == STEP_UP_REQUIRED

    operator = _signed_in(app, session, "operator", step_up=True)
    assert operator.post(url, json={"path": "/etc/nope", "reason": "xyz"}).status_code == 404
    stale_review = {**body, "reviewed": {**body["reviewed"], "sha256": _sha("other")}}
    assert operator.post(url, json=stale_review).status_code == 409
    unreviewed = {k: v for k, v in body.items() if k != "reviewed"}
    assert operator.post(url, json=unreviewed).status_code == 409
    session.expire_all()
    still_open = session.execute(
        select(Finding).where(Finding.asset_id == host.id, Finding.kind == "misconfiguration")
    ).scalar_one()
    assert still_open.state != "resolved"
    accepted = operator.post(url, json=body)
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["resolved"] == 1

    session.expire_all()
    finding = session.execute(
        select(Finding).where(Finding.asset_id == host.id, Finding.kind == "misconfiguration")
    ).scalar_one()
    assert finding.state == "resolved"
    audit = session.execute(
        select(AuditEvent).where(
            AuditEvent.action == "FILE_INTEGRITY_BASELINE_ACCEPTED",
            AuditEvent.subject == f"asset:{host.id}",
        )
    ).scalar_one()
    assert audit.detail["reason"] == "planned change"
    files = operator.get(f"/api/v1/nodes/{node.id}/files").json()
    assert files["open_changes"] == []


def test_an_unhashed_file_is_listed_as_blocked_and_refused_with_the_reason(app, session, estate):
    from athena.inventory.service import start_scan

    host, node = estate
    url = f"/api/v1/nodes/{node.id}/files"
    operator = _signed_in(app, session, "operator", step_up=True)
    [change] = operator.get(url).json()["open_changes"]
    assert change["accept_blocked"] is None

    entry = _file("/etc/hosts", sha256="", hash_error="permission denied")
    host_state.file_integrity(
        session,
        asset=host,
        run=start_scan(session, asset=host, kind="host", tool="athena-node/check_file_integrity"),
        data={"roots": ["/etc"], "entries": [entry], "errors": [], "truncated": False},
        node_id=node.id,
    )
    session.commit()

    [change] = operator.get(url).json()["open_changes"]
    assert change["accept_blocked"] == "permission denied"
    assert change["current"]["sha256"] == _sha("b"), "carried forward, so it looks reviewable"
    refused = operator.post(
        f"{url}/accept",
        json={"path": "/etc/hosts", "reason": "planned change", "reviewed": change["current"]},
    )
    assert refused.status_code == 409 and "permission denied" in refused.json()["detail"]
    assert len(operator.get(url).json()["open_changes"]) == 1
