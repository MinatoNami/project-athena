from __future__ import annotations

import json
import uuid

import pytest
from sqlalchemy import text

from athena.notify.transport import Reply
from tests import test_approvals_api as shared
from tests.playbook_support import forked, gated
from tests.signer_support import drop_finding, make_finding, wipe_signer_state

_client = shared._client
api = shared.api
grant_key = shared.grant_key
mandate_key = shared.mandate_key
signer_http = shared.signer_http
signer_service = shared.signer_service
users = shared.users

MALICIOUS = "playbook--61fb045e-562f-4f9c-a69b-1f2477138a3a"
KEV = "playbook--c3e2e659-0781-44ed-a05c-ff47189c4eb2"


def _wipe(engine):
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM playbook_run"))
        connection.execute(text("DELETE FROM playbook_version"))
        connection.execute(
            text("DELETE FROM notification WHERE group_key LIKE 'change.pending_approval:%'")
        )
        connection.execute(
            text(
                "UPDATE action_autonomy SET level = 1, max_concurrent = NULL, "
                "requires_window = false WHERE action_class = 'noop'"
            )
        )
        connection.execute(text("DELETE FROM change_window"))
        wipe_signer_state(connection)


@pytest.fixture
def finding(engine):
    _wipe(engine)
    made = make_finding(engine)
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE finding SET fixed_version = '1.0.1' WHERE id = :id"), {"id": made[0]}
        )
    yield made[0]
    _wipe(engine)
    drop_finding(engine, made)


@pytest.fixture
def operator(api, users):
    return _client(api, users, "operator")


@pytest.fixture
def admin(api, users):
    return _client(api, users, "admin")


def _import(admin, doc):
    answer = admin.post("/api/v1/playbooks/import", json=doc)
    assert answer.status_code == 201, answer.text
    return answer.json()


def _start(client, finding_id, **body):
    answer = client.post("/api/v1/playbooks/runs", json={"finding_id": str(finding_id), **body})
    assert answer.status_code == 201, answer.text
    return answer.json()


def _step(run, step_id):
    return next(s for s in run["steps"] if s["step_id"] == step_id)


def _complete(client, run, step_id, outcome="success", **output):
    return client.post(
        f"/api/v1/playbooks/runs/{run['id']}/steps/{step_id}/complete",
        json={"outcome": outcome, "output": output},
    )


def _count(engine, sql, **params):
    with engine.connect() as connection:
        return connection.execute(text(sql), params).scalar_one()


def _settle_record(engine, proposal_id, state):
    with engine.begin() as connection:
        connection.execute(text("ALTER TABLE change_record DISABLE TRIGGER change_record_guard"))
        connection.execute(
            text(
                "UPDATE change_record SET state = :s WHERE id = "
                "(SELECT change_record_id FROM approval_proposal WHERE id = :p)"
            ),
            {"s": state, "p": uuid.UUID(proposal_id)},
        )
        connection.execute(text("ALTER TABLE change_record ENABLE TRIGGER change_record_guard"))


def test_an_executor_step_becomes_a_proposal_never_an_execution(engine, admin, operator, finding):
    doc, ids = gated()
    version = _import(admin, doc)
    run = _start(operator, finding, playbook_version_id=version["id"])
    assert _step(run, ids["assess"])["state"] == "awaiting_operator"
    run = _complete(operator, run, ids["assess"], compromised=True).json()
    act = _step(run, ids["act"])
    assert act["state"] == "proposed" and act["proposal_id"]
    assert run["state"] == "active"
    proposal = operator.get(f"/api/v1/approvals/proposals/{act['proposal_id']}").json()
    assert proposal["state"] == "ready"
    assert proposal["change_record"]["state"] == "proposed"
    assert proposal["change_record"]["action"] == "noop"
    assert proposal["change_record"]["target"].startswith("asset:")
    assert proposal["change_record"]["finding_id"] == str(finding)
    assert _count(engine, "SELECT count(*) FROM approval_grant") == 0
    assert (
        _count(
            engine,
            "SELECT count(*) FROM change_record WHERE state <> 'proposed' AND finding_id = :f",
            f=finding,
        )
        == 0
    )
    assert (
        _count(
            engine,
            "SELECT count(*) FROM audit_event WHERE action = 'APPROVAL_PROPOSED' "
            "AND detail->'origin'->>'playbook_run' = :r",
            r=run["id"],
        )
        == 1
    )


def test_the_run_finishes_only_once_the_change_is_verified(engine, admin, operator, finding):
    doc, ids = gated()
    version = _import(admin, doc)
    run = _start(operator, finding, playbook_version_id=version["id"])
    run = _complete(operator, run, ids["assess"], compromised=True).json()
    proposal_id = _step(run, ids["act"])["proposal_id"]
    advanced = operator.post(f"/api/v1/playbooks/runs/{run['id']}/advance").json()
    assert _step(advanced, ids["act"])["state"] == "proposed"
    assert advanced["state"] == "active"
    _settle_record(engine, proposal_id, "verified")
    advanced = operator.post(f"/api/v1/playbooks/runs/{run['id']}/advance").json()
    assert _step(advanced, ids["act"])["state"] == "completed"
    assert _step(advanced, ids["end"])["state"] == "completed"
    assert advanced["state"] == "completed"


def test_a_failed_change_fails_the_run(engine, admin, operator, finding):
    doc, ids = gated()
    version = _import(admin, doc)
    run = _start(operator, finding, playbook_version_id=version["id"])
    run = _complete(operator, run, ids["assess"], compromised=True).json()
    _settle_record(engine, _step(run, ids["act"])["proposal_id"], "failed")
    advanced = operator.post(f"/api/v1/playbooks/runs/{run['id']}/advance").json()
    assert advanced["state"] == "failed"
    assert _step(advanced, ids["act"])["state"] == "failed"
    assert "on_failure" in advanced["failure_reason"]


def test_a_withdrawn_proposal_is_a_failure_not_a_success(engine, admin, operator, finding):
    doc, ids = gated()
    version = _import(admin, doc)
    run = _start(operator, finding, playbook_version_id=version["id"])
    run = _complete(operator, run, ids["assess"], compromised=True).json()
    proposal_id = _step(run, ids["act"])["proposal_id"]
    assert operator.post(f"/api/v1/approvals/proposals/{proposal_id}/withdraw").status_code == 200
    advanced = operator.post(f"/api/v1/playbooks/runs/{run['id']}/advance").json()
    assert advanced["state"] == "failed"


def test_the_condition_takes_the_false_branch(engine, admin, operator, finding):
    doc, ids = gated()
    version = _import(admin, doc)
    run = _start(operator, finding, playbook_version_id=version["id"])
    run = _complete(operator, run, ids["assess"], compromised=False).json()
    assert _step(run, ids["gate"])["output"] == {"result": False}
    assert _step(run, ids["skip"])["state"] == "awaiting_operator"
    assert all(s["step_id"] != ids["act"] for s in run["steps"])
    assert _count(engine, "SELECT count(*) FROM approval_proposal") == 0
    run = _complete(operator, run, ids["skip"]).json()
    assert run["state"] == "completed"


def test_a_condition_over_the_finding_is_evaluated(engine, admin, operator, finding):
    doc, ids = gated()
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE finding SET risk_band = 'low' WHERE id = :id"), {"id": finding}
        )
    version = _import(admin, doc)
    run = _start(operator, finding, playbook_version_id=version["id"])
    run = _complete(operator, run, ids["assess"], compromised=True).json()
    assert _step(run, ids["gate"])["output"] == {"result": False}


def test_a_human_task_must_record_its_declared_outputs(admin, operator, finding):
    doc, ids = gated()
    version = _import(admin, doc)
    run = _start(operator, finding, playbook_version_id=version["id"])
    assert _complete(operator, run, ids["assess"]).status_code == 422
    assert _complete(operator, run, ids["assess"], compromised=True, extra=True).status_code == 422
    assert _complete(operator, run, ids["gate"]).status_code == 404
    assert _complete(operator, run, ids["assess"], compromised=True).status_code == 200
    assert _complete(operator, run, ids["assess"], compromised=True).status_code == 409


def test_a_failed_human_task_without_on_failure_fails_the_run(admin, operator, finding):
    doc, ids = gated()
    version = _import(admin, doc)
    run = _start(operator, finding, playbook_version_id=version["id"])
    run = _complete(operator, run, ids["assess"], outcome="failure").json()
    assert run["state"] == "failed"
    assert _step(run, ids["assess"])["state"] == "failed"


def test_parallel_branches_join_before_continuing(engine, admin, operator, finding):
    doc, ids = forked()
    version = _import(admin, doc)
    run = _start(operator, finding, playbook_version_id=version["id"])
    assert _step(run, ids["fork"])["state"] == "joining"
    assert _step(run, ids["left"])["state"] == "proposed"
    assert _step(run, ids["right"])["state"] == "awaiting_operator"
    run = _complete(operator, run, ids["right"], found=False).json()
    assert _step(run, ids["fork"])["state"] == "joining"
    assert all(s["step_id"] != ids["after"] for s in run["steps"])
    _settle_record(engine, _step(run, ids["left"])["proposal_id"], "verified")
    run = operator.post(f"/api/v1/playbooks/runs/{run['id']}/advance").json()
    assert _step(run, ids["fork"])["state"] == "completed"
    assert _step(run, ids["after"])["state"] == "awaiting_operator"
    run = _complete(operator, run, ids["after"]).json()
    assert run["state"] == "completed"


def test_a_shipped_playbook_blocks_on_an_action_core_cannot_plan_yet(engine, operator, finding):
    run = _start(operator, finding, playbook_id=MALICIOUS)
    assess = next(s for s in run["steps"] if s["name"] == "Assess")
    run = _complete(operator, run, assess["step_id"], exposed_secrets=True).json()
    rotate = next(s for s in run["steps"] if s["action"] == "secret.rotate")
    assert rotate["state"] == "blocked"
    assert "no deterministic dry run" in rotate["reason"]
    hunt = next(s for s in run["steps"] if ".pth" in s["name"])
    assert hunt["state"] == "awaiting_operator"
    assert run["state"] == "active"
    assert _count(engine, "SELECT count(*) FROM change_record") == 0


def test_a_shipped_playbook_proposes_once_a_planner_exists(engine, monkeypatch, operator, finding):
    from athena.approvals import plans

    def planner(target, parameters):
        return {"action": "fake", "target": target, "parameters": dict(parameters)}

    run = _start(operator, finding, playbook_id=MALICIOUS)
    assess = next(s for s in run["steps"] if s["name"] == "Assess")
    run = _complete(operator, run, assess["step_id"], exposed_secrets=True).json()
    monkeypatch.setitem(plans.PLANNERS, "secret.rotate", planner)
    monkeypatch.setitem(plans.PLANNERS, "package.pin", planner)
    run = operator.post(f"/api/v1/playbooks/runs/{run['id']}/advance").json()
    rotate = next(s for s in run["steps"] if s["action"] == "secret.rotate")
    assert rotate["state"] == "proposed"
    hunt = next(s for s in run["steps"] if ".pth" in s["name"])
    run = _complete(operator, run, hunt["step_id"], found_pth_hooks=False).json()
    _settle_record(engine, rotate["proposal_id"], "verified")
    run = operator.post(f"/api/v1/playbooks/runs/{run['id']}/advance").json()
    pin = next(s for s in run["steps"] if s["action"] == "package.pin")
    assert pin["state"] == "proposed"
    with engine.connect() as connection:
        parameters = connection.execute(
            text(
                "SELECT c.parameters FROM change_record c JOIN approval_proposal p "
                "ON p.change_record_id = c.id WHERE p.id = :p"
            ),
            {"p": uuid.UUID(pin["proposal_id"])},
        ).scalar_one()
    assert parameters["version"] == "1.0.1"
    assert parameters["ecosystem"] == "pypi"


def test_a_missing_placeholder_value_blocks_rather_than_guessing(
    engine, monkeypatch, operator, finding
):
    from athena.approvals import plans

    with engine.begin() as connection:
        connection.execute(
            text("UPDATE finding SET fixed_version = NULL WHERE id = :id"), {"id": finding}
        )
    monkeypatch.setitem(plans.PLANNERS, "package.pin", lambda t, p: {"t": t, "p": dict(p)})
    monkeypatch.setitem(plans.PLANNERS, "secret.rotate", lambda t, p: {"t": t})
    run = _start(operator, finding, playbook_id=MALICIOUS)
    assess = next(s for s in run["steps"] if s["name"] == "Assess")
    run = _complete(operator, run, assess["step_id"], exposed_secrets=False).json()
    hunt = next(s for s in run["steps"] if ".pth" in s["name"])
    run = _complete(operator, run, hunt["step_id"], found_pth_hooks=False).json()
    pin = next(s for s in run["steps"] if s["action"] == "package.pin")
    assert pin["state"] == "blocked"
    assert "fixed_version" in pin["reason"]


def test_the_kev_playbook_contains_through_a_proposal(engine, monkeypatch, operator, finding):
    from athena.approvals import plans

    monkeypatch.setitem(plans.PLANNERS, "host.container_isolate", lambda t, p: {"isolate": t})
    run = _start(operator, finding, playbook_id=KEV)
    assess = next(s for s in run["steps"] if s["name"] == "Assess")
    run = _complete(operator, run, assess["step_id"], compromised=True, containerised=True).json()
    isolate = next(s for s in run["steps"] if s["action"] == "host.container_isolate")
    assert isolate["state"] == "proposed"
    assert isolate["d3fend"] == "D3-NI"


def test_starting_a_shipped_playbook_stores_one_immutable_version(engine, operator, finding):
    _start(operator, finding, playbook_id=KEV)
    _start(operator, finding, playbook_id=KEV)
    assert _count(engine, "SELECT count(*) FROM playbook_version") == 1
    with pytest.raises(Exception, match="immutable"):
        with engine.begin() as connection:
            connection.execute(text("UPDATE playbook_version SET name = 'changed'"))


def test_import_versions_and_deduplicates(admin, finding):
    doc, _ = gated()
    first = _import(admin, doc)
    assert first["version"] == 1 and first["created"] is True
    again = admin.post("/api/v1/playbooks/import", json=doc)
    assert again.json()["created"] is False and again.json()["id"] == first["id"]
    doc["name"] = "Renamed"
    assert _import(admin, doc)["version"] == 2
    listing = admin.get("/api/v1/playbooks").json()
    ids = {p["playbook_id"] for p in listing["playbooks"]}
    assert {doc["id"], MALICIOUS, KEV} <= ids
    assert listing["d3fend"]["version"] == "1.6.0"
    assert listing["tracecat_enabled"] is False


def test_import_refuses_a_malformed_playbook(admin, finding):
    doc, ids = gated()
    doc["workflow"][ids["act"]]["commands"][0]["command"] = "shell.exec"
    answer = admin.post("/api/v1/playbooks/import", json=doc)
    assert answer.status_code == 422
    assert "registered executor action" in answer.json()["detail"]


def test_only_an_admin_imports(operator, finding):
    doc, _ = gated()
    assert operator.post("/api/v1/playbooks/import", json=doc).status_code == 403


def test_a_viewer_reads_but_cannot_start_a_run(api, users, finding):
    viewer = _client(api, users, "viewer")
    assert viewer.get("/api/v1/playbooks").status_code == 200
    assert viewer.get("/api/v1/playbooks/runs").status_code == 200
    answer = viewer.post(
        "/api/v1/playbooks/runs", json={"finding_id": str(finding), "playbook_id": KEV}
    )
    assert answer.status_code == 403


def test_starting_a_run_needs_a_fresh_step_up(api, users, finding):
    operator = _client(api, users, "operator", step_up=False)
    answer = operator.post(
        "/api/v1/playbooks/runs", json={"finding_id": str(finding), "playbook_id": KEV}
    )
    assert answer.status_code == 403


def test_unknown_playbooks_and_findings_are_not_found(operator, finding):
    missing = "playbook--00000000-0000-4000-8000-000000000000"
    answer = operator.post(
        "/api/v1/playbooks/runs", json={"finding_id": str(finding), "playbook_id": missing}
    )
    assert answer.status_code == 404
    answer = operator.post(
        "/api/v1/playbooks/runs", json={"finding_id": str(uuid.uuid4()), "playbook_id": KEV}
    )
    assert answer.status_code == 404


def test_runs_are_listed_and_audited(engine, operator, finding):
    run = _start(operator, finding, playbook_id=KEV)
    listed = operator.get("/api/v1/playbooks/runs", params={"finding_id": str(finding)}).json()
    assert [r["id"] for r in listed["runs"]] == [run["id"]]
    for action in ("PLAYBOOK_RUN_STARTED", "PLAYBOOK_TASK_OPENED"):
        assert (
            _count(
                engine,
                "SELECT count(*) FROM audit_event WHERE action = :a AND subject = :s",
                a=action,
                s=f"playbook_run:{run['id']}",
            )
            == 1
        )


class _FakeTransport:
    def __init__(self, status=200):
        self.sent = []
        self.status = status

    def exchange(self, *, method, host, url, body, headers):
        self.sent.append({"method": method, "host": host, "url": url, "body": json.loads(body)})
        return Reply(status=self.status, data=b"")


def test_tracecat_export_is_off_by_default(operator, finding):
    run = _start(operator, finding, playbook_id=KEV)
    answer = operator.post(f"/api/v1/playbooks/runs/{run['id']}/export/tracecat")
    assert answer.status_code == 409


def test_tracecat_export_posts_the_run_when_configured(engine, monkeypatch, operator, finding):
    from athena.config import get_settings
    from athena.notify import transport

    fake = _FakeTransport()
    monkeypatch.setattr(transport, "_transport", fake)
    monkeypatch.setattr(
        get_settings(), "tracecat_webhook_url", "https://tracecat.example.test/webhooks/w/s"
    )
    run = _start(operator, finding, playbook_id=KEV)
    answer = operator.post(f"/api/v1/playbooks/runs/{run['id']}/export/tracecat")
    assert answer.status_code == 200, answer.text
    assert fake.sent[0]["host"] == "tracecat.example.test"
    assert fake.sent[0]["body"]["schema"] == "athena.playbook_run.v1"
    assert fake.sent[0]["body"]["run"]["id"] == run["id"]
    assert all("output" not in step for step in fake.sent[0]["body"]["steps"])
    assert (
        _count(
            engine,
            "SELECT count(*) FROM audit_event WHERE action = 'PLAYBOOK_RUN_EXPORTED' "
            "AND subject = :s",
            s=f"playbook_run:{run['id']}",
        )
        == 1
    )
