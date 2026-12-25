from __future__ import annotations

import json
import threading
import time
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


def _wipe(engine, finding_id=None):
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM playbook_run"))
        connection.execute(text("DELETE FROM playbook_version"))
        connection.execute(text("DELETE FROM approval_proposal"))
        connection.execute(
            text("DELETE FROM patch_workspace WHERE finding_id = :id"), {"id": finding_id}
        )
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
        connection.execute(text("DELETE FROM executor_credential WHERE name = 'slack-bot'"))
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
    _wipe(engine, made[0])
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


def test_a_step_blocks_on_an_action_core_cannot_plan_yet(
    engine, monkeypatch, admin, operator, finding
):
    from athena.playbooks import actions
    from tests.playbook_support import executor_step, linear, sid

    monkeypatch.setitem(actions.EXECUTOR_ACTIONS, "test.unplanned", "A catalogued action")
    act = sid("action")
    doc, _ = linear((act, executor_step("test.unplanned")))
    run = _start(operator, finding, playbook_version_id=_import(admin, doc)["id"])
    step = _step(run, act)
    assert step["state"] == "blocked"
    assert "no deterministic dry run for test.unplanned" in step["reason"]
    assert run["state"] == "active"
    assert _count(engine, "SELECT count(*) FROM change_record") == 0


def test_every_shipped_executor_action_has_a_planner():
    from athena.approvals.plans import PLANNERS
    from athena.playbooks.actions import AWAITING_PLANNER, EXECUTOR_ACTIONS

    assert AWAITING_PLANNER == frozenset()
    assert set(EXECUTOR_ACTIONS) <= set(PLANNERS)


def test_a_step_without_its_target_blocks_rather_than_guessing(engine, operator, finding):
    run = _start(operator, finding, playbook_id=KEV)
    assess = next(s for s in run["steps"] if s["name"] == "Assess")
    run = _complete(operator, run, assess["step_id"], compromised=True, containerised=False).json()
    block = next(s for s in run["steps"] if s["action"] == "indicator.block")
    assert block["state"] == "blocked"
    assert block["reason"] == "the finding has no node to act on"


SLACK_ROTATION = {
    "provider": "slack",
    "credential": "slack-bot",
    "credentials": ["slack-bot"],
    "egress": ["slack.com:443"],
    "owner_confirmed_by": "Dana, service owner",
    "replacement_confirmed": True,
}


def _parameters(client, run, step_id, parameters):
    return client.post(
        f"/api/v1/playbooks/runs/{run['id']}/steps/{step_id}/parameters",
        json={"parameters": parameters},
    )


def _seal_slack_bot(engine) -> str:
    with engine.begin() as connection:
        return connection.execute(
            text(
                "INSERT INTO executor_credential (name, key_id, sealed, submitted_by) VALUES "
                "('slack-bot', '0000000000000000', decode(repeat('ab', 80), 'hex'), "
                "gen_random_uuid()) RETURNING revision"
            )
        ).scalar_one()


def test_rotation_is_proposed_once_the_operator_supplies_its_parameters(engine, operator, finding):
    run = _start(operator, finding, playbook_id=MALICIOUS)
    assess = next(s for s in run["steps"] if s["name"] == "Assess")
    run = _complete(operator, run, assess["step_id"], exposed_secrets=True).json()
    rotate = next(s for s in run["steps"] if s["action"] == "secret.rotate")
    assert rotate["state"] == "blocked"
    assert "the proposal was refused" in rotate["reason"]
    incomplete = _parameters(operator, run, rotate["step_id"], {"provider": "slack"}).json()
    assert _step(incomplete, rotate["step_id"])["state"] == "blocked"
    unsealed = _parameters(operator, run, rotate["step_id"], SLACK_ROTATION).json()
    assert "no credential named slack-bot" in _step(unsealed, rotate["step_id"])["reason"]
    revision = _seal_slack_bot(engine)
    run = _parameters(operator, run, rotate["step_id"], SLACK_ROTATION).json()
    rotate = _step(run, rotate["step_id"])
    assert rotate["state"] == "proposed"
    proposal = operator.get(f"/api/v1/approvals/proposals/{rotate['proposal_id']}").json()
    assert proposal["change_record"]["action"] == "secret.rotate"
    assert proposal["change_record"]["target"] == f"finding:{finding}"
    assert proposal["change_record"]["state"] == "proposed"
    assert proposal["change_record"]["dry_run_output"]["reversible"] is False
    assert proposal["change_record"]["parameters"]["credential_revisions"] == {
        "slack-bot": revision
    }
    assert _count(engine, "SELECT count(*) FROM approval_grant") == 0
    again = _parameters(operator, run, rotate["step_id"], SLACK_ROTATION)
    assert again.status_code == 409


def test_supplied_parameters_cannot_override_the_playbook(operator, finding):
    run = _start(operator, finding, playbook_id=KEV)
    assess = next(s for s in run["steps"] if s["name"] == "Assess")
    run = _complete(operator, run, assess["step_id"], compromised=True, containerised=False).json()
    block = next(s for s in run["steps"] if s["action"] == "indicator.block")
    answer = _parameters(
        operator, run, block["step_id"], {"indicator": "1.2.3.4/32", "direction": "outbound"}
    )
    assert answer.status_code == 422
    assert "fixes" in answer.json()["detail"]


def test_the_pin_waits_for_a_patch_workspace(engine, operator, finding):
    run = _start(operator, finding, playbook_id=MALICIOUS)
    assess = next(s for s in run["steps"] if s["name"] == "Assess")
    run = _complete(operator, run, assess["step_id"], exposed_secrets=False).json()
    hunt = next(s for s in run["steps"] if ".pth" in s["name"])
    run = _complete(operator, run, hunt["step_id"], found_pth_hooks=False).json()
    pin = next(s for s in run["steps"] if s["action"] == "package.pin")
    assert pin["state"] == "blocked"
    assert "patch workspace" in pin["reason"]
    answer = _parameters(operator, run, pin["step_id"], {"package": "x"})
    assert answer.status_code == 409


def test_a_missing_placeholder_value_blocks_rather_than_guessing(engine, admin, operator, finding):
    from athena.playbooks.model import ATHENA_EXTENSION
    from tests.playbook_support import executor_step, linear, sid

    with engine.begin() as connection:
        connection.execute(
            text("UPDATE finding SET fixed_version = NULL WHERE id = :id"), {"id": finding}
        )
    step = executor_step("secret.validate", target="finding")
    step["step_extensions"][ATHENA_EXTENSION]["parameters"] = {
        "credential": "${finding.fixed_version}"
    }
    key = sid("action")
    doc, _ = linear((key, step))
    run = _start(operator, finding, playbook_version_id=_import(admin, doc)["id"])
    assert _step(run, key)["state"] == "blocked"
    assert "${finding.fixed_version}" in _step(run, key)["reason"]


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


def _sweep(role_engines):
    from sqlalchemy.orm import Session

    from athena.db.roles import SCHEDULER
    from athena.playbooks.engine import sweep

    with Session(role_engines[SCHEDULER]) as session:
        counts = sweep(session)
        session.commit()
    return counts


def _audits(engine, action, run_id):
    return _count(
        engine,
        "SELECT count(*) FROM audit_event WHERE action = :a AND subject = :s",
        a=action,
        s=f"playbook_run:{run_id}",
    )


def _run(operator, run_id):
    return operator.get(f"/api/v1/playbooks/runs/{run_id}").json()


def test_a_verified_change_advances_the_run_without_a_request(
    engine, role_engines, admin, operator, finding
):
    doc, ids = gated()
    run = _start(operator, finding, playbook_version_id=_import(admin, doc)["id"])
    run = _complete(operator, run, ids["assess"], compromised=True).json()
    assert _sweep(role_engines) == {"advanced": 0, "errors": 0}
    _settle_record(engine, _step(run, ids["act"])["proposal_id"], "verified")
    assert _sweep(role_engines) == {"advanced": 1, "errors": 0}
    run = _run(operator, run["id"])
    assert _step(run, ids["act"])["state"] == "completed"
    assert run["state"] == "completed"
    assert _audits(engine, "PLAYBOOK_STEP_SETTLED", run["id"]) == 1
    with engine.connect() as connection:
        actor = connection.execute(
            text(
                "SELECT actor FROM audit_event WHERE action = 'PLAYBOOK_STEP_SETTLED' "
                "AND subject = :s"
            ),
            {"s": f"playbook_run:{run['id']}"},
        ).scalar_one()
    assert actor == "system:playbooks"
    assert _sweep(role_engines) == {"advanced": 0, "errors": 0}
    assert _audits(engine, "PLAYBOOK_STEP_SETTLED", run["id"]) == 1


@pytest.mark.parametrize("state", ["failed", "rolled_back", "cancelled", "needs_human"])
def test_a_settled_failure_fails_the_run_without_a_request(
    engine, role_engines, admin, operator, finding, state
):
    doc, ids = gated()
    run = _start(operator, finding, playbook_version_id=_import(admin, doc)["id"])
    run = _complete(operator, run, ids["assess"], compromised=True).json()
    _settle_record(engine, _step(run, ids["act"])["proposal_id"], state)
    assert _sweep(role_engines)["advanced"] == 1
    run = _run(operator, run["id"])
    assert run["state"] == "failed"
    assert _step(run, ids["act"])["reason"] == f"the change record is {state}"


def test_a_change_still_in_flight_is_left_alone(engine, role_engines, admin, operator, finding):
    doc, ids = gated()
    run = _start(operator, finding, playbook_version_id=_import(admin, doc)["id"])
    run = _complete(operator, run, ids["assess"], compromised=True).json()
    _settle_record(engine, _step(run, ids["act"])["proposal_id"], "approved")
    assert _sweep(role_engines)["advanced"] == 0
    assert _step(_run(operator, run["id"]), ids["act"])["state"] == "proposed"


def test_a_withdrawn_proposal_fails_the_run_without_a_request(
    engine, role_engines, admin, operator, finding
):
    doc, ids = gated()
    run = _start(operator, finding, playbook_version_id=_import(admin, doc)["id"])
    run = _complete(operator, run, ids["assess"], compromised=True).json()
    proposal_id = _step(run, ids["act"])["proposal_id"]
    assert operator.post(f"/api/v1/approvals/proposals/{proposal_id}/withdraw").status_code == 200
    _sweep(role_engines)
    assert _run(operator, run["id"])["state"] == "failed"


def test_the_scheduler_readies_the_next_change_but_never_proposes_it(
    engine, role_engines, admin, operator, finding
):
    from tests.playbook_support import executor_step, linear, sid

    first, second = sid("action"), sid("action")
    doc, _ = linear((first, executor_step("noop")), (second, executor_step("noop")))
    run = _start(operator, finding, playbook_version_id=_import(admin, doc)["id"])
    _settle_record(engine, _step(run, first)["proposal_id"], "verified")
    records = _count(engine, "SELECT count(*) FROM change_record")
    _sweep(role_engines)
    run = _run(operator, run["id"])
    assert _step(run, second)["state"] == "ready"
    assert _count(engine, "SELECT count(*) FROM change_record") == records
    assert _audits(engine, "PLAYBOOK_STEP_READY", run["id"]) == 1
    run = operator.post(f"/api/v1/playbooks/runs/{run['id']}/advance").json()
    assert _step(run, second)["state"] == "proposed"
    assert _count(engine, "SELECT count(*) FROM change_record") == records + 1


def _run_blocked_on_its_pin(operator, finding):
    run = _start(operator, finding, playbook_id=MALICIOUS)
    assess = next(s for s in run["steps"] if s["name"] == "Assess")
    run = _complete(operator, run, assess["step_id"], exposed_secrets=False).json()
    hunt = next(s for s in run["steps"] if ".pth" in s["name"])
    run = _complete(operator, run, hunt["step_id"], found_pth_hooks=False).json()
    pin = next(s for s in run["steps"] if s["action"] == "package.pin")
    assert pin["state"] == "blocked"
    return run, pin


def _propose_pin(engine, operator, finding):
    from athena.remediation import workspace as ws
    from athena.remediation.upgrade import Upgrade

    with engine.connect() as connection:
        found = connection.execute(
            text(
                "SELECT f.asset_id, c.name, c.version FROM finding f "
                "JOIN component c ON c.id = f.component_id WHERE f.id = :id"
            ),
            {"id": finding},
        ).one()
    repository = "github.com/example/service"
    diff = f"--- a/r.txt\n+++ b/r.txt\n-{found.name}==1.0\n+{found.name}==1.0.1\n"
    upgrade = Upgrade("pypi", found.name, "1.0", "1.0.1", exact=True)
    branch = ws.branch_name(upgrade)
    plan = ws.pin_dry_run_plan(
        repository=repository, branch=branch, diff_sha256=ws.diff_digest(diff), upgrade=upgrade
    )
    workspace_id = uuid.uuid4()
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO patch_workspace (id, finding_id, asset_id, requested_by, status, "
                "repository, branch, ecosystem, package, from_version, to_version, "
                "advisory_revision, diff, diff_sha256, base_commit, test_outcome, scope_ok, "
                "dry_run, digest) VALUES (:id, :finding, :asset, 'user:x', :status, :repo, "
                ":branch, 'pypi', :package, '1.0', '1.0.1', 1, :diff, :sha, :base, 'passed', true, "
                "CAST(:plan AS jsonb), :digest)"
            ),
            {
                "id": workspace_id,
                "finding": finding,
                "asset": found.asset_id,
                "status": ws.PROPOSED,
                "repo": repository,
                "branch": branch,
                "package": found.name,
                "diff": diff,
                "sha": ws.diff_digest(diff),
                "base": "c" * 40,
                "plan": json.dumps(plan),
                "digest": ws.plan_digest(plan),
            },
        )
    made = operator.post(f"/api/v1/approvals/proposals/from-workspace/{workspace_id}")
    assert made.status_code == 201, made.text
    assert made.json()["change_record"]["action"] == "package.pin"
    return made.json()["id"]


def test_the_scheduler_links_a_pin_proposed_from_a_patch_workspace(
    engine, role_engines, operator, finding
):
    run, pin = _run_blocked_on_its_pin(operator, finding)
    proposal_id = _propose_pin(engine, operator, finding)
    assert _sweep(role_engines)["advanced"] == 1
    pin = _step(_run(operator, run["id"]), pin["step_id"])
    assert pin["state"] == "proposed"
    assert pin["proposal_id"] == proposal_id
    assert _audits(engine, "PLAYBOOK_STEP_LINKED", run["id"]) == 1
    assert _sweep(role_engines)["advanced"] == 0


def test_two_runs_advanced_at_once_never_share_a_workspace_proposal(engine, operator, finding):
    from sqlalchemy.orm import Session

    from athena.playbooks.engine import auto_advance

    runs = [_run_blocked_on_its_pin(operator, finding) for _ in range(2)]
    proposal_id = _propose_pin(engine, operator, finding)

    second_result = []

    def advance_second():
        with Session(engine) as session:
            auto_advance(session, uuid.UUID(runs[1][0]["id"]))
            session.commit()
            second_result.append("committed")

    with Session(engine) as first:
        auto_advance(first, uuid.UUID(runs[0][0]["id"]))
        worker = threading.Thread(target=advance_second)
        worker.start()
        _until_blocked(engine)
        first.commit()
    worker.join(timeout=30)

    assert second_result == ["committed"]
    steps = [_step(_run(operator, run["id"]), pin["step_id"]) for run, pin in runs]
    assert [(s["state"], s["proposal_id"]) for s in steps] == [
        ("proposed", proposal_id),
        ("blocked", None),
    ]
    assert "another run took" in steps[1]["reason"]
    linked = [_audits(engine, "PLAYBOOK_STEP_LINKED", run["id"]) for run, _ in runs]
    assert linked == [1, 0]


def _until_blocked(engine):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if _count(
            engine,
            "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
            "AND datname = current_database() AND query LIKE 'UPDATE playbook_step_state%'",
        ):
            return
        time.sleep(0.05)
    raise AssertionError("the second run never waited for the first run's link")


def test_the_scheduler_runs_the_playbook_sweep():
    from athena.workers import scheduler

    calls = []

    def fake(session, *, limit):
        calls.append(limit)
        return {"advanced": 0, "errors": 0}

    import athena.playbooks.engine as engine_module

    original = engine_module.sweep
    engine_module.sweep = fake
    try:
        last: dict[str, float] = {}
        scheduler._sweep_playbooks(None, last, 10**9)
        scheduler._sweep_playbooks(None, last, 10**9 + 1)
    finally:
        engine_module.sweep = original
    assert calls == [scheduler.PLAYBOOK_SWEEP_BATCH]
