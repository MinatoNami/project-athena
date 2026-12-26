from __future__ import annotations

import pathlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, text
from sqlalchemy.orm import Session

from athena.approvals.controls import approval_refusal, configure_autonomy
from athena.approvals.plans import PLANNERS, dry_run
from athena.approvals.proposals import proposal_for_record, propose_from_plan
from athena.approvals.records import load_change_record
from athena.approvals.sensor_plans import POLICY_APPLY, POLICY_REMOVE
from athena.audit import record
from athena.db.models import RuntimePolicy
from athena.runtime import deployments
from athena.runtime import tetragon as t
from athena.runtime.deployments import node_states, record_deployments
from athena.runtime.enforcement import (
    EnforcementUnavailable,
    enforcing_document,
    observe_projection,
)
from athena.runtime.policy import ProtectFile, UprobeHook, generate
from athena.runtime.shield import ShieldAttestation, ShirudoGateClosed, record_attestation

SIGKILL = [{"action": "Sigkill"}]


def _unique(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


@pytest.fixture
def people(engine):
    from athena.api.auth import hash_token
    from athena.db.models import Session_, User

    created: dict[str, tuple[uuid.UUID, str]] = {}
    with Session(engine) as s:
        for role in ("operator", "viewer"):
            user = User(
                email=f"vp-{role}-{uuid.uuid4().hex[:8]}@example.test",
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
                    step_up_at=datetime.now(UTC),
                )
            )
            created[role] = (user.id, token)
        s.commit()
    yield created
    with Session(engine) as s:
        s.execute(
            text(
                "DELETE FROM approval_proposal WHERE change_record_id IN "
                "(SELECT id FROM change_record WHERE requester_id = ANY(:ids))"
            ),
            {"ids": [u for u, _ in created.values()]},
        )
        s.execute(
            text("DELETE FROM change_record WHERE requester_id = ANY(:ids)"),
            {"ids": [u for u, _ in created.values()]},
        )
        s.execute(delete(User).where(User.id.in_([u for u, _ in created.values()])))
        s.commit()


@pytest.fixture
def node(engine):
    node_id = uuid.uuid4()
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO node (id, display_name, public_key, capabilities) "
                "VALUES (:id, 'tetragon-host', :key, '[]'::jsonb)"
            ),
            {"id": node_id, "key": secrets.token_bytes(32)},
        )
    yield node_id
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM node WHERE id = :id"), {"id": node_id})


def _client(token: str):
    from fastapi.testclient import TestClient

    from athena.api.app import create_app
    from athena.api.auth import SESSION_COOKIE

    return TestClient(create_app(), cookies={SESSION_COOKIE: token})


def _executor_event(engine, record_id: str, action: str, plan_change: dict, *, kind="APPLIED"):
    with Session(engine) as s:
        detail = {"action": action, "result": "verified", "record_state": "verified"}
        if kind == "APPLIED":
            detail["observation"] = {
                "target": plan_change["target"],
                "operation": "remove" if action == POLICY_REMOVE else "apply",
                "policy_id": plan_change["policy_id"],
                "policy_version": plan_change["policy_version"],
                "content_hash": plan_change["content_hash"],
                "mode": plan_change["mode"],
            }
        else:
            detail["result"] = "rolled_back"
        record(
            s,
            actor="executor",
            action=f"CHANGE_{kind}",
            subject=f"change_record:{record_id}",
            detail=detail,
        )
        s.commit()


def _sweep(engine) -> dict[str, int]:
    with Session(engine) as s:
        counts = record_deployments(s)
        s.commit()
    return counts


def _request(client, policy_id, node_id, **body):
    return client.post(
        f"/api/v1/runtime-policies/{policy_id}/deployments",
        json={"node_id": str(node_id), **body},
    )


def _change(engine, proposal: dict) -> dict:
    with Session(engine) as s:
        row = load_change_record(s, uuid.UUID(proposal["change_record"]["id"]))
        return {"id": str(row.id), "action": row.action, "target": row.target, **row.parameters}


def _refusal(engine, record_id: str):
    with Session(engine) as s:
        change = load_change_record(s, uuid.UUID(record_id))
        proposal = proposal_for_record(s, change.id)
        return approval_refusal(s, change, proposal, now=datetime.now(UTC))


def _applied(engine, change: dict) -> None:
    _executor_event(
        engine,
        change["id"],
        change["action"],
        {**change, "target": change["target"]},
    )


def test_the_sensor_planners_are_byte_identical_copies():
    from athena.approvals import sensor_plans

    root = pathlib.Path(__file__).resolve().parents[2]
    executor = root / "executor" / "athena_executor" / "actions" / "sensor_plans.py"
    assert pathlib.Path(sensor_plans.__file__).read_bytes() == executor.read_bytes()


def test_the_sensor_actions_have_deterministic_dry_runs():
    assert {POLICY_APPLY, POLICY_REMOVE} <= set(PLANNERS)
    generated = generate(ProtectFile(path="/etc/shadow"))
    parameters = {
        "policy_id": str(uuid.uuid4()),
        "policy_name": generated.name,
        "policy_version": 1,
        "content_hash": generated.content_hash,
        "mode": "observe",
        "document": generated.document,
        "replaces": None,
    }
    target = f"node:{uuid.uuid4()}"
    plan, digest = dry_run(POLICY_APPLY, target, parameters)
    assert plan["change"]["actions"] == ["Post"]
    assert dry_run(POLICY_APPLY, target, dict(reversed(parameters.items())))[1] == digest


def test_sensor_actions_are_not_proposed_from_a_bare_plan(session):
    with pytest.raises(ValueError, match="requested from its runtime policy"):
        propose_from_plan(
            session,
            action=POLICY_APPLY,
            target=f"node:{uuid.uuid4()}",
            parameters={},
            finding_id=None,
            requester_id=uuid.uuid4(),
            requested_by="user:x",
        )


def test_enforcement_adds_actions_only_to_the_observed_policy():
    generated = generate(ProtectFile(path="/etc/shadow"))
    enforced = enforcing_document(generated.document, SIGKILL)
    assert enforced != generated.document
    assert t.content_hash(observe_projection(enforced)) == generated.content_hash
    with pytest.raises(EnforcementUnavailable, match="each enforcing action"):
        enforcing_document(generated.document, [{"action": "Post"}])
    with pytest.raises(EnforcementUnavailable, match="between one"):
        enforcing_document(generated.document, [])
    uprobe = generate(UprobeHook(path="/usr/lib/libc.so.6", symbols=["system"]))
    with pytest.raises(EnforcementUnavailable, match="does not validate"):
        enforcing_document(uprobe.document, [{"action": "Override", "argError": -1}])


def test_observe_then_enforce_then_remove_runs_through_approvals(engine, people, node):
    operator = _client(people["operator"][1])
    created = operator.post(
        "/api/v1/runtime-policies",
        json={"spec": {"type": "protect_file", "path": "/etc/shadow", "name": _unique("vp")}},
    )
    policy_id = created.json()["id"]

    draft = _request(operator, policy_id, node)
    assert draft.status_code == 409 and "draft" in draft.text
    operator.post(f"/api/v1/runtime-policies/{policy_id}/validate")

    early = _request(operator, policy_id, node, enforce_actions=SIGKILL)
    assert early.status_code == 409 and "observing on this node first" in early.text
    assert (
        _client(people["viewer"][1])
        .post(f"/api/v1/runtime-policies/{policy_id}/deployments", json={"node_id": str(node)})
        .status_code
        == 403
    )

    observe = _request(operator, policy_id, node)
    assert observe.status_code == 201, observe.text
    observe_change = _change(engine, observe.json())
    assert observe_change["action"] == POLICY_APPLY and observe_change["mode"] == "observe"
    assert _refusal(engine, observe_change["id"]).code == "recommend_only"
    with Session(engine) as s:
        # An admin has to raise the action to level 1 before anyone can approve it.
        configure_autonomy(
            s,
            action_class=POLICY_APPLY,
            level=1,
            max_concurrent=None,
            requires_window=False,
            actor="user:admin",
        )
        change = load_change_record(s, uuid.UUID(observe_change["id"]))
        proposal = proposal_for_record(s, change.id)
        assert approval_refusal(s, change, proposal, now=datetime.now(UTC)) is None
        s.rollback()
    with Session(engine) as s:
        assert s.get(RuntimePolicy, uuid.UUID(policy_id)).status == "validated"
        requested = s.execute(
            text(
                "SELECT count(*) FROM audit_event WHERE subject = :s "
                "AND action = 'RUNTIME_POLICY_DEPLOYMENT_REQUESTED'"
            ),
            {"s": f"runtime_policy:{policy_id}"},
        ).scalar_one()
        assert requested == 1

    _applied(engine, observe_change)
    assert _sweep(engine)["recorded"] >= 1
    assert _sweep(engine)["recorded"] == 0
    with Session(engine) as s:
        policy = s.get(RuntimePolicy, uuid.UUID(policy_id))
        assert policy.status == "observing"
        assert node_states(s, policy.id)[str(node)]["mode"] == "observe"

    again = _request(operator, policy_id, node)
    assert again.status_code == 409 and "already deployed" in again.text

    enforce = _request(operator, policy_id, node, enforce_actions=SIGKILL)
    assert enforce.status_code == 201, enforce.text
    enforce_change = _change(engine, enforce.json())
    assert enforce_change["mode"] == "enforce"
    assert enforce_change["content_hash"] != created.json()["content_hash"]
    assert _refusal(engine, enforce_change["id"]).code == "recommend_only"

    _applied(engine, enforce_change)
    _sweep(engine)
    with Session(engine) as s:
        assert s.get(RuntimePolicy, uuid.UUID(policy_id)).status == "enforcing"

    remove = _request(operator, policy_id, node, operation="remove")
    assert remove.status_code == 201, remove.text
    remove_change = _change(engine, remove.json())
    assert remove_change["action"] == POLICY_REMOVE
    assert remove_change["content_hash"] == enforce_change["content_hash"]
    assert remove_change["mode"] == "enforce"

    _applied(engine, remove_change)
    _sweep(engine)
    with Session(engine) as s:
        assert s.get(RuntimePolicy, uuid.UUID(policy_id)).status == "removed"
    stale = _refusal(engine, enforce_change["id"])
    assert stale is not None and stale.code == "stale"

    _executor_event(engine, remove_change["id"], POLICY_REMOVE, {}, kind="ROLLED_BACK")
    _sweep(engine)
    with Session(engine) as s:
        policy = s.get(RuntimePolicy, uuid.UUID(policy_id))
        assert policy.status == "enforcing"
        assert node_states(s, policy.id)[str(node)]["operation"] == "rollback"

    listed = _client(people["viewer"][1]).get(f"/api/v1/runtime-policies/{policy_id}/deployments")
    assert listed.status_code == 200
    assert listed.json()["status"] == "enforcing"
    assert listed.json()["nodes"][0]["state"] == "present"


@pytest.fixture
def second_node(engine):
    node_id = uuid.uuid4()
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO node (id, display_name, public_key, capabilities) "
                "VALUES (:id, 'tetragon-host-2', :key, '[]'::jsonb)"
            ),
            {"id": node_id, "key": secrets.token_bytes(32)},
        )
    yield node_id
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM node WHERE id = :id"), {"id": node_id})


def _validated(operator, name: str, path: str) -> dict:
    created = operator.post(
        "/api/v1/runtime-policies",
        json={"spec": {"type": "protect_file", "path": path, "name": name}},
    ).json()
    operator.post(f"/api/v1/runtime-policies/{created['id']}/validate")
    return created


def _deploy(engine, operator, policy_id, node_id, **body) -> dict:
    response = _request(operator, policy_id, node_id, **body)
    assert response.status_code == 201, response.text
    change = _change(engine, response.json())
    assert _refusal(engine, change["id"]).code == "recommend_only"
    _applied(engine, change)
    _sweep(engine)
    return change


def _status(engine, policy_id: str) -> str:
    with Session(engine) as s:
        return s.get(RuntimePolicy, uuid.UUID(policy_id)).status


def test_a_policy_observed_on_two_nodes_can_enforce_on_both(engine, people, node, second_node):
    operator = _client(people["operator"][1])
    policy_id = _validated(operator, _unique("vp"), "/etc/shadow")["id"]
    _deploy(engine, operator, policy_id, node)
    _deploy(engine, operator, policy_id, node, enforce_actions=SIGKILL)
    assert _status(engine, policy_id) == "enforcing"

    unobserved = _request(operator, policy_id, second_node, enforce_actions=SIGKILL)
    assert unobserved.status_code == 409 and "observing on this node first" in unobserved.text
    _deploy(engine, operator, policy_id, second_node)
    _deploy(engine, operator, policy_id, second_node, enforce_actions=SIGKILL)
    with Session(engine) as s:
        states = node_states(s, uuid.UUID(policy_id))
    assert {states[str(n)]["mode"] for n in (node, second_node)} == {"enforce"}


def test_a_new_version_replaces_a_deployed_one_only_when_it_names_it(engine, people, node):
    operator = _client(people["operator"][1])
    name = _unique("vp")
    first = _validated(operator, name, "/etc/shadow")
    early = _validated(operator, name, "/etc/gshadow")
    assert (first["version"], early["version"]) == (1, 2)
    stale = _change(engine, _request(operator, early["id"], node).json())
    assert stale["replaces"] is None

    assert _deploy(engine, operator, first["id"], node)["replaces"] is None
    enforced = _deploy(engine, operator, first["id"], node, enforce_actions=SIGKILL)
    assert enforced["replaces"] == first["content_hash"]
    assert _refusal(engine, stale["id"]).code == "stale"

    silent = _request(operator, early["id"], node)
    assert silent.status_code == 409 and "version 1" in silent.text
    assert enforced["content_hash"] in silent.text
    wrong = _request(operator, early["id"], node, replaces=first["content_hash"])
    assert wrong.status_code == 409

    replaced = _deploy(engine, operator, early["id"], node, replaces=enforced["content_hash"])
    assert replaced["replaces"] == enforced["content_hash"]
    assert (_status(engine, first["id"]), _status(engine, early["id"])) == ("removed", "observing")
    with Session(engine) as s:
        old = node_states(s, uuid.UUID(first["id"]))[str(node)]
    assert (old["state"], old["operation"], old["superseded_by"]) == (
        "absent",
        "superseded",
        early["id"],
    )
    assert _request(operator, first["id"], node, operation="remove").status_code == 409

    _executor_event(engine, replaced["id"], POLICY_APPLY, {}, kind="ROLLED_BACK")
    _sweep(engine)
    assert (_status(engine, first["id"]), _status(engine, early["id"])) == ("enforcing", "removed")
    removal = _deploy(engine, operator, first["id"], node, operation="remove")
    assert removal["content_hash"] == enforced["content_hash"]
    assert _status(engine, first["id"]) == "removed"
    nothing = _request(operator, early["id"], node, replaces=enforced["content_hash"])
    assert nothing.status_code == 409 and "to replace" in nothing.text


def _raw_event(engine, detail: dict, *, action="CHANGE_APPLIED", subject=None) -> None:
    with Session(engine) as s:
        record(
            s,
            actor="executor",
            action=action,
            subject=subject or f"change_record:{uuid.uuid4()}",
            detail={"action": POLICY_APPLY, **detail},
        )
        s.commit()


def _observed(change: dict) -> dict:
    return {
        "target": change["target"],
        "operation": "remove" if change["action"] == POLICY_REMOVE else "apply",
        **{k: change[k] for k in ("policy_id", "policy_version", "content_hash", "mode")},
    }


def _recovered(engine, change: dict, result: str = "verified", **detail) -> None:
    _raw_event(
        engine,
        {"action": change["action"], "result": result, **detail},
        action="CHANGE_RECOVERED",
        subject=f"change_record:{change['id']}",
    )


def _drain(engine) -> None:
    while any(_sweep(engine).values()):
        pass


@pytest.mark.parametrize(
    "detail",
    [
        {"result": "rolled_back", "record_state": "rolled_back"},
        {"result": "rollback_failed", "record_state": "needs_human"},
        {"result": "verified"},
        {"result": "verified", "observation": None},
        {"result": "verified", "observation": "text"},
    ],
)
def test_a_batch_of_applies_that_deployed_nothing_does_not_hide_a_deployment(
    engine, people, node, monkeypatch, detail
):
    _drain(engine)
    monkeypatch.setattr(deployments, "BATCH", 3)
    for _ in range(3):
        _raw_event(engine, detail)
    operator = _client(people["operator"][1])
    policy_id = _validated(operator, _unique("vp"), "/etc/shadow")["id"]
    _deploy(engine, operator, policy_id, node)
    assert _status(engine, policy_id) == "observing"


def test_events_that_name_no_policy_are_marked_once_and_do_not_block(
    engine, people, node, monkeypatch
):
    _drain(engine)
    monkeypatch.setattr(deployments, "BATCH", 4)
    unknown = {"policy_id": str(uuid.uuid4()), "target": f"node:{node}"}
    _raw_event(engine, {"result": "verified", "observation": {}})
    _raw_event(engine, {"result": "verified", "observation": unknown})
    _raw_event(engine, {"result": "verified", "observation": {**unknown, "target": "x"}})
    _raw_event(engine, {"result": "rolled_back"}, action="CHANGE_ROLLED_BACK")
    operator = _client(people["operator"][1])
    policy_id = _validated(operator, _unique("vp"), "/etc/shadow")["id"]
    change = _change(engine, _request(operator, policy_id, node).json())
    _applied(engine, change)
    assert _sweep(engine) == {"recorded": 0, "skipped": 4}
    assert _sweep(engine) == {"recorded": 1, "skipped": 0}
    assert _sweep(engine) == {"recorded": 0, "skipped": 0}
    assert _status(engine, policy_id) == "observing"


def test_a_recovered_apply_and_removal_are_recorded_once_and_can_be_rolled_back(
    engine, people, node
):
    operator = _client(people["operator"][1])
    policy_id = _validated(operator, _unique("vp"), "/etc/shadow")["id"]

    def state() -> dict:
        with Session(engine) as s:
            return node_states(s, uuid.UUID(policy_id))[str(node)]

    _drain(engine)
    change = _change(engine, _request(operator, policy_id, node).json())
    _recovered(engine, change, observation=_observed(change))
    assert _sweep(engine) == {"recorded": 1, "skipped": 0}
    held = state()
    assert (held["state"], held["mode"], held["policy_version"], held["content_hash"]) == (
        "present",
        "observe",
        1,
        change["content_hash"],
    )
    assert _status(engine, policy_id) == "observing"

    enforce = _deploy(engine, operator, policy_id, node, enforce_actions=SIGKILL)
    assert state()["mode"] == "enforce"
    _executor_event(engine, enforce["id"], POLICY_APPLY, {}, kind="ROLLED_BACK")
    _sweep(engine)
    assert (state()["mode"], _status(engine, policy_id)) == ("observe", "observing")

    removal = _change(engine, _request(operator, policy_id, node, operation="remove").json())
    _recovered(engine, removal, observation=_observed(removal))
    assert _sweep(engine) == {"recorded": 1, "skipped": 0}
    assert (state()["state"], _status(engine, policy_id)) == ("absent", "removed")

    _executor_event(engine, removal["id"], POLICY_REMOVE, {}, kind="ROLLED_BACK")
    assert _sweep(engine) == {"recorded": 1, "skipped": 0}
    assert (state()["state"], _status(engine, policy_id)) == ("present", "observing")
    _executor_event(engine, change["id"], POLICY_APPLY, {}, kind="ROLLED_BACK")
    assert _sweep(engine) == {"recorded": 1, "skipped": 0}
    assert (state()["state"], _status(engine, policy_id)) == ("absent", "removed")


def test_a_change_reported_twice_is_recorded_once(engine, people, node):
    operator = _client(people["operator"][1])
    policy_id = _validated(operator, _unique("vp"), "/etc/shadow")["id"]
    _drain(engine)
    change = _change(engine, _request(operator, policy_id, node).json())
    _recovered(engine, change, observation=_observed(change))
    _applied(engine, change)
    assert _sweep(engine) == {"recorded": 1, "skipped": 1}
    _executor_event(engine, change["id"], POLICY_APPLY, {}, kind="ROLLED_BACK")
    _recovered(engine, change, observation=_observed(change))
    assert _sweep(engine) == {"recorded": 1, "skipped": 1}
    assert _sweep(engine) == {"recorded": 0, "skipped": 0}
    assert _status(engine, policy_id) == "removed"


@pytest.mark.parametrize("result", ["rolled_back", "rollback_failed", "needs_human", "verified"])
def test_a_recovery_without_a_verified_observation_deploys_and_blocks_nothing(
    engine, people, node, monkeypatch, result
):
    _drain(engine)
    monkeypatch.setattr(deployments, "BATCH", 3)
    operator = _client(people["operator"][1])
    policy_id = _validated(operator, _unique("vp"), "/etc/shadow")["id"]
    change = _change(engine, _request(operator, policy_id, node).json())
    # A verified recovery logged before recoveries carried an observation has none.
    extra = {} if result == "verified" else {"observation": _observed(change)}
    for _ in range(3):
        _recovered(engine, change, result, **extra)
    assert _sweep(engine) == {"recorded": 0, "skipped": 0}
    assert _status(engine, policy_id) == "validated"
    _deploy(engine, operator, policy_id, node)
    assert _status(engine, policy_id) == "observing"


def test_a_refused_rollback_leaves_the_replacement_deployed(engine, people, node):
    operator = _client(people["operator"][1])
    name = _unique("vp")
    first = _validated(operator, name, "/etc/shadow")
    second = _validated(operator, name, "/etc/gshadow")
    old = _deploy(engine, operator, first["id"], node)
    _deploy(engine, operator, second["id"], node, replaces=old["content_hash"])
    _raw_event(
        engine,
        {"result": "rollback_failed", "record_state": "needs_human"},
        action="CHANGE_NEEDS_HUMAN",
        subject=f"change_record:{old['id']}",
    )
    _sweep(engine)
    assert (_status(engine, first["id"]), _status(engine, second["id"])) == ("removed", "observing")
    with Session(engine) as s:
        assert node_states(s, uuid.UUID(second["id"]))[str(node)]["state"] == "present"


def test_a_refused_rollback_between_two_equal_documents_keeps_the_newest_owner(
    engine, people, node
):
    operator = _client(people["operator"][1])
    name = _unique("vp")
    versions = [_validated(operator, name, path) for path in ("/etc/a", "/etc/b", "/etc/a")]
    ids = [version["id"] for version in versions]
    assert len(set(ids)) == 3
    changes: list[dict] = []
    for policy_id in ids:
        replaces = {"replaces": changes[-1]["content_hash"]} if changes else {}
        changes.append(_deploy(engine, operator, policy_id, node, **replaces))
    assert changes[0]["content_hash"] == changes[2]["content_hash"] != changes[1]["content_hash"]

    # What the executor logs when the helper refuses the second version's rollback, and
    # when recovery finds that the first version no longer holds the node.
    refused = {"result": "rollback_failed", "record_state": "needs_human"}
    subject = f"change_record:{changes[1]['id']}"
    _raw_event(engine, refused, action="CHANGE_NEEDS_HUMAN", subject=subject)
    _recovered(engine, changes[0], "rollback_failed", record_state="needs_human")
    assert _sweep(engine) == {"recorded": 0, "skipped": 0}

    assert [_status(engine, policy_id) for policy_id in ids] == ["removed", "removed", "observing"]
    with Session(engine) as s:
        held = [node_states(s, uuid.UUID(i))[str(node)]["state"] for i in ids]
    assert held == ["absent", "absent", "present"]


def test_a_revoked_or_unknown_node_cannot_receive_a_policy(engine, people, node):
    operator = _client(people["operator"][1])
    created = operator.post(
        "/api/v1/runtime-policies",
        json={"spec": {"type": "protect_file", "path": "/etc/passwd", "name": _unique("vp")}},
    )
    policy_id = created.json()["id"]
    operator.post(f"/api/v1/runtime-policies/{policy_id}/validate")
    unknown = _request(operator, policy_id, uuid.uuid4())
    assert unknown.status_code == 409 and "unknown or revoked" in unknown.text
    with engine.begin() as connection:
        connection.execute(text("UPDATE node SET revoked_at = now() WHERE id = :id"), {"id": node})
    assert _request(operator, policy_id, node).status_code == 409


def test_shirudo_attestation_goes_to_the_audit_chain_only_in_a_lab(session):
    from athena.config import Settings

    attestation = ShieldAttestation(
        node_id=uuid.uuid4(),
        profile="cve-shield",
        quote_sha256="a" * 64,
        pcr_digest="b" * 64,
        attested_at=datetime.now(UTC),
    )
    with pytest.raises(ShirudoGateClosed):
        record_attestation(session, attestation, Settings(_env_file=None), actor="executor")
    lab = Settings(_env_file=None, shirudo_lab=True, environment="lab")
    record_attestation(session, attestation, lab, actor="executor")
    detail = session.execute(
        text(
            "SELECT detail FROM audit_event WHERE action = 'SHIRUDO_ATTESTATION' AND subject = :s"
        ),
        {"s": f"node:{attestation.node_id}"},
    ).scalar_one()
    assert detail["source"] == "shirudo attest" and detail["quote_sha256"] == "a" * 64


def test_the_enforcement_migration_downgrades_and_upgrades_cleanly(engine):
    from alembic import command
    from alembic.config import Config

    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", engine.url.render_as_string(hide_password=False))
    name = _unique("vp-mig")
    generated = generate(ProtectFile(path="/etc/group", name=name))
    with Session(engine) as s:
        s.add(
            RuntimePolicy(
                name=name,
                version=1,
                kind=generated.kind,
                source="generated",
                content_hash=generated.content_hash,
                document=generated.document,
                status="enforcing",
                validation_errors=[],
                created_by="user:t",
            )
        )
        s.commit()
    command.downgrade(cfg, "0084")
    with engine.connect() as connection:
        assert (
            connection.execute(
                text("SELECT status FROM runtime_policy WHERE name = :n"), {"n": name}
            ).scalar_one()
            == "observing"
        )
    command.upgrade(cfg, "head")
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE runtime_policy SET status = 'removed' WHERE name = :n"), {"n": name}
        )
        connection.execute(text("DELETE FROM runtime_policy WHERE name = :n"), {"n": name})
