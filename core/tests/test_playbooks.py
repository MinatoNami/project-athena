from __future__ import annotations

import copy
import json
import tomllib

import pytest

from athena.playbooks.actions import EXECUTOR_ACTIONS
from athena.playbooks.conditions import ConditionError, compile_condition, evaluate
from athena.playbooks.model import (
    ATHENA_EXTENSION,
    D3FEND_FILE,
    SHIPPED_DIR,
    PlaybookError,
    d3fend_catalogue,
    parse_playbook,
    shipped_playbooks,
)
from tests.playbook_support import executor_step, forked, gated, human_step, linear, sid

MALICIOUS = "playbook--61fb045e-562f-4f9c-a69b-1f2477138a3a"
KEV = "playbook--c3e2e659-0781-44ed-a05c-ff47189c4eb2"


def test_the_shipped_playbooks_validate():
    shipped = shipped_playbooks()
    assert set(shipped) == {MALICIOUS, KEV}
    assert {p.name for p in shipped.values()} == {"Malicious package", "KEV compromise"}


def test_every_shipped_action_step_is_mapped_and_tagged():
    techniques = d3fend_catalogue()["techniques"]
    for playbook in shipped_playbooks().values():
        actions = [s for s in playbook.steps.values() if s.type == "action"]
        assert actions
        for step in actions:
            assert step.kind in {"executor", "human"}
            assert step.d3fend in techniques
            if step.kind == "executor":
                assert step.action in EXECUTOR_ACTIONS


def test_the_playbook_d3fend_list_agrees_with_the_pinned_intel_mapping():
    from athena.intel import d3fend

    catalogue = d3fend_catalogue()
    pinned = {c.id: c.name for c in d3fend.mapping()}
    assert catalogue["version"] == d3fend.version()
    shared = sorted(set(catalogue["techniques"]) & set(pinned))
    assert len(shared) >= 10
    assert {k: catalogue["techniques"][k] for k in shared} == {k: pinned[k] for k in shared}


def test_the_malicious_package_playbook_covers_the_plan():
    steps = shipped_playbooks()[MALICIOUS].steps.values()
    assert {s.action for s in steps if s.kind == "executor"} == {"secret.rotate", "package.pin"}
    names = {s.name for s in steps}
    assert {"Assess", "Rotate exposed secrets", "Pin the clean version"} <= names
    assert any(".pth" in s.name for s in steps)


def test_the_kev_playbook_assesses_then_contains():
    playbook = shipped_playbooks()[KEV]
    first = playbook.steps[playbook.steps[playbook.start].on_completion]
    assert first.kind == "human" and first.name == "Assess"
    assert {s.action for s in playbook.steps.values() if s.kind == "executor"} == {
        "indicator.block",
        "host.container_isolate",
    }


def test_every_catalogued_action_has_a_planner_unless_it_is_awaited():
    from athena.approvals.plans import PLANNERS
    from athena.playbooks.actions import AWAITING_PLANNER

    planned = set(EXECUTOR_ACTIONS) - AWAITING_PLANNER
    assert planned <= set(PLANNERS)
    assert not AWAITING_PLANNER & set(PLANNERS)


def test_the_shipped_json_files_parse_as_bytes():
    for path in SHIPPED_DIR.glob("*.json"):
        assert (
            parse_playbook(path.read_bytes()).sha256
            == parse_playbook(json.loads(path.read_text())).sha256
        )


def test_the_d3fend_list_is_pinned_and_attributed():
    data = tomllib.loads(D3FEND_FILE.read_text())
    assert data["version"] == "1.6.0"
    assert data["source"] == "MITRE D3FEND"
    assert data["licence"] == "MIT"
    assert all(key.startswith("D3-") for key in data["techniques"])
    assert (D3FEND_FILE.parent / "NOTICE-d3fend.md").exists()


def test_the_test_fixtures_validate():
    for build in (gated, forked):
        doc, _ = build()
        parse_playbook(doc)
    doc, _ = linear((sid("action"), executor_step("noop")))
    parse_playbook(doc)


def _refused(doc, fragment):
    with pytest.raises(PlaybookError) as caught:
        parse_playbook(doc)
    assert fragment in str(caught.value)


def _shipped_doc():
    return copy.deepcopy(dict(shipped_playbooks()[KEV].document))


@pytest.mark.parametrize(
    "prop",
    [
        "type",
        "spec_version",
        "id",
        "name",
        "created_by",
        "created",
        "modified",
        "workflow_start",
        "workflow",
    ],
)
def test_a_missing_required_property_is_refused(prop):
    doc = _shipped_doc()
    del doc[prop]
    with pytest.raises(PlaybookError):
        parse_playbook(doc)


def test_malformed_json_is_refused():
    _refused(b"{not json", "not valid JSON")
    _refused(b"[]", "JSON object")


def test_a_wrong_spec_version_is_refused():
    doc = _shipped_doc()
    doc["spec_version"] = "cacao-1.0"
    _refused(doc, "spec_version")


@pytest.mark.parametrize("kind", ["while-condition", "switch-condition", "playbook-action"])
def test_unsupported_step_types_are_refused(kind):
    doc = _shipped_doc()
    key = sid(kind)
    doc["workflow"][key] = {"type": kind}
    _refused(doc, "not supported")


def test_an_unknown_step_type_is_refused():
    doc = _shipped_doc()
    doc["workflow"][sid("teleport")] = {"type": "teleport"}
    _refused(doc, "unknown step type")


def test_a_step_id_must_match_its_type():
    doc, ids = linear((sid("end"), executor_step("noop")))
    _refused(doc, "must be a action identifier")


def test_an_unregistered_executor_action_is_refused():
    doc, _ = linear((sid("action"), executor_step("shell.exec")))
    _refused(doc, "not a registered executor action")


def test_an_unknown_command_type_is_refused():
    step = executor_step("noop")
    step["commands"] = [{"type": "bash", "command": "rm -rf /"}]
    doc, _ = linear((sid("action"), step))
    _refused(doc, "neither manual nor athena-executor")


def test_two_commands_are_refused():
    step = executor_step("noop")
    step["commands"] = step["commands"] * 2
    doc, _ = linear((sid("action"), step))
    _refused(doc, "exactly one command")


def test_an_untagged_step_is_refused():
    step = human_step("Look")
    del step["step_extensions"][ATHENA_EXTENSION]["d3fend"]
    doc, _ = linear((sid("action"), step))
    _refused(doc, "D3FEND")


def test_an_unknown_d3fend_id_is_refused():
    doc, _ = linear((sid("action"), executor_step("noop", d3fend="D3-NOPE")))
    _refused(doc, "D3FEND")


def test_an_action_without_a_known_agent_is_refused():
    step = executor_step("noop")
    step["agent"] = "individual--00000000-0000-4000-8000-000000000000"
    doc, _ = linear((sid("action"), step))
    _refused(doc, "agent must name")


def test_a_dangling_link_is_refused():
    doc, _ = linear((sid("action"), executor_step("noop", on_success=sid("end"))))
    _refused(doc, "does not name a step")


def test_an_unknown_placeholder_is_refused():
    step = executor_step("package.pin")
    step["step_extensions"][ATHENA_EXTENSION]["parameters"] = {"version": "${env.HOME}"}
    doc, _ = linear((sid("action"), step))
    _refused(doc, "not a known placeholder")


def test_a_loop_is_refused():
    first, second = sid("action"), sid("action")
    doc, _ = linear(
        (first, human_step("a")),
        (second, human_step("b", on_success=first)),
    )
    doc["workflow"][second]["on_failure"] = doc["workflow"][second].pop("on_completion")
    _refused(doc, "loops back")


def test_an_unreachable_step_is_refused():
    doc, _ = linear((sid("action"), human_step("a")))
    doc["workflow"][sid("action")] = human_step("orphan")
    _refused(doc, "not reachable")


def test_a_condition_that_does_not_compile_is_refused():
    doc, ids = gated()
    doc["workflow"][ids["gate"]]["condition"] = "finding.kev &&"
    _refused(doc, "does not compile")


def test_a_condition_that_returns_a_string_is_refused():
    doc, ids = gated()
    doc["workflow"][ids["gate"]]["condition"] = '"yes"'
    _refused(doc, "not bool")


def test_parallel_branches_that_share_steps_are_refused():
    doc, ids = forked()
    doc["workflow"][ids["left"]]["on_completion"] = ids["right"]
    _refused(doc, "parallel branch")


def test_a_parallel_needs_two_branches():
    doc, ids = forked()
    doc["workflow"][ids["fork"]]["next_steps"] = [ids["left"]]
    _refused(doc, "at least two")


def test_a_human_task_takes_no_executor_target():
    step = human_step("Look")
    step["step_extensions"][ATHENA_EXTENSION]["target"] = "finding.asset"
    doc, _ = linear((sid("action"), step))
    _refused(doc, "human task")


def test_an_oversized_document_is_refused():
    _refused(b" " * 300_000, "larger than")


def test_conditions_evaluate_over_the_finding_and_step_outputs():
    compiled = compile_condition('finding.kev && steps["a"].output.compromised == true')
    steps = {"a": {"output": {"compromised": True}}}
    assert evaluate(compiled, finding={"kev": True}, steps=steps) is True
    assert evaluate(compiled, finding={"kev": False}, steps=steps) is False


def test_a_condition_over_a_missing_output_is_an_error_not_false():
    compiled = compile_condition('steps["a"].output.compromised == true')
    with pytest.raises(ConditionError):
        evaluate(compiled, finding={}, steps={})
