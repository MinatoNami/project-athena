from __future__ import annotations

import copy
import uuid
from typing import Any

from athena.playbooks.model import ATHENA_EXTENSION

AUTHOR = "identity--b5ed9555-f0e0-4769-949b-4fb17df0ddad"
EXECUTOR = "organization--1a6cdb1c-cdcb-48df-85c3-3249b5ad6048"
OPERATORS = "group--f504dc16-9f3a-4fa0-8628-6f477161a3ab"


def sid(kind: str) -> str:
    return f"{kind}--{uuid.uuid4()}"


def executor_step(action: str, *, d3fend: str = "D3-SU", target: str = "finding.asset", **links):
    return {
        "type": "action",
        "name": f"run {action}",
        "agent": EXECUTOR,
        "commands": [{"type": "athena-executor", "command": action}],
        "step_extensions": {ATHENA_EXTENSION: {"d3fend": d3fend, "target": target}},
        **links,
    }


def human_step(text: str, *, outputs=(), d3fend: str = "D3-FA", **links):
    extension: dict[str, Any] = {"d3fend": d3fend}
    if outputs:
        extension["outputs"] = list(outputs)
    return {
        "type": "action",
        "name": text[:40],
        "agent": OPERATORS,
        "commands": [{"type": "manual", "command": text}],
        "step_extensions": {ATHENA_EXTENSION: extension},
        **links,
    }


def document(workflow: dict[str, Any], start: str, **extra) -> dict[str, Any]:
    return {
        "type": "playbook",
        "spec_version": "cacao-2.0",
        "id": extra.pop("id", sid("playbook")),
        "name": extra.pop("name", "Test playbook"),
        "created_by": AUTHOR,
        "created": "2026-12-21T00:00:00Z",
        "modified": "2026-12-21T00:00:00Z",
        "extension_definitions": {
            ATHENA_EXTENSION: {
                "type": "extension-definition",
                "name": "Athena step",
                "created_by": AUTHOR,
                "schema": "https://athena.invalid/cacao/athena-step/v1",
                "version": "1.0.0",
            }
        },
        "agent_definitions": {
            EXECUTOR: {"type": "organization", "name": "Athena executor"},
            OPERATORS: {"type": "group", "name": "Athena operators"},
        },
        "workflow_start": start,
        "workflow": workflow,
        **extra,
    }


def linear(*middle: tuple[str, dict[str, Any]]) -> tuple[dict[str, Any], dict[str, str]]:
    start, end = sid("start"), sid("end")
    ids = [key for key, _ in middle]
    workflow: dict[str, Any] = {}
    workflow[start] = {"type": "start", "on_completion": ids[0] if ids else end}
    for index, (key, step) in enumerate(middle):
        step = copy.deepcopy(step)
        step.setdefault("on_completion", ids[index + 1] if index + 1 < len(ids) else end)
        workflow[key] = step
    workflow[end] = {"type": "end"}
    return document(workflow, start), {"start": start, "end": end}


def gated() -> tuple[dict[str, Any], dict[str, str]]:
    start, assess, gate, act, skip, end = (
        sid("start"),
        sid("action"),
        sid("if-condition"),
        sid("action"),
        sid("action"),
        sid("end"),
    )
    workflow = {
        start: {"type": "start", "on_completion": assess},
        assess: human_step("Assess", outputs=["compromised"], on_success=gate),
        gate: {
            "type": "if-condition",
            "condition": f'finding.risk_band != "low" && steps["{assess}"].output.compromised',
            "on_true": act,
            "on_false": skip,
        },
        act: executor_step("noop", d3fend="D3-NI", on_success=end),
        skip: human_step("Patch later", d3fend="D3-SU", on_success=end),
        end: {"type": "end"},
    }
    return document(workflow, start), {
        "assess": assess,
        "gate": gate,
        "act": act,
        "skip": skip,
        "end": end,
    }


def forked() -> tuple[dict[str, Any], dict[str, str]]:
    start, fork, left, right, after, end = (
        sid("start"),
        sid("parallel"),
        sid("action"),
        sid("action"),
        sid("action"),
        sid("end"),
    )
    workflow = {
        start: {"type": "start", "on_completion": fork},
        fork: {"type": "parallel", "next_steps": [left, right], "on_completion": after},
        left: executor_step("noop"),
        right: human_step("Hunt", outputs=["found"], d3fend="D3-SFA"),
        after: human_step("Close out", on_success=end),
        end: {"type": "end"},
    }
    return document(workflow, start), {
        "fork": fork,
        "left": left,
        "right": right,
        "after": after,
        "end": end,
    }
