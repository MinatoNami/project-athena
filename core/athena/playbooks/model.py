from __future__ import annotations

import hashlib
import json
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from functools import cache
from pathlib import Path
from typing import Any

from athena.playbooks.actions import (
    EXECUTOR_ACTIONS,
    EXECUTOR_COMMAND,
    MANUAL_COMMAND,
    PLACEHOLDERS,
    TARGETS,
)
from athena.playbooks.conditions import ConditionError, compile_condition

SPEC_VERSION = "cacao-2.0"
ATHENA_EXTENSION = "extension-definition--8f0d2c4e-5b7a-4e61-9c3d-2a6f1e9b7c40"
D3FEND_FILE = Path(__file__).parent / "d3fend.toml"
SHIPPED_DIR = Path(__file__).parent / "shipped"

MAX_DOCUMENT_BYTES = 256_000
MAX_STEPS = 64
MAX_TEXT = 2_000
MAX_PARAMETERS = 16
MAX_OUTPUTS = 8

SUPPORTED_STEPS = frozenset({"start", "end", "action", "if-condition", "parallel"})
KNOWN_UNSUPPORTED_STEPS = frozenset({"playbook-action", "while-condition", "switch-condition"})
AGENT_TYPES = frozenset({"individual", "group", "organization", "security-category"})
LINKS = ("on_completion", "on_success", "on_failure", "on_true", "on_false")

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_IDENTIFIER = re.compile(rf"^([a-z][a-z0-9-]*[a-z0-9])--({_UUID})$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")
_PARAMETER_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class PlaybookError(ValueError):
    pass


@dataclass(frozen=True)
class Step:
    id: str
    type: str
    name: str
    kind: str
    on_completion: str | None = None
    on_success: str | None = None
    on_failure: str | None = None
    on_true: str | None = None
    on_false: str | None = None
    next_steps: tuple[str, ...] = ()
    condition: str | None = None
    compiled: Any = None
    action: str | None = None
    target: str | None = None
    parameters: Mapping[str, Any] = field(default_factory=dict)
    instruction: str | None = None
    outputs: tuple[str, ...] = ()
    d3fend: str | None = None

    def successors(self) -> list[str]:
        found = [getattr(self, link) for link in LINKS if getattr(self, link)]
        return [*found, *self.next_steps]


@dataclass(frozen=True)
class Playbook:
    id: str
    name: str
    description: str
    modified: str
    document: Mapping[str, Any]
    sha256: str
    start: str
    steps: Mapping[str, Step]
    branch_of: Mapping[str, str]

    def summary(self) -> dict[str, Any]:
        return {
            "playbook_id": self.id,
            "name": self.name,
            "description": self.description,
            "modified": self.modified,
            "sha256": self.sha256,
            "steps": [
                {
                    "id": step.id,
                    "type": step.type,
                    "name": step.name,
                    "kind": step.kind,
                    "action": step.action,
                    "target": step.target,
                    "outputs": list(step.outputs),
                    "d3fend": step.d3fend,
                }
                for step in self.steps.values()
            ],
        }


@cache
def d3fend_catalogue() -> dict[str, Any]:
    data = tomllib.loads(D3FEND_FILE.read_text(encoding="utf-8"))
    return {
        "source": data["source"],
        "version": data["version"],
        "url": data["url"],
        "retrieved": data["retrieved"],
        "licence": data["licence"],
        "techniques": dict(data["techniques"]),
    }


def canonical(document: Mapping[str, Any]) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _identifier(value: Any, kind: str | None, what: str) -> str:
    if not isinstance(value, str):
        raise PlaybookError(f"{what} is not an identifier")
    matched = _IDENTIFIER.match(value)
    if matched is None:
        raise PlaybookError(f"{what} is not an identifier of the form <type>--<uuid>")
    if kind is not None and matched.group(1) != kind:
        raise PlaybookError(f"{what} must be a {kind} identifier")
    return value


def _text(value: Any, what: str, *, required: bool = True) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or not value.strip():
        raise PlaybookError(f"{what} needs a non-empty string")
    if len(value) > MAX_TEXT:
        raise PlaybookError(f"{what} is longer than {MAX_TEXT} characters")
    return value


def _timestamp(value: Any, what: str) -> datetime:
    if not isinstance(value, str) or not _TIMESTAMP.match(value):
        raise PlaybookError(f"{what} is not an RFC 3339 UTC timestamp")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise PlaybookError(f"{what} is not a valid timestamp") from None


def _load(raw: bytes | str | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(raw, Mapping):
        data = json.loads(canonical(raw))
    else:
        encoded = raw.encode("utf-8") if isinstance(raw, str) else raw
        if len(encoded) > MAX_DOCUMENT_BYTES:
            raise PlaybookError(f"a playbook is larger than {MAX_DOCUMENT_BYTES} bytes")
        try:
            data = json.loads(encoded)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PlaybookError(f"the playbook is not valid JSON: {exc}") from None
    if not isinstance(data, dict):
        raise PlaybookError("a playbook is a JSON object")
    if len(canonical(data)) > MAX_DOCUMENT_BYTES:
        raise PlaybookError(f"a playbook is larger than {MAX_DOCUMENT_BYTES} bytes")
    return data


def _extensions(data: Mapping[str, Any]) -> None:
    definitions = data.get("extension_definitions")
    if not isinstance(definitions, dict) or ATHENA_EXTENSION not in definitions:
        raise PlaybookError(f"extension_definitions must declare {ATHENA_EXTENSION}")
    for key, definition in definitions.items():
        _identifier(key, "extension-definition", f"extension definition {key}")
        if not isinstance(definition, dict) or definition.get("type") != "extension-definition":
            raise PlaybookError(f"extension definition {key} needs type extension-definition")
        for prop in ("name", "schema", "version"):
            _text(definition.get(prop), f"extension definition {key} {prop}")
        _identifier(definition.get("created_by"), None, f"extension definition {key} created_by")


def _agents(data: Mapping[str, Any]) -> dict[str, str]:
    definitions = data.get("agent_definitions")
    if not isinstance(definitions, dict) or not definitions:
        raise PlaybookError("agent_definitions must name the agents that perform action steps")
    agents: dict[str, str] = {}
    for key, agent in definitions.items():
        if not isinstance(agent, dict):
            raise PlaybookError(f"agent {key} is not an object")
        kind = agent.get("type")
        if kind not in AGENT_TYPES:
            raise PlaybookError(f"agent {key} has an unsupported type {kind!r}")
        _identifier(key, kind, f"agent {key}")
        _text(agent.get("name"), f"agent {key} name")
        if kind == "security-category":
            category = agent.get("category")
            if not isinstance(category, list) or not category:
                raise PlaybookError(f"agent {key} needs a category list")
        agents[key] = kind
    return agents


def _parameters(raw: Any, where: str) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict) or len(raw) > MAX_PARAMETERS:
        raise PlaybookError(f"{where}: parameters must be an object of at most {MAX_PARAMETERS}")
    out: dict[str, Any] = {}
    for name, value in raw.items():
        if not _PARAMETER_NAME.match(name):
            raise PlaybookError(f"{where}: parameter {name!r} is not a plain name")
        if isinstance(value, str):
            if value.startswith("${") and value not in PLACEHOLDERS:
                raise PlaybookError(f"{where}: {value} is not a known placeholder")
            if len(value) > MAX_TEXT:
                raise PlaybookError(f"{where}: parameter {name} is too long")
        elif not isinstance(value, bool | int):
            raise PlaybookError(f"{where}: parameter {name} must be a string, integer or bool")
        out[name] = value
    return out


def _link(raw: Mapping[str, Any], name: str, workflow: Mapping[str, Any], where: str) -> str | None:
    value = raw.get(name)
    if value is None:
        return None
    if not isinstance(value, str) or value not in workflow:
        raise PlaybookError(f"{where}: {name} does not name a step in the workflow")
    return value


def _action(
    key: str, raw: Mapping[str, Any], agents: Mapping[str, str], common: dict[str, Any]
) -> Step:
    agent = raw.get("agent")
    if not isinstance(agent, str) or agent not in agents:
        raise PlaybookError(f"{key}: agent must name an entry in agent_definitions")
    commands = raw.get("commands")
    if not isinstance(commands, list) or len(commands) != 1 or not isinstance(commands[0], dict):
        raise PlaybookError(f"{key}: an action step carries exactly one command")
    command = commands[0]
    extension = (raw.get("step_extensions") or {}).get(ATHENA_EXTENSION)
    if not isinstance(extension, dict):
        raise PlaybookError(f"{key}: step_extensions must carry {ATHENA_EXTENSION}")
    technique = extension.get("d3fend")
    if technique not in d3fend_catalogue()["techniques"]:
        raise PlaybookError(f"{key}: {technique!r} is not a vendored D3FEND technique id")
    allowed = {"d3fend"}
    kind = command.get("type")
    if kind == MANUAL_COMMAND:
        if set(extension) - (allowed | {"outputs"}):
            raise PlaybookError(f"{key}: a human task takes a d3fend tag and outputs only")
        outputs = extension.get("outputs") or []
        if (
            not isinstance(outputs, list)
            or len(outputs) > MAX_OUTPUTS
            or len(set(outputs)) != len(outputs)
            or not all(isinstance(o, str) and _PARAMETER_NAME.match(o) for o in outputs)
        ):
            raise PlaybookError(f"{key}: outputs is a list of at most {MAX_OUTPUTS} plain names")
        return Step(
            **common,
            kind="human",
            instruction=_text(command.get("command"), f"{key} manual command"),
            outputs=tuple(outputs),
            d3fend=technique,
        )
    if kind == EXECUTOR_COMMAND:
        action = command.get("command")
        if action not in EXECUTOR_ACTIONS:
            raise PlaybookError(f"{key}: {action!r} is not a registered executor action")
        if set(extension) - (allowed | {"target", "parameters"}):
            raise PlaybookError(f"{key}: the step extension has an unknown property")
        target = extension.get("target")
        if target not in TARGETS:
            raise PlaybookError(f"{key}: target must be one of {sorted(TARGETS)}")
        return Step(
            **common,
            kind="executor",
            action=action,
            target=target,
            parameters=_parameters(extension.get("parameters"), key),
            d3fend=technique,
        )
    raise PlaybookError(f"{key}: command type {kind!r} is neither manual nor {EXECUTOR_COMMAND}")


def _step(key: str, raw: Any, workflow: Mapping[str, Any], agents: Mapping[str, str]) -> Step:
    if not isinstance(raw, dict):
        raise PlaybookError(f"{key}: a workflow step is an object")
    kind = raw.get("type")
    if kind in KNOWN_UNSUPPORTED_STEPS:
        raise PlaybookError(f"{key}: {kind} steps are not supported")
    if kind not in SUPPORTED_STEPS:
        raise PlaybookError(f"{key}: unknown step type {kind!r}")
    _identifier(key, kind, f"step {key}")
    common: dict[str, Any] = {
        "id": key,
        "type": kind,
        "name": _text(raw.get("name"), f"{key} name", required=False) or kind,
        "on_completion": _link(raw, "on_completion", workflow, key),
        "on_success": _link(raw, "on_success", workflow, key),
        "on_failure": _link(raw, "on_failure", workflow, key),
    }
    if kind == "start":
        if common["on_completion"] is None or common["on_success"] or common["on_failure"]:
            raise PlaybookError(f"{key}: a start step names only on_completion")
        return Step(**common, kind="control")
    if kind == "end":
        if any(common[link] for link in ("on_completion", "on_success", "on_failure")):
            raise PlaybookError(f"{key}: an end step has no successor")
        return Step(**common, kind="control")
    if kind == "action":
        return _action(key, raw, agents, common)
    if kind == "if-condition":
        if common["on_success"] or common["on_failure"]:
            raise PlaybookError(f"{key}: an if-condition branches with on_true and on_false")
        on_true = _link(raw, "on_true", workflow, key)
        if on_true is None:
            raise PlaybookError(f"{key}: an if-condition needs on_true")
        try:
            compiled = compile_condition(raw.get("condition"))
        except ConditionError as exc:
            raise PlaybookError(f"{key}: {exc}") from None
        return Step(
            **common,
            kind="control",
            on_true=on_true,
            on_false=_link(raw, "on_false", workflow, key),
            condition=raw["condition"],
            compiled=compiled,
        )
    next_steps = raw.get("next_steps")
    if (
        not isinstance(next_steps, list)
        or len(next_steps) < 2
        or len(set(next_steps)) != len(next_steps)
        or not all(isinstance(s, str) and s in workflow for s in next_steps)
    ):
        raise PlaybookError(f"{key}: next_steps names at least two distinct workflow steps")
    if common["on_success"] or common["on_failure"]:
        raise PlaybookError(f"{key}: a parallel step continues with on_completion only")
    return Step(**common, kind="control", next_steps=tuple(next_steps))


def _reach(steps: Mapping[str, Step], root: str) -> set[str]:
    seen: set[str] = set()
    stack = [root]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        stack.extend(steps[current].successors())
    return seen


def _acyclic(steps: Mapping[str, Step], start: str) -> None:
    state: dict[str, int] = {}
    stack: list[tuple[str, int]] = [(start, 0)]
    while stack:
        node, index = stack.pop()
        if index == 0:
            if state.get(node) == 1:
                raise PlaybookError(f"the workflow loops back to {node}")
            if state.get(node) == 2:
                continue
            state[node] = 1
        successors = steps[node].successors()
        if index < len(successors):
            stack.append((node, index + 1))
            nxt = successors[index]
            if state.get(nxt) == 1:
                raise PlaybookError(f"the workflow loops back to {nxt}")
            if state.get(nxt) != 2:
                stack.append((nxt, 0))
        else:
            state[node] = 2


def _branches(steps: Mapping[str, Step]) -> dict[str, str]:
    predecessors: dict[str, set[str]] = {key: set() for key in steps}
    for step in steps.values():
        for successor in step.successors():
            predecessors[successor].add(step.id)
    branch_of: dict[str, str] = {}
    for step in steps.values():
        if step.type != "parallel":
            continue
        claimed: set[str] = set()
        for root in step.next_steps:
            members = _reach(steps, root)
            if members & claimed:
                raise PlaybookError(f"{step.id}: parallel branches share steps")
            if step.on_completion in members:
                raise PlaybookError(f"{step.id}: a branch reaches the step after the join")
            for member in members:
                if steps[member].type in {"end", "parallel", "start"}:
                    raise PlaybookError(
                        f"{step.id}: a parallel branch holds a {steps[member].type}"
                    )
                outside = predecessors[member] - members - ({step.id} if member == root else set())
                if outside:
                    raise PlaybookError(f"{member} is entered from outside its parallel branch")
                branch_of[member] = step.id
            claimed |= members
    for step in steps.values():
        if step.id in branch_of or step.type == "end":
            continue
        if step.type == "action" and not (step.on_completion or step.on_success):
            raise PlaybookError(f"{step.id}: outside a parallel branch a step needs a successor")
    return branch_of


def parse_playbook(raw: bytes | str | Mapping[str, Any]) -> Playbook:
    data = _load(raw)
    if data.get("type") != "playbook":
        raise PlaybookError("type must be playbook")
    if data.get("spec_version") != SPEC_VERSION:
        raise PlaybookError(f"spec_version must be {SPEC_VERSION}")
    playbook_id = _identifier(data.get("id"), "playbook", "id")
    name = _text(data.get("name"), "name")
    description = _text(data.get("description"), "description", required=False)
    _identifier(data.get("created_by"), None, "created_by")
    created = _timestamp(data.get("created"), "created")
    if _timestamp(data.get("modified"), "modified") < created:
        raise PlaybookError("modified is earlier than created")
    workflow = data.get("workflow")
    if not isinstance(workflow, dict) or not workflow:
        raise PlaybookError("workflow must be a non-empty object")
    if len(workflow) > MAX_STEPS:
        raise PlaybookError(f"a workflow holds at most {MAX_STEPS} steps")
    _extensions(data)
    agents = _agents(data)
    steps = {key: _step(key, raw_step, workflow, agents) for key, raw_step in workflow.items()}
    start = data.get("workflow_start")
    if not isinstance(start, str) or start not in steps or steps[start].type != "start":
        raise PlaybookError("workflow_start must name the workflow's start step")
    if [key for key, step in steps.items() if step.type == "start"] != [start]:
        raise PlaybookError("a workflow has exactly one start step")
    if not any(step.type == "end" for step in steps.values()):
        raise PlaybookError("a workflow needs an end step")
    unreachable = set(steps) - _reach(steps, start)
    if unreachable:
        raise PlaybookError(f"steps not reachable from the start: {sorted(unreachable)}")
    _acyclic(steps, start)
    branch_of = _branches(steps)
    return Playbook(
        id=playbook_id,
        name=name,
        description=description,
        modified=data["modified"],
        document=data,
        sha256=hashlib.sha256(canonical(data)).hexdigest(),
        start=start,
        steps=steps,
        branch_of=branch_of,
    )


@cache
def shipped_playbooks() -> dict[str, Playbook]:
    found: dict[str, Playbook] = {}
    for path in sorted(SHIPPED_DIR.glob("*.json")):
        playbook = parse_playbook(path.read_bytes())
        if playbook.id in found:
            raise PlaybookError(f"two shipped playbooks share the id {playbook.id}")
        found[playbook.id] = playbook
    return found
