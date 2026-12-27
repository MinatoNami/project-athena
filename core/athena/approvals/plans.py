from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Callable, Mapping
from functools import partial
from typing import Any

from athena.approvals.connector_plans import REVOKE, ROTATE, VALIDATE, revoke_plan, validate_plan
from athena.approvals.helper_plans import HELPER_ACTIONS, helper_plan
from athena.approvals.host_plans import (
    BLOCK_INDICATOR,
    PIN_FORGE_KEYS,
    PIN_PACKAGE,
    indicator_plan,
    pin_plan,
)
from athena.approvals.sensor_plans import SENSOR_ACTIONS, sensor_plan
from athena.config import get_settings
from athena.remediation.workspace import ACTION as OPEN_PULL_REQUEST
from athena.remediation.workspace import dry_run_plan as pull_request_plan

Planner = Callable[[str, Mapping[str, Any]], Any]


class UnplannableAction(LookupError):
    pass


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def plan_digest(plan: Any) -> str:
    return hashlib.sha256(canonical_json(plan)).hexdigest()


def _noop(target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    if parameters:
        raise ValueError("noop takes no parameters")
    return {"action": "noop", "target": target, "changes": []}


_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"^{_LABEL}(?:\.{_LABEL})+$")
_CREDENTIAL = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,127}$")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

PULL_REQUEST_PARAMETERS = frozenset(
    {
        "branch",
        "base",
        "base_commit",
        "diff",
        "diff_sha256",
        "title",
        "body",
        "egress",
        "credentials",
    }
)
MAX_DIFF_BYTES = 1_000_000
MAX_TITLE = 256
MAX_BODY = 65536
MAX_EGRESS = 8


def _branch(value: Any, field: str) -> str:
    if (
        not isinstance(value, str)
        or not _BRANCH.match(value)
        or ".." in value
        or "//" in value
        or value.endswith(("/", ".", ".lock"))
        or "@{" in value
    ):
        raise ValueError(f"{field} is not a plain branch name")
    return value


def _text(value: Any, field: str, limit: int, *, single_line: bool) -> str:
    if not isinstance(value, str) or len(value) > limit:
        raise ValueError(f"{field} must be text of at most {limit} characters")
    if _CONTROL.search(value) or (single_line and ("\n" in value or "\t" in value)):
        raise ValueError(f"{field} carries control characters")
    return value


def _open_pull_request(target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    if set(parameters) != PULL_REQUEST_PARAMETERS:
        raise ValueError(
            "forge.open_pull_request takes exactly " + ", ".join(sorted(PULL_REQUEST_PARAMETERS))
        )
    branch = _branch(parameters["branch"], "branch")
    if parameters["base"] is not None:
        _branch(parameters["base"], "base")
    base_commit = parameters["base_commit"]
    if not isinstance(base_commit, str) or not _COMMIT.match(base_commit):
        raise ValueError("base_commit must be a full lowercase commit id")
    diff = parameters["diff"]
    if not isinstance(diff, str) or not diff:
        raise ValueError("diff must be non-empty text")
    encoded = diff.encode("utf-8")
    if len(encoded) > MAX_DIFF_BYTES:
        raise ValueError(f"the diff is larger than {MAX_DIFF_BYTES} bytes")
    diff_sha256 = parameters["diff_sha256"]
    if not isinstance(diff_sha256, str) or not _DIGEST.match(diff_sha256):
        raise ValueError("diff_sha256 must be a lowercase sha256 hex digest")
    if hashlib.sha256(encoded).hexdigest() != diff_sha256:
        raise ValueError("diff_sha256 is not the digest of the diff")
    if not _text(parameters["title"], "title", MAX_TITLE, single_line=True).strip():
        raise ValueError("title is empty")
    _text(parameters["body"], "body", MAX_BODY, single_line=False)
    egress = parameters["egress"]
    if (
        not isinstance(egress, list)
        or not 1 <= len(egress) <= MAX_EGRESS
        or not all(isinstance(h, str) and _HOST.match(h) for h in egress)
    ):
        raise ValueError("egress must list between one and eight lowercase host names")
    credentials = parameters["credentials"]
    if (
        not isinstance(credentials, list)
        or len(credentials) != 1
        or not isinstance(credentials[0], str)
        or not _CREDENTIAL.match(credentials[0])
    ):
        raise ValueError("credentials must name exactly one forge credential")
    return pull_request_plan(repository=target, branch=branch, diff_sha256=diff_sha256)


def _validate_secret(target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    return validate_plan(target, parameters)


def _revoke(target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    return revoke_plan(REVOKE, target, parameters)


def _rotate(target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    return revoke_plan(ROTATE, target, parameters)


def _pin_package(target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    plan = pin_plan(target, parameters)
    if PIN_FORGE_KEYS <= set(parameters):
        _open_pull_request(target, {k: parameters[k] for k in PULL_REQUEST_PARAMETERS})
    return plan


class OwnAddress(ValueError):
    pass


def athena_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    return [ipaddress.ip_network(n, strict=False) for n in get_settings().athena_networks]


def _block_indicator(target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    plan = indicator_plan(target, parameters)
    blocked = ipaddress.ip_network(plan["indicator"])
    for own in athena_networks():
        if blocked.version == own.version and blocked.overlaps(own):
            raise OwnAddress(f"{blocked} covers Athena's own address {own}")
    return plan


PLANNERS: dict[str, Planner] = {
    "noop": _noop,
    OPEN_PULL_REQUEST: _open_pull_request,
    VALIDATE: _validate_secret,
    REVOKE: _revoke,
    ROTATE: _rotate,
    BLOCK_INDICATOR: _block_indicator,
    PIN_PACKAGE: _pin_package,
    **{action: partial(helper_plan, action) for action in sorted(HELPER_ACTIONS)},
    **{action: partial(sensor_plan, action) for action in sorted(SENSOR_ACTIONS)},
}
WORKSPACE_ACTIONS: frozenset[str] = frozenset({OPEN_PULL_REQUEST, PIN_PACKAGE})
RUNTIME_POLICY_ACTIONS: frozenset[str] = SENSOR_ACTIONS
IRREVERSIBLE_ACTIONS: frozenset[str] = frozenset({REVOKE, ROTATE})


def dry_run(action: str, target: str, parameters: Mapping[str, Any]) -> tuple[Any, str]:
    planner = PLANNERS.get(action)
    if planner is None:
        raise UnplannableAction(action)
    plan = planner(target, parameters)
    return plan, plan_digest(plan)
