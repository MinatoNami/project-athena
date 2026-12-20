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
from athena.approvals.host_plans import BLOCK_INDICATOR, PIN_PACKAGE, indicator_plan, pin_plan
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
_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")


def _open_pull_request(target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    if set(parameters) != {"branch", "diff_sha256"}:
        raise ValueError("forge.open_pull_request takes exactly branch and diff_sha256")
    branch = parameters["branch"]
    diff_sha256 = parameters["diff_sha256"]
    if not isinstance(branch, str) or not _BRANCH.match(branch) or ".." in branch:
        raise ValueError("branch is not a plain branch name")
    if not isinstance(diff_sha256, str) or not _DIGEST.match(diff_sha256):
        raise ValueError("diff_sha256 must be a lowercase sha256 hex digest")
    return pull_request_plan(repository=target, branch=branch, diff_sha256=diff_sha256)


def _validate_secret(target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    return validate_plan(target, parameters)


def _revoke(target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    return revoke_plan(REVOKE, target, parameters)


def _rotate(target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    return revoke_plan(ROTATE, target, parameters)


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
    PIN_PACKAGE: pin_plan,
    **{action: partial(helper_plan, action) for action in sorted(HELPER_ACTIONS)},
}
WORKSPACE_ACTIONS: frozenset[str] = frozenset({OPEN_PULL_REQUEST, PIN_PACKAGE})
IRREVERSIBLE_ACTIONS: frozenset[str] = frozenset({REVOKE, ROTATE})


def dry_run(action: str, target: str, parameters: Mapping[str, Any]) -> tuple[Any, str]:
    planner = PLANNERS.get(action)
    if planner is None:
        raise UnplannableAction(action)
    plan = planner(target, parameters)
    return plan, plan_digest(plan)
