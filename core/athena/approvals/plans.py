from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from typing import Any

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


PLANNERS: dict[str, Planner] = {"noop": _noop}


def dry_run(action: str, target: str, parameters: Mapping[str, Any]) -> tuple[Any, str]:
    planner = PLANNERS.get(action)
    if planner is None:
        raise UnplannableAction(action)
    plan = planner(target, parameters)
    return plan, plan_digest(plan)
