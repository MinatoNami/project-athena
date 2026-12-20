from __future__ import annotations

import hmac
from dataclasses import dataclass, replace
from datetime import timedelta
from enum import StrEnum
from typing import Any

from athena_executor.actions.base import Action, ActionRequest
from athena_executor.canonical import sha256_hex
from athena_executor.grants import VerifiedGrant
from athena_executor.registry import ActionRegistry, UnknownAction


class RunStatus(StrEnum):
    REFUSED = "refused"
    VERIFIED = "verified"
    ROLLED_BACK = "rolled_back"
    ROLLBACK_FAILED = "rollback_failed"
    NEEDS_HUMAN = "needs_human"


@dataclass(frozen=True)
class RunResult:
    status: RunStatus
    action: str
    steps: tuple[str, ...]
    plan_digest: str | None = None
    reason: str | None = None
    health_window: timedelta | None = None


@dataclass(frozen=True)
class DryRun:
    action: str
    plan: Any
    digest: str


def plan_digest(plan: Any) -> str:
    return sha256_hex(plan)


class Runner:
    def __init__(self, registry: ActionRegistry) -> None:
        self._registry = registry

    def dry_run(self, action_name: str, request: ActionRequest) -> DryRun:
        plan = self._registry.get(action_name).plan(request)
        return DryRun(action=action_name, plan=plan, digest=plan_digest(plan))

    def run(self, grant: VerifiedGrant) -> RunResult:
        if not isinstance(grant, VerifiedGrant):
            raise TypeError("the runner only accepts a grant the verifier admitted")

        steps: list[str] = []
        digest: str | None = None

        def result(status: RunStatus, reason: str | None = None) -> RunResult:
            return RunResult(status, grant.action, tuple(steps), digest, reason)

        try:
            action = self._registry.get(grant.action)
        except UnknownAction:
            return result(RunStatus.REFUSED, f"no action named {grant.action} is registered")

        request = ActionRequest(target=grant.target, parameters=grant.parameters)

        steps.append("plan")
        try:
            plan = action.plan(request)
            digest = plan_digest(plan)
        except Exception as exc:
            return result(RunStatus.REFUSED, f"plan failed: {type(exc).__name__}")

        if not hmac.compare_digest(digest.encode(), grant.dry_run_hash.encode()):
            return result(RunStatus.REFUSED, "plan does not match the approved dry run")

        steps.append("apply")
        try:
            applied = action.apply(request, plan)
        except Exception as exc:
            reason = f"apply failed: {type(exc).__name__}"
            if not action.reversible:
                return result(RunStatus.NEEDS_HUMAN, reason)
            return self._compensate(action, request, plan, None, steps, result, reason)

        steps.append("verify")
        if _verified(action, request, plan, applied):
            return _watched(result(RunStatus.VERIFIED), action)
        if not action.reversible:
            return result(RunStatus.NEEDS_HUMAN, "verify failed")
        return self._compensate(action, request, plan, applied, steps, result, "verify failed")

    def recover(self, grant: VerifiedGrant, approved_plan: Any) -> RunResult:
        if not isinstance(grant, VerifiedGrant):
            raise TypeError("the runner only accepts a grant the verifier authenticated")

        steps: list[str] = []
        digest = plan_digest(approved_plan)

        def result(status: RunStatus, reason: str | None = None) -> RunResult:
            return RunResult(status, grant.action, tuple(steps), digest, reason)

        if not hmac.compare_digest(digest.encode(), grant.dry_run_hash.encode()):
            return result(RunStatus.NEEDS_HUMAN, "the stored plan does not match the grant")
        try:
            action = self._registry.get(grant.action)
        except UnknownAction:
            return result(RunStatus.NEEDS_HUMAN, f"no action named {grant.action} is registered")
        if not action.reversible:
            return result(RunStatus.NEEDS_HUMAN, "an irreversible apply was interrupted")

        request = ActionRequest(target=grant.target, parameters=grant.parameters)
        steps.append("verify")
        if _verified(action, request, approved_plan, None):
            completed = result(RunStatus.VERIFIED, "the interrupted apply had completed")
            return _watched(completed, action)
        return self._compensate(
            action, request, approved_plan, None, steps, result, "an apply was interrupted"
        )

    def check_health(self, grant: VerifiedGrant, approved_plan: Any) -> bool:
        if not isinstance(grant, VerifiedGrant):
            raise TypeError("the runner only accepts a grant the verifier authenticated")
        if not _plan_matches(approved_plan, grant):
            return False
        try:
            action = self._registry.get(grant.action)
        except UnknownAction:
            return False
        request = ActionRequest(target=grant.target, parameters=grant.parameters)
        try:
            return action.health(request, approved_plan) is True
        except Exception:
            return False

    def roll_back(self, grant: VerifiedGrant, approved_plan: Any, reason: str) -> RunResult:
        if not isinstance(grant, VerifiedGrant):
            raise TypeError("the runner only accepts a grant the verifier authenticated")

        steps: list[str] = []
        digest = plan_digest(approved_plan)

        def result(status: RunStatus, why: str | None = None) -> RunResult:
            return RunResult(status, grant.action, tuple(steps), digest, why)

        if not _plan_matches(approved_plan, grant):
            return result(RunStatus.NEEDS_HUMAN, "the stored plan does not match the grant")
        try:
            action = self._registry.get(grant.action)
        except UnknownAction:
            return result(RunStatus.NEEDS_HUMAN, f"no action named {grant.action} is registered")
        if not action.reversible:
            return result(RunStatus.NEEDS_HUMAN, f"{reason}; the action is irreversible")
        request = ActionRequest(target=grant.target, parameters=grant.parameters)
        return self._compensate(action, request, approved_plan, None, steps, result, reason)

    @staticmethod
    def _compensate(
        action: Action,
        request: ActionRequest,
        plan: Any,
        applied: Any,
        steps: list[str],
        result,
        reason: str,
    ) -> RunResult:
        steps.append("rollback")
        try:
            action.rollback(request, plan, applied)
        except Exception as exc:
            return result(RunStatus.ROLLBACK_FAILED, f"rollback failed: {type(exc).__name__}")
        return result(RunStatus.ROLLED_BACK, reason)


def _plan_matches(plan: Any, grant: VerifiedGrant) -> bool:
    return hmac.compare_digest(plan_digest(plan).encode(), grant.dry_run_hash.encode())


def _watched(verified: RunResult, action: Action) -> RunResult:
    window = action.health_window
    if window <= timedelta(0):
        return verified
    return replace(verified, health_window=window)


def _verified(action: Action, request: ActionRequest, plan: Any, applied: Any) -> bool:
    try:
        return action.verify(request, plan, applied) is True
    except Exception:
        return False
