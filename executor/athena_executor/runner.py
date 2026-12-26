from __future__ import annotations

import hmac
from dataclasses import dataclass, replace
from datetime import timedelta
from enum import StrEnum
from typing import Any

from athena_executor.actions.base import Action, ActionRequest, HealthUnknown
from athena_executor.canonical import sha256_hex
from athena_executor.credentials import (
    ApplyContext,
    ContextFactory,
    activate,
    context_factory,
    deactivate,
)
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
    credentials: tuple[str, ...] = ()
    observation: Any = None
    health_window: timedelta | None = None
    reference: dict[str, Any] | None = None


@dataclass(frozen=True)
class DryRun:
    action: str
    plan: Any
    digest: str


def plan_digest(plan: Any) -> str:
    return sha256_hex(plan)


class Runner:
    def __init__(self, registry: ActionRegistry, contexts: ContextFactory | None = None) -> None:
        self._registry = registry
        self._contexts = contexts or context_factory()

    def dry_run(self, action_name: str, request: ActionRequest) -> DryRun:
        plan = self._registry.get(action_name).plan(replace(request, context=None))
        return DryRun(action=action_name, plan=plan, digest=plan_digest(plan))

    def _context(self, grant: VerifiedGrant) -> ApplyContext:
        return self._contexts(str(grant.payload.get("grant_id", "")), grant.parameters, grant)

    def run(self, grant: VerifiedGrant) -> RunResult:
        if not isinstance(grant, VerifiedGrant):
            raise TypeError("the runner only accepts a grant the verifier admitted")

        steps: list[str] = []
        digest: str | None = None
        context: ApplyContext | None = None

        def result(
            status: RunStatus, reason: str | None = None, observation: Any = None
        ) -> RunResult:
            opened = tuple(context.opened) if context is not None else ()
            return RunResult(
                status, grant.action, tuple(steps), digest, reason, opened, observation
            )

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

        context = self._context(grant)
        applying = replace(request, context=context)
        token = activate(context)
        try:
            steps.append("apply")
            try:
                applied = action.apply(applying, plan)
            except Exception as exc:
                reason = f"apply failed: {type(exc).__name__}"
                if not action.reversible:
                    return result(RunStatus.NEEDS_HUMAN, reason)
                return self._compensate(action, applying, plan, None, steps, result, reason)

            steps.append("verify")
            if _verified(action, applying, plan, applied):
                observed = _observed(action, applying, plan, applied)
                verified = _watched(result(RunStatus.VERIFIED, None, observed), action)
                return _referenced(verified, action, applying, plan, applied)
            if not action.reversible:
                return result(RunStatus.NEEDS_HUMAN, "verify failed")
            return self._compensate(
                action, applying, plan, applied, steps, result, "verify failed"
            )
        finally:
            context.close()
            deactivate(token)

    def recover(self, grant: VerifiedGrant, approved_plan: Any) -> RunResult:
        if not isinstance(grant, VerifiedGrant):
            raise TypeError("the runner only accepts a grant the verifier authenticated")

        steps: list[str] = []
        digest = plan_digest(approved_plan)
        context: ApplyContext | None = None

        def result(
            status: RunStatus, reason: str | None = None, observation: Any = None
        ) -> RunResult:
            opened = tuple(context.opened) if context is not None else ()
            return RunResult(
                status, grant.action, tuple(steps), digest, reason, opened, observation
            )

        if not hmac.compare_digest(digest.encode(), grant.dry_run_hash.encode()):
            return result(RunStatus.NEEDS_HUMAN, "the stored plan does not match the grant")
        try:
            action = self._registry.get(grant.action)
        except UnknownAction:
            return result(RunStatus.NEEDS_HUMAN, f"no action named {grant.action} is registered")
        if not action.reversible:
            return result(RunStatus.NEEDS_HUMAN, "an irreversible apply was interrupted")

        context = self._context(grant)
        request = ActionRequest(target=grant.target, parameters=grant.parameters, context=context)
        token = activate(context)
        try:
            steps.append("verify")
            if _verified(action, request, approved_plan, None):
                observed = _observed(action, request, approved_plan, None)
                completed = result(
                    RunStatus.VERIFIED, "the interrupted apply had completed", observed
                )
                return _referenced(
                    _watched(completed, action), action, request, approved_plan, None
                )
            return self._compensate(
                action, request, approved_plan, None, steps, result, "an apply was interrupted"
            )
        finally:
            context.close()
            deactivate(token)

    def health_interval(self, action_name: str) -> timedelta:
        try:
            return self._registry.get(action_name).health_interval
        except UnknownAction:
            return timedelta(0)

    def check_health(self, grant: VerifiedGrant, approved_plan: Any) -> bool | None:
        """True or False for a judged change, None when the check got no answer."""
        if not isinstance(grant, VerifiedGrant):
            raise TypeError("the runner only accepts a grant the verifier authenticated")
        if not _plan_matches(approved_plan, grant):
            return False
        try:
            action = self._registry.get(grant.action)
        except UnknownAction:
            return False
        context = self._context(grant)
        request = ActionRequest(target=grant.target, parameters=grant.parameters, context=context)
        token = activate(context)
        try:
            return action.health(request, approved_plan) is True
        except HealthUnknown:
            return None
        except Exception:
            return False
        finally:
            context.close()
            deactivate(token)

    def roll_back(
        self, grant: VerifiedGrant, approved_plan: Any, reason: str, *, applied: Any = None
    ) -> RunResult:
        if not isinstance(grant, VerifiedGrant):
            raise TypeError("the runner only accepts a grant the verifier authenticated")

        steps: list[str] = []
        digest = plan_digest(approved_plan)
        context: ApplyContext | None = None

        def result(status: RunStatus, why: str | None = None) -> RunResult:
            opened = tuple(context.opened) if context is not None else ()
            return RunResult(status, grant.action, tuple(steps), digest, why, opened)

        if not _plan_matches(approved_plan, grant):
            return result(RunStatus.NEEDS_HUMAN, "the stored plan does not match the grant")
        try:
            action = self._registry.get(grant.action)
        except UnknownAction:
            return result(RunStatus.NEEDS_HUMAN, f"no action named {grant.action} is registered")
        if not action.reversible:
            return result(RunStatus.NEEDS_HUMAN, f"{reason}; the action is irreversible")
        context = self._context(grant)
        request = ActionRequest(target=grant.target, parameters=grant.parameters, context=context)
        token = activate(context)
        try:
            return self._compensate(
                action, request, approved_plan, applied, steps, result, reason
            )
        finally:
            context.close()
            deactivate(token)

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


def _observed(action: Action, request: ActionRequest, plan: Any, applied: Any) -> Any:
    try:
        observed = action.observation(request, plan, applied)
        sha256_hex(observed)
    except Exception:
        return None
    return observed


def _verified(action: Action, request: ActionRequest, plan: Any, applied: Any) -> bool:
    try:
        return action.verify(request, plan, applied) is True
    except Exception:
        return False


def _referenced(
    verified: RunResult, action: Action, request: ActionRequest, plan: Any, applied: Any
) -> RunResult:
    try:
        found = action.reference(request, plan, applied)
    except Exception:
        return verified
    return replace(verified, reference=dict(found)) if found else verified


def _plan_matches(plan: Any, grant: VerifiedGrant) -> bool:
    return hmac.compare_digest(plan_digest(plan).encode(), grant.dry_run_hash.encode())


def _watched(verified: RunResult, action: Action) -> RunResult:
    window = action.health_window
    if window <= timedelta(0):
        return verified
    return replace(verified, health_window=window)
