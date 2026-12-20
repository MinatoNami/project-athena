from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, ClassVar

from athena_executor.actions.base import Action, ActionRequest
from athena_executor.actions.connector_plans import (
    AWS,
    REVOKE,
    ROTATE,
    VALIDATE,
    revoke_plan,
    validate_plan,
)
from athena_executor.actions.providers import Inconclusive, Liveness, probe, revoke
from athena_executor.credentials import ApplyContext
from athena_executor.http import TransportFactory, proxied


class IrreversibleAction(Exception):
    pass


def _context(request: ActionRequest) -> ApplyContext:
    if request.context is None:
        raise RuntimeError("provider calls need an apply context")
    return request.context


def _now() -> str:
    return datetime.now(UTC).isoformat()


class SecretValidateAction(Action):
    name: ClassVar[str] = VALIDATE

    def __init__(self, transports: TransportFactory = proxied) -> None:
        self._transports = transports

    def plan(self, request: ActionRequest) -> dict[str, Any]:
        return validate_plan(request.target, request.parameters)

    def apply(self, request: ActionRequest, plan: Any) -> dict[str, Any]:
        context = _context(request)
        secret = context.credential(plan["credential"]).reveal()
        result = probe(
            self._transports(context), plan["provider"], plan["token_kind"], plan["host"], secret
        )
        return {
            "provider": plan["provider"],
            "token_kind": plan["token_kind"],
            **result.as_dict(),
            "checked_at": _now(),
        }

    def verify(self, request: ActionRequest, plan: Any, applied: Any) -> bool:
        return isinstance(applied, Mapping) and isinstance(applied.get("live"), bool)

    def rollback(self, request: ActionRequest, plan: Any, applied: Any) -> None:
        return None

    def observation(self, request: ActionRequest, plan: Any, applied: Any) -> dict[str, Any]:
        return {
            "kind": "secret_validation",
            "target": request.target,
            "provider": applied["provider"],
            "token_kind": applied["token_kind"],
            "live": applied["live"],
            "status": applied["status"],
            "identity": applied.get("identity"),
            "checked_at": applied["checked_at"],
        }


class CredentialRevokeAction(Action):
    reversible: ClassVar[bool] = False

    def __init__(self, name: str = REVOKE, transports: TransportFactory = proxied) -> None:
        if name not in (REVOKE, ROTATE):
            raise ValueError(f"{name} is not a revocation action")
        self.name = name
        self._transports = transports

    def plan(self, request: ActionRequest) -> dict[str, Any]:
        return revoke_plan(self.name, request.target, request.parameters)

    def apply(self, request: ActionRequest, plan: Any) -> dict[str, Any]:
        context = _context(request)
        secret = context.credential(plan["credential"]).reveal()
        admin = None
        aws = plan.get("aws")
        if plan["provider"] == AWS:
            admin = context.credential(aws["admin_credential"]).reveal()
        status = revoke(
            self._transports(context),
            plan["provider"],
            plan["token_kind"],
            plan["host"],
            secret,
            admin=admin,
            aws=aws,
        )
        out: dict[str, Any] = {
            "provider": plan["provider"],
            "token_kind": plan["token_kind"],
            "revoked_status": status,
            "revoked_at": _now(),
        }
        if aws:
            out["access_key_id"] = aws["access_key_id"]
            out["user_name"] = aws["user_name"]
        return out

    def verify(self, request: ActionRequest, plan: Any, applied: Any) -> bool:
        context = _context(request)
        secret = context.credential(plan["credential"]).reveal()
        try:
            result: Liveness = probe(
                self._transports(context),
                plan["provider"],
                plan["token_kind"],
                plan["host"],
                secret,
            )
        except Inconclusive:
            return False
        return result.live is False

    def rollback(self, request: ActionRequest, plan: Any, applied: Any) -> None:
        raise IrreversibleAction(f"{self.name} cannot be undone; a new credential is issued")

    def observation(self, request: ActionRequest, plan: Any, applied: Any) -> dict[str, Any]:
        return {
            "kind": "credential_revocation",
            "action": self.name,
            "target": request.target,
            "provider": plan["provider"],
            "token_kind": plan["token_kind"],
            "old_credential_rejected": True,
            "revoked_at": applied["revoked_at"] if isinstance(applied, Mapping) else None,
        }
