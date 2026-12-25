from __future__ import annotations

import base64
import binascii
import hmac
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import structlog
from sqlalchemy import Connection, Engine, text

from athena_executor import audit
from athena_executor.canonical import canonical_json
from athena_executor.credentials import ContextFactory
from athena_executor.grants import (
    GrantExpired,
    GrantRejected,
    GrantVerifier,
    VerifiedGrant,
)
from athena_executor.registry import ActionRegistry
from athena_executor.runner import Runner, RunResult, RunStatus

log = structlog.get_logger(__name__)

ACTOR = "executor"

PICK_ISSUED = text(
    "SELECT id FROM approval_grant WHERE state = 'issued' "
    "AND NOT (id = ANY(CAST(:skip AS uuid[]))) "
    "ORDER BY issued_at, id LIMIT 1 FOR UPDATE SKIP LOCKED"
)
OPEN_APPLYING = text(
    "SELECT id FROM approval_grant WHERE state = 'applying' ORDER BY issued_at, id"
)
GRANT_ROW = text(
    "SELECT id, change_record_id, action, target, parameters, dry_run_hash, payload, "
    "signature, key_id, nonce, state FROM approval_grant WHERE id = :id"
)
RECORD_ROW = text(
    "SELECT id, action, target, parameters, dry_run_output, dry_run_digest, state, "
    "claimed_by_grant FROM change_record WHERE id = :id"
)
HALTED = text("SELECT halted, reason FROM control_state WHERE id = 1")
CLAIM_RECORD = text(
    "UPDATE change_record SET state = 'applying', claimed_by_grant = :grant "
    "WHERE id = :id AND state = 'approved' AND claimed_by_grant IS NULL"
)
GRANT_TO = text(
    "UPDATE approval_grant SET state = :state, outcome = :outcome "
    "WHERE id = :id AND state = :expected"
)
FINALIZE_RECORD = text(
    "UPDATE change_record SET state = :state "
    "WHERE id = :id AND claimed_by_grant = :grant AND state = 'applying'"
)
CONTROL_LOCK_KEY = 0x41544845_4E410001
LOCK_CONTROLS_SHARED = text("SELECT pg_advisory_xact_lock_shared(:key)")
TRY_LOCK = text("SELECT pg_try_advisory_lock(:key)")
UNLOCK = text("SELECT pg_advisory_unlock(:key)")

RECORD_STATE = {
    RunStatus.VERIFIED: "verified",
    RunStatus.ROLLED_BACK: "rolled_back",
    RunStatus.ROLLBACK_FAILED: "needs_human",
    RunStatus.NEEDS_HUMAN: "needs_human",
    RunStatus.REFUSED: "failed",
}


class FinalizationLost(RuntimeError):
    pass


@dataclass(frozen=True)
class Outcome:
    grant_id: uuid.UUID
    change_record_id: uuid.UUID | None
    result: str
    record_state: str | None = None
    reason: str | None = None


@dataclass(frozen=True)
class Claim:
    grant: VerifiedGrant
    grant_id: uuid.UUID
    record_id: uuid.UUID


Hook = Callable[[str, uuid.UUID], None]


def _no_hook(_stage: str, _grant_id: uuid.UUID) -> None:
    return None


class Executor:
    def __init__(
        self,
        engine: Engine,
        verifier: GrantVerifier,
        registry: ActionRegistry,
        *,
        hook: Hook = _no_hook,
        contexts: ContextFactory | None = None,
    ) -> None:
        self._engine = engine
        self._verifier = verifier
        self._runner = Runner(registry, contexts)
        self._hook = hook
        self._halt_refused: set[uuid.UUID] = set()

    def recover(self) -> list[Outcome]:
        with self._engine.connect() as connection, connection.begin():
            open_grants = list(connection.execute(OPEN_APPLYING).scalars())
        outcomes = []
        for grant_id in open_grants:
            outcome = self._recover_one(grant_id)
            if outcome is not None:
                outcomes.append(outcome)
        return outcomes

    def run_once(self) -> Outcome | None:
        with self._engine.connect() as connection:
            claimed = self._claim(connection)
            if not isinstance(claimed, Claim):
                return claimed
            try:
                result = self._runner.run(claimed.grant)
                self._hook("before_finalize", claimed.grant_id)
                return self._finalize(connection, claimed.grant_id, claimed.record_id, result)
            finally:
                self._unlock(connection, claimed.grant_id)

    def _claim(self, connection: Connection) -> Outcome | Claim | None:
        locked: uuid.UUID | None = None
        try:
            with connection.begin():
                connection.execute(LOCK_CONTROLS_SHARED, {"key": CONTROL_LOCK_KEY})
                halt = connection.execute(HALTED).one_or_none()
                halted = halt is None or bool(halt.halted)
                skip = [str(seen) for seen in self._halt_refused] if halted else []
                grant_id = connection.execute(PICK_ISSUED, {"skip": skip}).scalar_one_or_none()
                if not halted:
                    self._halt_refused.clear()
                if grant_id is None:
                    return None
                row = connection.execute(GRANT_ROW, {"id": grant_id}).one()
                if halted:
                    self._halt_refused.add(grant_id)
                    audit.record(
                        connection,
                        actor=ACTOR,
                        action="GRANT_REFUSED_HALTED",
                        subject=f"change_record:{row.change_record_id}",
                        detail={
                            "grant_id": str(grant_id),
                            "reason": halt.reason if halt is not None else None,
                        },
                    )
                    return Outcome(grant_id, row.change_record_id, "halted")

                record = connection.execute(RECORD_ROW, {"id": row.change_record_id}).one()
                try:
                    verified = self._admit(row, record)
                except GrantRejected as rejected:
                    return self._reject(connection, grant_id, record.id, rejected)

                claim = connection.execute(CLAIM_RECORD, {"grant": grant_id, "id": record.id})
                if claim.rowcount != 1:
                    self._move_grant(connection, grant_id, "issued", "consumed", "lost_claim")
                    audit.record(
                        connection,
                        actor=ACTOR,
                        action="GRANT_LOST_CLAIM",
                        subject=f"change_record:{record.id}",
                        detail={"grant_id": str(grant_id), "record_state": record.state},
                    )
                    return Outcome(grant_id, record.id, "lost_claim")

                self._move_grant(connection, grant_id, "issued", "applying", None)
                if not self._lock(connection, grant_id):
                    raise FinalizationLost(f"grant {grant_id} is locked by another executor")
                locked = grant_id
                audit.record(
                    connection,
                    actor=ACTOR,
                    action="GRANT_CLAIMED",
                    subject=f"change_record:{record.id}",
                    detail={"grant_id": str(grant_id), "action": verified.action},
                )
        except BaseException:
            if locked is not None:
                self._unlock(connection, locked)
            raise
        return Claim(verified, grant_id, record.id)

    def _reject(
        self,
        connection: Connection,
        grant_id: uuid.UUID,
        record_id: uuid.UUID,
        rejected: GrantRejected,
    ) -> Outcome:
        expired = isinstance(rejected, GrantExpired)
        state = "expired" if expired else "consumed"
        outcome = "expired" if expired else f"rejected: {rejected.reason}"
        self._move_grant(connection, grant_id, "issued", state, outcome)
        audit.record(
            connection,
            actor=ACTOR,
            action="GRANT_EXPIRED" if expired else "GRANT_REJECTED",
            subject=f"change_record:{record_id}",
            detail={"grant_id": str(grant_id), "reason": rejected.reason},
        )
        return Outcome(grant_id, record_id, state, reason=rejected.reason)

    def _admit(self, row: Any, record: Any) -> VerifiedGrant:
        payload, signature = _decode(row)
        verified = self._verifier.admit(payload, signature, remember_nonce=False)
        _check_binding(verified, row, record)
        return verified

    def _finalize(
        self, connection: Connection, grant_id: uuid.UUID, record_id: uuid.UUID, result: RunResult
    ) -> Outcome:
        record_state = RECORD_STATE[result.status]
        with connection.begin():
            self._settle(connection, grant_id, record_id, record_state, result, "CHANGE_APPLIED")
        log.info(
            "executor.finalized",
            grant_id=str(grant_id),
            change_record_id=str(record_id),
            state=record_state,
        )
        return Outcome(grant_id, record_id, result.status.value, record_state, result.reason)

    def _settle(
        self,
        connection: Connection,
        grant_id: uuid.UUID,
        record_id: uuid.UUID,
        record_state: str,
        result: RunResult,
        audit_action: str,
    ) -> None:
        moved = connection.execute(
            FINALIZE_RECORD, {"state": record_state, "id": record_id, "grant": grant_id}
        ).rowcount
        if moved != 1:
            raise FinalizationLost(f"change_record {record_id} is not applying under {grant_id}")
        self._move_grant(connection, grant_id, "applying", "consumed", result.status.value)
        audit.record(
            connection,
            actor=ACTOR,
            action=audit_action,
            subject=f"change_record:{record_id}",
            detail={
                "grant_id": str(grant_id),
                "action": result.action,
                "result": result.status.value,
                "record_state": record_state,
                "steps": list(result.steps),
                "credentials": list(result.credentials),
                "reason": result.reason,
            },
        )
        self._hook("finalize_before_commit", grant_id)

    def _recover_one(self, grant_id: uuid.UUID) -> Outcome | None:
        with self._engine.connect() as connection:
            with connection.begin():
                locked = self._lock(connection, grant_id)
            if not locked:
                return None
            try:
                with connection.begin():
                    row = connection.execute(GRANT_ROW, {"id": grant_id}).one()
                    record = connection.execute(RECORD_ROW, {"id": row.change_record_id}).one()
                if row.state != "applying":
                    return None
                result = self._recovery_result(row, record)
                with connection.begin():
                    if record.state != "applying" or record.claimed_by_grant != grant_id:
                        self._move_grant(connection, grant_id, "applying", "consumed", "orphaned")
                        audit.record(
                            connection,
                            actor=ACTOR,
                            action="GRANT_ORPHANED",
                            subject=f"change_record:{record.id}",
                            detail={"grant_id": str(grant_id), "record_state": record.state},
                        )
                        return Outcome(grant_id, record.id, "orphaned", record.state)
                    record_state = RECORD_STATE[result.status]
                    self._settle(
                        connection, grant_id, record.id, record_state, result, "CHANGE_RECOVERED"
                    )
                log.warning(
                    "executor.recovered",
                    grant_id=str(grant_id),
                    change_record_id=str(record.id),
                    state=record_state,
                )
                return Outcome(
                    grant_id, record.id, result.status.value, record_state, result.reason
                )
            finally:
                self._unlock(connection, grant_id)

    def _recovery_result(self, row: Any, record: Any) -> RunResult:
        try:
            payload, signature = _decode(row)
            verified = self._verifier.authenticate(payload, signature)
            _check_binding(verified, row, record)
        except GrantRejected as rejected:
            return RunResult(RunStatus.NEEDS_HUMAN, row.action, (), None, rejected.reason)
        return self._runner.recover(verified, record.dry_run_output)

    def _move_grant(
        self,
        connection: Connection,
        grant_id: uuid.UUID,
        expected: str,
        state: str,
        outcome: str | None,
    ) -> None:
        moved = connection.execute(
            GRANT_TO, {"state": state, "outcome": outcome, "id": grant_id, "expected": expected}
        ).rowcount
        if moved != 1:
            raise FinalizationLost(f"grant {grant_id} is no longer {expected}")

    @staticmethod
    def _lock(connection: Connection, grant_id: uuid.UUID) -> bool:
        return bool(connection.execute(TRY_LOCK, {"key": _lock_key(grant_id)}).scalar())

    @staticmethod
    def _unlock(connection: Connection, grant_id: uuid.UUID) -> None:
        if connection.closed or connection.invalidated:
            return
        if connection.in_transaction():
            connection.rollback()
        connection.execute(UNLOCK, {"key": _lock_key(grant_id)})
        connection.commit()


def _lock_key(grant_id: uuid.UUID) -> int:
    return int.from_bytes(grant_id.bytes[:8], "big", signed=True)


def _decode(row: Any) -> tuple[dict[str, Any], bytes]:
    try:
        payload = json.loads(row.payload)
        signature = base64.b64decode(row.signature, validate=True)
    except (ValueError, binascii.Error):
        raise GrantRejected("grant payload or signature is malformed") from None
    if not isinstance(payload, dict):
        raise GrantRejected("grant payload is not an object")
    return payload, signature


def _same(left: Any, right: Any) -> bool:
    return hmac.compare_digest(canonical_json(left), canonical_json(right))


def _check_binding(grant: VerifiedGrant, row: Any, record: Any) -> None:
    payload = grant.payload
    expected = {
        "grant_id": str(row.id),
        "change_record_id": str(record.id),
    }
    for field, value in expected.items():
        if payload.get(field) != value:
            raise GrantRejected(f"grant field {field} does not match its row")
    if str(row.change_record_id) != str(record.id):
        raise GrantRejected("grant row names another change record")
    pairs = {
        "action": (grant.action, row.action, record.action),
        "target": (grant.target, row.target, record.target),
        "nonce": (grant.nonce, row.nonce, row.nonce),
        "key_id": (grant.key_id, row.key_id, row.key_id),
        "dry_run_hash": (grant.dry_run_hash, row.dry_run_hash, record.dry_run_digest),
        "parameters": (dict(grant.parameters), row.parameters, record.parameters),
    }
    for field, (signed, stored, recorded) in pairs.items():
        if not (_same(signed, stored) and _same(signed, recorded)):
            raise GrantRejected(f"grant field {field} does not match the change record")
