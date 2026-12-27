from __future__ import annotations

import base64
import binascii
import hmac
import json
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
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
ONE_CLICK = 1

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
    "signature, key_id, nonce, state, rollback_started_at FROM approval_grant WHERE id = :id"
)
RECORD_ROW = text(
    "SELECT id, action, target, parameters, dry_run_output, dry_run_digest, state, "
    "claimed_by_grant, finding_id, advisory_revision FROM change_record WHERE id = :id"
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
    "UPDATE change_record SET state = :state, "
    "applied_reference = CAST(:reference AS jsonb), "
    "health_state = CASE WHEN CAST(:window AS interval) IS NULL THEN health_state "
    "ELSE 'watching' END, "
    "window_ends_at = CASE WHEN CAST(:window AS interval) IS NULL THEN window_ends_at "
    "ELSE now() + CAST(:window AS interval) END "
    "WHERE id = :id AND claimed_by_grant = :grant AND state = 'applying'"
)
ACTION_LOCK = text("SELECT pg_advisory_xact_lock(hashtext(:key))")
AUTONOMY = text(
    "SELECT level, max_concurrent, requires_window FROM action_autonomy WHERE action_class = :action"
)
ACTIVE_WINDOW = text(
    "SELECT reason FROM change_window WHERE kind = :kind AND cancelled_at IS NULL "
    "AND starts_at <= now() AND ends_at > now() "
    "AND (action_class IS NULL OR action_class = :action) ORDER BY starts_at LIMIT 1"
)
IN_FLIGHT = text(
    "SELECT count(*) FROM change_record WHERE action = :action AND id <> :id "
    "AND (state = 'applying' OR (state = 'verified' AND health_state = 'watching'))"
)
PROPOSAL = text(
    "SELECT state, rollout_group, rollout_stage FROM approval_proposal "
    "WHERE change_record_id = :id"
)
REVISIONS = text(
    "SELECT f.advisory_revision AS finding_revision, v.revision AS advisory_revision "
    "FROM finding f LEFT JOIN vulnerability v ON v.id = f.vulnerability_id WHERE f.id = :id"
)
MARK_ROLLBACK = text(
    "UPDATE approval_grant SET rollback_started_at = now() "
    "WHERE id = :id AND state = 'consumed'"
)
CLEAR_ROLLBACK = text("UPDATE approval_grant SET rollback_started_at = NULL WHERE id = :id")
CANARIES = text(
    "SELECT c.state, c.health_state FROM approval_proposal p "
    "JOIN change_record c ON c.id = p.change_record_id "
    "WHERE p.rollout_group = :group AND p.rollout_stage = 'canary' AND p.state <> 'withdrawn'"
)
# How long after its window a change may wait for a health check to get an answer
# before a person has to look at it.
HEALTH_ANSWER_GRACE = timedelta(hours=1)
WATCHED = text(
    "SELECT id, action FROM change_record WHERE state = 'verified' "
    "AND (health_state = 'watching' OR rollback_requested_at IS NOT NULL) "
    "ORDER BY updated_at, id"
)
WATCH_COLUMNS = (
    "SELECT id, action, target, parameters, dry_run_output, dry_run_digest, state, "
    "claimed_by_grant, health_state, window_ends_at, rollback_requested_at, applied_reference, "
    "rollback_requested_by, rollback_reason, now() >= window_ends_at AS window_over, "
    "now() >= window_ends_at + CAST(:grace AS interval) AS answer_overdue "
    "FROM change_record WHERE id = :id AND state = 'verified' "
    "AND (health_state = 'watching' OR rollback_requested_at IS NOT NULL) "
)
WATCH_PEEK = text(WATCH_COLUMNS)
WATCH_ROW = text(WATCH_COLUMNS + "FOR UPDATE SKIP LOCKED")
END_WATCH = text(
    "UPDATE change_record SET state = :state, health_state = :health "
    "WHERE id = :id AND claimed_by_grant = :grant AND state = 'verified'"
)
PASS_WATCH = text(
    "UPDATE change_record SET health_state = 'passed' "
    "WHERE id = :id AND state = 'verified' AND health_state = 'watching'"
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


@dataclass(frozen=True)
class _Rollback:
    record: Any
    grant_id: uuid.UUID
    grant: VerifiedGrant | None
    trigger: str
    reason: str
    settled: RunResult | None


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
        health_interval: float = 0.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._engine = engine
        self._verifier = verifier
        self._runner = Runner(registry, contexts)
        self._hook = hook
        self._health_interval = health_interval
        self._clock = clock
        self._halt_refused: set[uuid.UUID] = set()
        self._deferred: dict[uuid.UUID, str] = {}
        self._passed_over: set[uuid.UUID] = set()
        self._health_checked: dict[uuid.UUID, float] = {}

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
                skipped = set(self._passed_over)
                if halted:
                    skipped |= self._halt_refused
                skip = [str(seen) for seen in skipped]
                grant_id = connection.execute(PICK_ISSUED, {"skip": skip}).scalar_one_or_none()
                if not halted:
                    self._halt_refused.clear()
                if grant_id is None:
                    self._passed_over.clear()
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
                    # Serializes claims of one action class; the checks below read after it.
                    connection.execute(ACTION_LOCK, {"key": f"executor-claim:{record.action}"})
                    self._check_still_approved(connection, record)
                except GrantRejected as rejected:
                    return self._reject(connection, grant_id, record.id, rejected)

                deferral = self._deferral(connection, record)
                if deferral is not None:
                    return self._defer(connection, grant_id, record.id, deferral)
                self._deferred.pop(grant_id, None)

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

    @staticmethod
    def _check_still_approved(connection: Connection, record: Any) -> None:
        """Refuse a grant whose approval was overtaken after it was issued. Both are final."""
        proposal = connection.execute(PROPOSAL, {"id": record.id}).one_or_none()
        if proposal is not None and proposal.state != "ready":
            raise GrantRejected(f"the proposal is {proposal.state}")
        if record.finding_id is None:
            return
        current = connection.execute(REVISIONS, {"id": record.finding_id}).one_or_none()
        if current is None:
            raise GrantRejected("the finding no longer exists")
        if (current.finding_revision, current.advisory_revision) != (
            record.advisory_revision,
            record.advisory_revision,
        ):
            raise GrantRejected("the finding or advisory was revised since the dry run")

    def _deferral(self, connection: Connection, record: Any) -> tuple[str, str] | None:
        autonomy = connection.execute(AUTONOMY, {"action": record.action}).first()
        if autonomy is None or autonomy.level < ONE_CLICK:
            return ("recommend_only", f"{record.action} is at autonomy level 0")
        frozen = connection.execute(
            ACTIVE_WINDOW, {"kind": "freeze", "action": record.action}
        ).first()
        if frozen is not None:
            return ("frozen", f"a change freeze is in force: {frozen.reason}")
        if autonomy.requires_window:
            open_window = connection.execute(
                ACTIVE_WINDOW, {"kind": "maintenance", "action": record.action}
            ).first()
            if open_window is None:
                return ("outside_window", f"{record.action} runs only in a maintenance window")
        limit = autonomy.max_concurrent
        if limit is not None:
            busy = connection.execute(
                IN_FLIGHT, {"action": record.action, "id": record.id}
            ).scalar_one()
            if busy >= limit:
                return (
                    "concurrency",
                    f"{record.action} already has {busy} change(s) in flight; "
                    f"the limit is {limit}",
                )
        rollout = connection.execute(PROPOSAL, {"id": record.id}).one_or_none()
        if rollout is not None and rollout.rollout_stage == "fleet":
            canaries = connection.execute(CANARIES, {"group": rollout.rollout_group}).all()
            settled = all(
                c.state == "verified" and c.health_state in ("none", "passed") for c in canaries
            )
            if not canaries or not settled:
                return (
                    "canary_pending",
                    "the canary changes in this rollout are not verified and healthy",
                )
        return None

    def _defer(
        self,
        connection: Connection,
        grant_id: uuid.UUID,
        record_id: uuid.UUID,
        deferral: tuple[str, str],
    ) -> Outcome:
        code, reason = deferral
        self._passed_over.add(grant_id)
        if self._deferred.get(grant_id) != code:
            self._deferred[grant_id] = code
            audit.record(
                connection,
                actor=ACTOR,
                action="GRANT_DEFERRED",
                subject=f"change_record:{record_id}",
                detail={"grant_id": str(grant_id), "code": code, "reason": reason},
            )
        return Outcome(grant_id, record_id, "deferred", reason=reason)

    def watch(self) -> list[Outcome]:
        with self._engine.connect() as connection, connection.begin():
            watched = {row.id: row.action for row in connection.execute(WATCHED)}
        for gone in set(self._health_checked) - set(watched):
            del self._health_checked[gone]
        outcomes = []
        for record_id, action in watched.items():
            outcome = self._watch_one(record_id, action)
            if outcome is not None:
                outcomes.append(outcome)
        return outcomes

    def _health_due(self, record_id: uuid.UUID, action: str) -> bool:
        last = self._health_checked.get(record_id)
        interval = max(
            self._health_interval, self._runner.health_interval(action).total_seconds()
        )
        return last is None or self._clock() - last >= interval

    def _check_health(self, record_id: uuid.UUID) -> bool | None:
        with self._engine.connect() as connection, connection.begin():
            values = {"id": record_id, "grace": HEALTH_ANSWER_GRACE}
            record = connection.execute(WATCH_PEEK, values).one_or_none()
            if record is None or record.rollback_requested_at is not None:
                return None
            row = connection.execute(GRANT_ROW, {"id": record.claimed_by_grant}).one()
            if row.rollback_started_at is not None:
                return None
        self._health_checked[record_id] = self._clock()
        try:
            grant = self._authenticated(row, record)
        except GrantRejected:
            return False
        healthy = self._runner.check_health(grant, record.dry_run_output)
        if healthy is None:
            log.warning("executor.health_unknown", change_record_id=str(record_id))
        return healthy

    def _authenticated(self, row: Any, record: Any) -> VerifiedGrant:
        payload, signature = _decode(row)
        grant = self._verifier.authenticate(payload, signature)
        _check_binding(grant, row, record)
        return grant

    def _watch_one(self, record_id: uuid.UUID, action: str) -> Outcome | None:
        # A check may wait for a node, so it runs before the record is locked: an
        # approver can request a rollback meanwhile, and that request wins below.
        due = self._health_due(record_id, action)
        healthy = self._check_health(record_id) if due else None
        with self._engine.connect() as connection:
            with connection.begin():
                decided = self._watch_decision(connection, record_id, due, healthy)
            if not isinstance(decided, _Rollback):
                return decided
            grant_id = decided.grant_id
            try:
                result = decided.settled or self._runner.roll_back(
                    decided.grant,
                    decided.record.dry_run_output,
                    decided.reason,
                    applied=decided.record.applied_reference,
                )
                self._hook("rollback_before_finalize", grant_id)
                with connection.begin():
                    connection.execute(CLEAR_ROLLBACK, {"id": grant_id})
                    return self._end_watch(
                        connection, decided.record, grant_id, decided.trigger, result
                    )
            finally:
                self._unlock(connection, grant_id)

    def _watch_decision(
        self, connection: Connection, record_id: uuid.UUID, due: bool, healthy: bool | None
    ) -> Outcome | _Rollback | None:
        """Decide in one transaction; commit the rollback mark before the forge is called.

        The executor egress proxy reads that mark, and this session's lock on the grant, from
        its own connection. The lock also keeps a second executor off the same rollback.
        """
        values = {"id": record_id, "grace": HEALTH_ANSWER_GRACE}
        record = connection.execute(WATCH_ROW, values).one_or_none()
        if record is None:
            return None
        grant_id = record.claimed_by_grant
        requested = record.rollback_requested_at is not None
        row = connection.execute(GRANT_ROW, {"id": grant_id}).one()
        rolling_back = requested or row.rollback_started_at is not None
        if not rolling_back and healthy is None and not (due and record.answer_overdue):
            return None
        grant, settled = None, None
        try:
            grant = self._authenticated(row, record)
        except GrantRejected as rejected:
            settled = RunResult(RunStatus.NEEDS_HUMAN, record.action, (), None, rejected.reason)
        if settled is None and not rolling_back:
            if healthy:
                if not record.window_over:
                    return None
                return self._pass_watch(connection, record, grant_id)
            if healthy is None:
                # Silence is no reason to undo a containment, nor to call it healthy.
                unanswered = "the window ended and no health check got an answer"
                settled = RunResult(RunStatus.NEEDS_HUMAN, record.action, (), None, unanswered)
        if not self._lock(connection, grant_id):
            return None
        if settled is None:
            try:
                connection.execute(MARK_ROLLBACK, {"id": grant_id})
            except BaseException:
                self._unlock(connection, grant_id)
                raise
        trigger = "human" if requested else "health"
        reason = (
            "a person requested a rollback"
            if requested
            else "the health check failed within the window"
        )
        return _Rollback(record, grant_id, grant, trigger, reason, settled)

    def _pass_watch(self, connection: Connection, record: Any, grant_id: uuid.UUID) -> Outcome:
        if connection.execute(PASS_WATCH, {"id": record.id}).rowcount != 1:
            raise FinalizationLost(f"change_record {record.id} is no longer watched")
        audit.record(
            connection,
            actor=ACTOR,
            action="CHANGE_HEALTH_PASSED",
            subject=f"change_record:{record.id}",
            detail={"grant_id": str(grant_id), "action": record.action},
        )
        self._hook("watch_before_commit", grant_id)
        return Outcome(grant_id, record.id, "health_passed", "verified")

    def _end_watch(
        self,
        connection: Connection,
        record: Any,
        grant_id: uuid.UUID,
        trigger: str,
        result: RunResult,
    ) -> Outcome:
        record_state = RECORD_STATE[result.status]
        if trigger == "health":
            health = "failed"
        elif record.health_state == "watching":
            health = "cancelled"
        else:
            health = record.health_state
        moved = connection.execute(
            END_WATCH,
            {"state": record_state, "health": health, "id": record.id, "grant": grant_id},
        ).rowcount
        if moved != 1:
            raise FinalizationLost(f"change_record {record.id} is no longer verified")
        audit.record(
            connection,
            actor=ACTOR,
            action="CHANGE_ROLLED_BACK" if record_state == "rolled_back" else "CHANGE_NEEDS_HUMAN",
            subject=f"change_record:{record.id}",
            detail={
                "grant_id": str(grant_id),
                "action": result.action,
                "trigger": trigger,
                "requested_by": record.rollback_requested_by,
                "result": result.status.value,
                "record_state": record_state,
                "health_state": health,
                "steps": list(result.steps),
                "credentials": list(result.credentials),
                "reason": result.reason,
            },
        )
        self._hook("watch_before_commit", grant_id)
        log.warning(
            "executor.rolled_back",
            grant_id=str(grant_id),
            change_record_id=str(record.id),
            trigger=trigger,
            state=record_state,
        )
        return Outcome(grant_id, record.id, result.status.value, record_state, result.reason)

    def _reject(
        self,
        connection: Connection,
        grant_id: uuid.UUID,
        record_id: uuid.UUID,
        rejected: GrantRejected,
    ) -> Outcome:
        self._deferred.pop(grant_id, None)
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
        window = result.health_window if record_state == "verified" else None
        reference = result.reference if record_state == "verified" else None
        moved = connection.execute(
            FINALIZE_RECORD,
            {
                "state": record_state,
                "id": record_id,
                "grant": grant_id,
                "window": window,
                "reference": json.dumps(reference) if reference is not None else None,
            },
        ).rowcount
        if moved != 1:
            raise FinalizationLost(f"change_record {record_id} is not applying under {grant_id}")
        self._move_grant(connection, grant_id, "applying", "consumed", result.status.value)
        detail = {
            "grant_id": str(grant_id),
            "action": result.action,
            "result": result.status.value,
            "record_state": record_state,
            "steps": list(result.steps),
            "credentials": list(result.credentials),
            "reason": result.reason,
            "reference": reference,
            "health_window_seconds": window.total_seconds() if window is not None else None,
        }
        if result.observation is not None:
            detail["observation"] = result.observation
        audit.record(
            connection,
            actor=ACTOR,
            action=audit_action,
            subject=f"change_record:{record_id}",
            detail=detail,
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
