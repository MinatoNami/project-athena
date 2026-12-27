from __future__ import annotations

import asyncio
import math
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import text

from athena.approvals.locks import executor_lock_parts
from athena.config import get_settings
from athena.db.base import use_engine
from athena.db.bounded import bounded_engine
from athena.scanners.egress import HTTPS_PORT, Destination, EgressPolicyError, split_host_port
from athena.scanners.egress_ledger import RunGrant
from athena.scanners.egress_proxy import EgressProxy

log = structlog.get_logger(__name__)

GRANT_LEASE = 30.0

ACTIVE_GRANT = text(
    "SELECT parameters FROM approval_grant WHERE id = :id AND (state = 'applying' "
    "OR (state = 'consumed' AND rollback_started_at IS NOT NULL AND EXISTS ("
    "SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND granted AND objsubid = 1 "
    "AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) "
    "AND classid::bigint = :high AND objid::bigint = :low)))"
)
OPEN_CONNECTION = text(
    "INSERT INTO executor_egress_connection "
    "(grant_id, method, host, port, address, allowed, reason, closed_at) "
    "VALUES (:grant_id, :method, :host, :port, :address, :allowed, :reason, :closed_at) "
    "RETURNING id"
)
CLOSE_CONNECTION = text(
    "UPDATE executor_egress_connection SET bytes_up = :up, bytes_down = :down, "
    "closed_at = now() WHERE id = :id"
)


def grant_destinations(parameters: Any) -> tuple[Destination, ...]:
    if not isinstance(parameters, Mapping):
        return ()
    entries = parameters.get("egress")
    if not isinstance(entries, list) or not all(isinstance(entry, str) for entry in entries):
        return ()
    destinations = []
    for entry in entries:
        try:
            host, port = split_host_port(entry, default_port=HTTPS_PORT)
        except EgressPolicyError:
            return ()
        destinations.append(Destination(host=host, port=port))
    return tuple(destinations)


class GrantEgressLedger:
    """Permit egress while a claim is applying, or while its executor runs a rollback.

    A rollback is live only while the executor that marked it still holds the grant's session
    lock, so a mark left behind by a crash opens nothing. The proxy re-reads this for every
    open connection, which ends the connection when the claim or rollback does. Neither has an
    end time of its own, hence the unbounded `seconds_left`; the proxy's lease cuts both when the
    ledger stops answering.
    """

    def active_grant(self, run_id: uuid.UUID) -> RunGrant | None:
        from athena.db.base import session_scope

        with session_scope() as session:
            high, low = executor_lock_parts(run_id)
            parameters = session.execute(
                ACTIVE_GRANT, {"id": run_id, "high": high, "low": low}
            ).scalar_one_or_none()
            found = parameters is not None
        if not found:
            return None
        # Expiry limits claiming a grant, not carrying it out: egress ends when the grant leaves
        # `applying` or its accepted rollback stops, which the proxy notices by asking again.
        # GRANT_LEASE bounds how long either may go unanswered.
        return RunGrant(
            run_id=run_id,
            destinations=grant_destinations(parameters),
            seconds_left=math.inf,
        )

    def connection_opened(
        self,
        *,
        run_id: uuid.UUID | None,
        method: str,
        host: str,
        port: int,
        address: str | None,
        allowed: bool,
        reason: str | None,
    ) -> int | None:
        from athena.db.base import session_scope

        with session_scope() as session:
            return session.execute(
                OPEN_CONNECTION,
                {
                    "grant_id": run_id,
                    "method": method[:16],
                    "host": host[:255],
                    "port": port,
                    "address": address,
                    "allowed": allowed,
                    "reason": reason[:500] if reason else None,
                    "closed_at": None if allowed else datetime.now(UTC),
                },
            ).scalar_one()

    def connection_closed(self, connection_id: int, *, bytes_up: int, bytes_down: int) -> None:
        from athena.db.base import session_scope

        with session_scope() as session:
            session.execute(
                CLOSE_CONNECTION, {"up": bytes_up, "down": bytes_down, "id": connection_id}
            )


def executor_egress_proxy(*, grant_lease: float = GRANT_LEASE, **kwargs: Any) -> EgressProxy:
    return EgressProxy(GrantEgressLedger(), grant_lease=grant_lease, **kwargs)


async def serve() -> None:
    settings = get_settings()
    use_engine(bounded_engine(settings.database_url))
    proxy = executor_egress_proxy()
    server = await proxy.start(
        settings.executor_egress_bind_host, settings.executor_egress_bind_port
    )
    log.info(
        "executor_egress.listening",
        host=settings.executor_egress_bind_host,
        port=settings.executor_egress_bind_port,
    )
    async with server:
        await server.serve_forever()


def run() -> None:
    asyncio.run(serve())
