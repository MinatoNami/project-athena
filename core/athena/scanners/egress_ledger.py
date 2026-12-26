from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from sqlalchemy import func, select, update

from athena.scanners.egress import Destination, EgressAllowlist

EXPIRY_GRACE = timedelta(seconds=60)


@dataclass(frozen=True)
class RunGrant:
    run_id: uuid.UUID
    destinations: tuple[Destination, ...]
    seconds_left: float

    def permits(self, host: str, port: int) -> Destination | None:
        for destination in self.destinations:
            if destination.host == host and destination.port == port:
                return destination
        return None


class EgressLedger(Protocol):
    def open_run(self, allowlist: EgressAllowlist, *, image: str, timeout: int) -> uuid.UUID: ...

    def close_run(self, run_id: uuid.UUID, *, exit_code: int | None, outcome: str) -> None: ...

    def active_grant(self, run_id: uuid.UUID) -> RunGrant | None: ...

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
    ) -> int | None: ...

    def connection_closed(self, connection_id: int, *, bytes_up: int, bytes_down: int) -> None: ...


class DatabaseLedger:
    def open_run(self, allowlist: EgressAllowlist, *, image: str, timeout: int) -> uuid.UUID:
        from athena.db.base import session_scope
        from athena.db.models import SandboxRun

        run_id = uuid.uuid4()
        with session_scope() as session:
            session.add(
                SandboxRun(
                    id=run_id,
                    purpose=allowlist.purpose[:64],
                    subject=allowlist.subject,
                    image=image,
                    destinations=[d.as_record() for d in allowlist.destinations],
                    expires_at=datetime.now(UTC) + timedelta(seconds=timeout) + EXPIRY_GRACE,
                )
            )
        return run_id

    def close_run(self, run_id: uuid.UUID, *, exit_code: int | None, outcome: str) -> None:
        from athena.db.base import session_scope
        from athena.db.models import SandboxRun

        with session_scope() as session:
            session.execute(
                update(SandboxRun)
                .where(SandboxRun.id == run_id, SandboxRun.finished_at.is_(None))
                .values(finished_at=func.now(), exit_code=exit_code, outcome=outcome[:16])
            )

    def active_grant(self, run_id: uuid.UUID) -> RunGrant | None:
        from athena.db.base import session_scope
        from athena.db.models import SandboxRun

        with session_scope() as session:
            row = session.execute(
                select(
                    SandboxRun.destinations,
                    func.extract("epoch", SandboxRun.expires_at - func.now()),
                ).where(
                    SandboxRun.id == run_id,
                    SandboxRun.finished_at.is_(None),
                    SandboxRun.expires_at > func.now(),
                )
            ).one_or_none()
        if row is None:
            return None
        destinations, seconds_left = row
        return RunGrant(
            run_id=run_id,
            destinations=tuple(Destination.from_record(d) for d in destinations),
            seconds_left=float(seconds_left),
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
        from athena.db.models import SandboxConnection

        with session_scope() as session:
            connection = SandboxConnection(
                run_id=run_id,
                method=method[:16],
                host=host[:255],
                port=port,
                address=address,
                allowed=allowed,
                reason=reason[:500] if reason else None,
                closed_at=None if allowed else datetime.now(UTC),
            )
            session.add(connection)
            session.flush()
            return connection.id

    def connection_closed(self, connection_id: int, *, bytes_up: int, bytes_down: int) -> None:
        from athena.db.base import session_scope
        from athena.db.models import SandboxConnection

        with session_scope() as session:
            session.execute(
                update(SandboxConnection)
                .where(SandboxConnection.id == connection_id)
                .values(bytes_up=bytes_up, bytes_down=bytes_down, closed_at=func.now())
            )
