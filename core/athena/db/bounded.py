"""A database engine that gives up on a stalled server instead of waiting for it."""

from __future__ import annotations

from typing import Any

import psycopg
from sqlalchemy import Engine, create_engine, event

POOL_SIZE = 8
POOL_TIMEOUT = 2.0
CONNECT_TIMEOUT = 3
STATEMENT_TIMEOUT = 3.0
IO_TIMEOUT = 4.0


class BoundedConnection(psycopg.Connection[Any]):
    """Closes itself when one round trip takes longer than `io_timeout`.

    `statement_timeout` needs a server that is running and reachable. This deadline needs neither.
    """

    io_timeout = IO_TIMEOUT

    def wait(self, gen: Any, *args: Any, **kwargs: Any) -> Any:
        kwargs["timeout"] = self.io_timeout
        try:
            return super().wait(gen, *args, **kwargs)
        except psycopg.errors._WaitTimeout as exc:
            self.close()
            raise psycopg.OperationalError("the database did not answer in time") from exc


def bounded_engine(url: str) -> Engine:
    engine = create_engine(
        url,
        pool_pre_ping=True,
        pool_size=POOL_SIZE,
        max_overflow=POOL_SIZE,
        pool_timeout=POOL_TIMEOUT,
        connect_args={
            "connect_timeout": CONNECT_TIMEOUT,
            "options": f"-c statement_timeout={int(STATEMENT_TIMEOUT * 1000)}",
        },
        future=True,
    )

    @event.listens_for(engine, "do_connect")
    def connect(_dialect: Any, _record: Any, args: Any, kwargs: Any) -> BoundedConnection:
        return BoundedConnection.connect(*args, **kwargs)

    return engine
