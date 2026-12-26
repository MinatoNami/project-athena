from __future__ import annotations

import functools
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import structlog
from sqlalchemy.orm import Session

from athena.queue.queue import holds_claim

log = structlog.get_logger(__name__)


class ClaimLost(Exception):
    """Another worker has claimed the job, so this one must not record anything more."""


@dataclass(frozen=True)
class Claim:
    """The claim a handler runs under. Without a generation the handler was called directly."""

    job_id: int | str | None = None
    generation: int | None = None

    @classmethod
    def of(cls, payload: dict[str, Any]) -> Claim:
        return cls(payload.get("job_id"), payload.get("claim_generation"))

    def lock(self, session: Session) -> None:
        """Call first in every transaction that records something: holds the claim until commit."""
        if self.generation is None:
            return
        if not holds_claim(session, job_id=self.job_id, generation=self.generation):
            raise ClaimLost(f"job {self.job_id} is no longer held by claim {self.generation}")


UNCLAIMED = Claim()


def stop_when_claim_lost(
    fn: Callable[[dict[str, Any]], dict[str, Any]],
) -> Callable[[dict[str, Any]], dict[str, Any]]:
    @functools.wraps(fn)
    def run(payload: dict[str, Any]) -> dict[str, Any]:
        try:
            return fn(payload)
        except ClaimLost as exc:
            log.warning("job.claim_lost", handler=fn.__name__, reason=str(exc))
            return {"status": "cancelled", "reason": "another worker claimed this scan"}

    return run
