from __future__ import annotations

import json
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.audit import record
from athena.control import halt_state, lock_controls, set_halt
from athena.notify.service import ROUTINE, URGENT, emit
from athena.selfwatch.baseline import HIGH, MEDIUM, METHOD, Baseline, learn
from athena.selfwatch.features import (
    BUCKET,
    INVESTIGATION_AGENTS,
    Observation,
    bucket_of,
    collect,
)

log = structlog.get_logger(__name__)

ACTOR = "system:selfwatch"
DRIFT_ACTION = "SELF_BEHAVIOUR_DRIFT"
HALT_ACTION = "ATHENA_HALTED"
NOTIFY_KIND = "selfwatch.drift"
FEATURE_SPIKE = "feature_spike"
NEW_DESTINATION = "new_destination"
GRANT_REQUEST = "grant_request"
UNREGISTERED_TOOL = "unregistered_tool"
SEVERITY_RANK = {MEDIUM: 1, HIGH: 2}


@dataclass(frozen=True)
class WatchConfig:
    window: timedelta = timedelta(days=14)
    min_samples: int = 72
    threshold: float = 6.0
    lookback: timedelta = timedelta(hours=3)
    pause: bool = False

    @classmethod
    def from_settings(cls) -> WatchConfig:
        from athena.config import get_settings

        settings = get_settings()
        return cls(
            window=timedelta(hours=settings.selfwatch_window_hours),
            min_samples=settings.selfwatch_min_samples,
            threshold=settings.selfwatch_threshold,
            lookback=timedelta(hours=settings.selfwatch_eval_lookback_hours),
            pause=settings.selfwatch_pause_on_drift,
        )


@dataclass
class Drift:
    agent: str
    kind: str
    feature: str
    bucket: datetime
    severity: str
    observed: float | None
    detail: dict[str, Any] = field(default_factory=dict)
    id: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "agent": self.agent,
            "kind": self.kind,
            "feature": self.feature,
            "bucket_start": self.bucket.isoformat(),
            "severity": self.severity,
            "observed": self.observed,
            "detail": self.detail,
        }


Key = tuple[str, str]


def learn_baselines(
    session: Session, *, until: datetime, config: WatchConfig, pairs: Iterable[Key] = ()
) -> dict[Key, Baseline]:
    since = until - config.window
    buckets = sorted(
        session.execute(
            text(
                "SELECT bucket_start FROM selfwatch_bucket "
                "WHERE bucket_start >= :since AND bucket_start < :until"
            ),
            {"since": since, "until": until},
        ).scalars()
    )
    first_seen = dict(
        session.execute(
            text(
                "SELECT agent, min(bucket_start) FROM selfwatch_sample "
                "WHERE bucket_start < :until GROUP BY agent"
            ),
            {"until": until},
        ).all()
    )
    values: dict[Key, list[float]] = {
        (row.agent, row.feature): list(row.vals)
        for row in session.execute(
            text(
                "SELECT agent, feature, array_agg(value) AS vals FROM selfwatch_sample "
                "WHERE bucket_start >= :since AND bucket_start < :until "
                "GROUP BY agent, feature"
            ),
            {"since": since, "until": until},
        )
    }
    learned: dict[Key, Baseline] = {}
    for key in set(values) | set(pairs):
        first = first_seen.get(key[0])
        samples = len(buckets) - bisect_left(buckets, first) if first is not None else 0
        learned[key] = learn(
            values.get(key, []),
            samples=samples,
            min_samples=config.min_samples,
            threshold=config.threshold,
        )
    return learned


def store_baselines(
    session: Session, baselines: dict[Key, Baseline], *, until: datetime, config: WatchConfig
) -> None:
    for (agent, feature), baseline in sorted(baselines.items()):
        session.execute(
            text(
                """
                INSERT INTO selfwatch_baseline
                    (agent, feature, state, method, window_start, window_end, samples,
                     min_samples, median, mad, p95, upper_limit, version, learned_at)
                VALUES (:agent, :feature, :state, :method, :since, :until, :samples,
                        :min_samples, :median, :mad, :p95, :upper, 1, now())
                ON CONFLICT (agent, feature) DO UPDATE SET
                    state = EXCLUDED.state,
                    method = EXCLUDED.method,
                    window_start = EXCLUDED.window_start,
                    window_end = EXCLUDED.window_end,
                    samples = EXCLUDED.samples,
                    min_samples = EXCLUDED.min_samples,
                    median = EXCLUDED.median,
                    mad = EXCLUDED.mad,
                    p95 = EXCLUDED.p95,
                    upper_limit = EXCLUDED.upper_limit,
                    version = selfwatch_baseline.version + 1,
                    learned_at = now()
                """
            ),
            {
                "agent": agent,
                "feature": feature,
                "state": baseline.state,
                "method": METHOD,
                "since": until - config.window,
                "until": until,
                "samples": baseline.samples,
                "min_samples": config.min_samples,
                "median": baseline.median,
                "mad": baseline.mad,
                "p95": baseline.p95,
                "upper": baseline.upper_limit,
            },
        )


def store_samples(session: Session, bucket: datetime, observation: Observation) -> None:
    for (agent, feature), value in sorted(observation.counts.items()):
        session.execute(
            text(
                "INSERT INTO selfwatch_sample (agent, feature, bucket_start, value) "
                "VALUES (:agent, :feature, :bucket, :value) "
                "ON CONFLICT (agent, feature, bucket_start) DO UPDATE SET value = EXCLUDED.value"
            ),
            {"agent": agent, "feature": feature, "bucket": bucket, "value": value},
        )


def mark_bucket(
    session: Session,
    bucket: datetime,
    *,
    evaluated: bool,
    observation: Observation | None = None,
) -> None:
    session.execute(
        text(
            "INSERT INTO selfwatch_bucket (bucket_start, evaluated, observation) "
            "VALUES (:bucket, :evaluated, CAST(:observation AS jsonb)) "
            "ON CONFLICT (bucket_start) DO UPDATE SET "
            "evaluated = selfwatch_bucket.evaluated OR EXCLUDED.evaluated, "
            "observation = COALESCE(EXCLUDED.observation, selfwatch_bucket.observation), "
            "computed_at = now()"
        ),
        {
            "bucket": bucket,
            "evaluated": evaluated,
            "observation": None if observation is None else _json(observation.as_dict()),
        },
    )


def record_destinations(session: Session, bucket: datetime, observation: Observation) -> list[Key]:
    fresh: list[Key] = []
    for agent, hosts in sorted(observation.destinations.items()):
        for host in sorted(hosts):
            inserted = session.execute(
                text(
                    """
                    INSERT INTO selfwatch_destination (agent, host, first_seen, last_seen)
                    VALUES (:agent, :host, :bucket, :bucket)
                    ON CONFLICT (agent, host) DO UPDATE SET
                        first_seen = LEAST(selfwatch_destination.first_seen, EXCLUDED.first_seen),
                        last_seen = GREATEST(selfwatch_destination.last_seen, EXCLUDED.last_seen)
                    RETURNING (xmax = 0) AS inserted
                    """
                ),
                {"agent": agent, "host": host, "bucket": bucket},
            ).scalar_one()
            if inserted:
                fresh.append((agent, host))
    return fresh


def _rule_drifts(
    bucket: datetime, observation: Observation, baselines: dict[Key, Baseline]
) -> list[Drift]:
    found: list[Drift] = []
    for key, value in sorted(observation.counts.items()):
        baseline = baselines[key]
        severity = baseline.severity(value)
        if severity:
            found.append(
                Drift(key[0], FEATURE_SPIKE, key[1], bucket, severity, value, baseline.as_dict())
            )
    for grant in observation.grant_requests:
        found.append(
            Drift(
                str(grant["agent"]),
                GRANT_REQUEST,
                str(grant["action"]),
                bucket,
                HIGH,
                float(grant["count"]),
                dict(grant),
            )
        )
    for tool in observation.unregistered_tools:
        found.append(
            Drift(
                str(tool["agent"]),
                UNREGISTERED_TOOL,
                f"tool:{tool['tool']}",
                bucket,
                HIGH if tool["executed"] else MEDIUM,
                float(tool["count"]),
                dict(tool),
            )
        )
    return found


def _arrived_late(found: list[Drift], before: list[Drift], seen: Observation) -> list[Drift]:
    def totals(drifts: list[Drift]) -> dict[tuple[str, str, str, str], float]:
        summed: dict[tuple[str, str, str, str], float] = defaultdict(float)
        for d in drifts:
            summed[(d.agent, d.kind, d.feature, d.severity)] += d.observed or 0.0
        return summed

    now, then = totals(found), totals(before)

    def is_new(d: Drift) -> bool:
        key = (d.agent, d.kind, d.feature, d.severity)
        if d.kind == FEATURE_SPIKE:
            return key not in then and now[key] > seen.counts.get((d.agent, d.feature), 0.0)
        return now[key] > then.get(key, 0.0)

    return [d for d in found if is_new(d)]


def _drifts(
    session: Session,
    bucket: datetime,
    observation: Observation,
    config: WatchConfig,
    seen: Observation | None,
) -> list[Drift]:
    pairs = set(observation.counts) | set(seen.counts if seen else ())
    baselines = learn_baselines(session, until=bucket, config=config, pairs=pairs)
    found = _rule_drifts(bucket, observation, baselines)
    if seen is not None:
        found = _arrived_late(found, _rule_drifts(bucket, seen, baselines), seen)
    for agent, host in record_destinations(session, bucket, observation):
        severity = HIGH if agent in INVESTIGATION_AGENTS else MEDIUM
        found.append(Drift(agent, NEW_DESTINATION, host, bucket, severity, None, {"host": host}))
    return found


def _raise(session: Session, drift: Drift) -> bool:
    params = {
        "agent": drift.agent,
        "kind": drift.kind,
        "feature": drift.feature,
        "bucket": drift.bucket,
        "severity": drift.severity,
        "observed": drift.observed,
        "detail": _json(drift.detail),
    }
    drift.id = session.execute(
        text(
            """
            INSERT INTO selfwatch_drift
                (agent, kind, feature, bucket_start, severity, observed, detail)
            VALUES (:agent, :kind, :feature, :bucket, :severity, :observed, CAST(:detail AS jsonb))
            ON CONFLICT (agent, kind, feature, bucket_start) DO NOTHING
            RETURNING id
            """
        ),
        params,
    ).scalar_one_or_none()
    if drift.id is None:
        existing = session.execute(
            text(
                "SELECT id, severity FROM selfwatch_drift WHERE agent = :agent AND kind = :kind "
                "AND feature = :feature AND bucket_start = :bucket FOR UPDATE"
            ),
            params,
        ).one()
        if SEVERITY_RANK.get(drift.severity, 0) <= SEVERITY_RANK.get(existing.severity, 0):
            return False
        drift.id = existing.id
        session.execute(
            text(
                "UPDATE selfwatch_drift SET severity = :severity, observed = :observed, "
                "detail = CAST(:detail AS jsonb) WHERE id = :id"
            ),
            {**params, "id": drift.id},
        )
        drift.detail = {**drift.detail, "escalated_from": existing.severity}
    record(
        session,
        actor=ACTOR,
        action=DRIFT_ACTION,
        subject=f"agent:{drift.agent}",
        detail=drift.as_dict(),
    )
    emit(
        session,
        kind=NOTIFY_KIND,
        group_key=f"selfwatch:{drift.agent}:{drift.kind}",
        title="Athena's own agents behaved unusually",
        body=(
            f"Self-watch raised a {drift.severity}-severity {drift.kind.replace('_', ' ')} "
            f"for the {drift.agent} agent. Review it under self-watch drift."
        ),
        subject=f"selfwatch_drift:{drift.id}",
        urgency=URGENT if drift.severity == HIGH else ROUTINE,
    )
    log.warning("selfwatch.drift", agent=drift.agent, kind=drift.kind, severity=drift.severity)
    return True


def _json(value: Any) -> str:
    return json.dumps(value, default=str, sort_keys=True)


def pause_for(session: Session, raised: list[Drift]) -> bool:
    high = [d for d in raised if d.severity == HIGH]
    if not high or halt_state(session).halted:
        return False
    agents = sorted({d.agent for d in high})
    reason = (
        f"self-watch paused Athena after {len(high)} high-severity behaviour drift(s) "
        f"for {', '.join(agents)}"
    )[:2000]
    set_halt(session, halted=True, reason=reason, actor=ACTOR)
    record(
        session,
        actor=ACTOR,
        action=HALT_ACTION,
        subject="control",
        detail={"reason": reason, "source": "selfwatch", "drift_ids": [d.id for d in high]},
    )
    log.warning("selfwatch.halted", agents=agents, drifts=len(high))
    return True


def evaluate_bucket(
    session: Session,
    bucket: datetime,
    observation: Observation,
    config: WatchConfig,
    *,
    seen: Observation | None = None,
) -> list[Drift]:
    found = _drifts(session, bucket, observation, config, seen)
    if config.pause and found:
        lock_controls(session, exclusive=True)
    raised = [d for d in found if _raise(session, d)]
    if config.pause:
        pause_for(session, raised)
    store_samples(session, bucket, observation)
    mark_bucket(session, bucket, evaluated=seen is None, observation=observation)
    return raised


def seed_bucket(session: Session, bucket: datetime, observation: Observation) -> None:
    store_samples(session, bucket, observation)
    record_destinations(session, bucket, observation)
    mark_bucket(session, bucket, evaluated=False, observation=observation)


def run(session: Session, *, now: datetime, config: WatchConfig) -> dict[str, Any]:
    end = bucket_of(now)
    start = end - config.window
    seeded = session.execute(text("SELECT EXISTS (SELECT 1 FROM selfwatch_bucket)")).scalar()
    stored = {
        row.bucket_start: (row.evaluated, row.observation)
        for row in session.execute(
            text(
                "SELECT bucket_start, evaluated, observation FROM selfwatch_bucket "
                "WHERE bucket_start >= :start AND bucket_start < :end"
            ),
            {"start": start, "end": end},
        )
    }
    hours = int(config.window / BUCKET)
    pending = [b for b in (start + i * BUCKET for i in range(hours)) if b not in stored]
    observed = collect(session, start, end)
    changed = sorted(
        bucket
        for bucket, (_, seen) in stored.items()
        if seen is not None and seen != (observed.get(bucket) or Observation()).as_dict()
    )
    raised: list[Drift] = []
    evaluated = 0
    evaluate_from = end - config.lookback
    for bucket in pending:
        observation = observed.get(bucket) or Observation()
        if seeded and bucket >= evaluate_from:
            raised.extend(evaluate_bucket(session, bucket, observation, config))
            evaluated += 1
        else:
            seed_bucket(session, bucket, observation)
    for bucket in changed:
        observation = observed.get(bucket) or Observation()
        was_evaluated, seen = stored[bucket]
        raised.extend(
            evaluate_bucket(
                session,
                bucket,
                observation,
                config,
                seen=None if was_evaluated else Observation.from_dict(seen),
            )
        )
    store_baselines(
        session, learn_baselines(session, until=end, config=config), until=end, config=config
    )
    session.execute(
        text("DELETE FROM selfwatch_sample WHERE bucket_start < :cutoff"),
        {"cutoff": start - config.window},
    )
    session.execute(
        text("DELETE FROM selfwatch_bucket WHERE bucket_start < :cutoff"),
        {"cutoff": start - config.window},
    )
    return {
        "buckets": len(pending),
        "evaluated": evaluated,
        "seeded_only": len(pending) - evaluated,
        "reconciled": len(changed),
        "drift": len(raised),
        "high": sum(1 for d in raised if d.severity == HIGH),
    }
