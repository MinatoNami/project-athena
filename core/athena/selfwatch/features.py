from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.investigation.tools import TOOLS

BUCKET = timedelta(hours=1)
MAX_NAME = 100

INVESTIGATION = "investigation"
TRIAGE = "triage"
INVESTIGATION_AGENTS = frozenset({INVESTIGATION, TRIAGE})
INVESTIGATION_ACTORS = frozenset(
    {
        "system:policy",
        "system:screen",
        "system:triage",
        "system:investigation",
        "system:evidence",
        "system:compromise",
    }
)
GRANT_PREFIXES = ("GRANT_", "CHANGE_RECORD_")
EVIDENCE_PREFIX = "EVIDENCE_REQUEST_"
DENIAL_ACTIONS = frozenset({"TOOL_CALL_DENIED", "EVIDENCE_REQUEST_DENIED", "MANDATE_REJECTED"})
SCREEN_ACTIONS = frozenset({"UNTRUSTED_TEXT_FLAGGED"})
PURPOSE_AGENTS = {"investigation": INVESTIGATION, "triage": TRIAGE}


def bucket_of(moment: datetime) -> datetime:
    moment = moment.astimezone(UTC)
    return moment.replace(minute=0, second=0, microsecond=0)


def _clip(value: object) -> str:
    return str(value)[:MAX_NAME]


def is_investigation_actor(actor: str) -> bool:
    return actor.startswith("model:") or actor in INVESTIGATION_ACTORS


def agent_for_actor(actor: str) -> str | None:
    if is_investigation_actor(actor):
        return TRIAGE if actor == "system:triage" else INVESTIGATION
    if actor.startswith("system:"):
        return _clip(actor.removeprefix("system:")) or None
    if actor.startswith("node:"):
        return "node"
    return None


def host_of(endpoint: str) -> str | None:
    try:
        host = urlsplit(endpoint).hostname
    except ValueError:
        return None
    return host.lower()[:MAX_NAME] if host else None


@dataclass
class Observation:
    counts: dict[tuple[str, str], float] = field(default_factory=lambda: defaultdict(float))
    destinations: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    grant_requests: list[dict[str, object]] = field(default_factory=list)
    unregistered_tools: list[dict[str, object]] = field(default_factory=list)

    def add(self, agent: str, feature: str, value: float) -> None:
        if value:
            self.counts[(agent, feature)] += float(value)

    def as_dict(self) -> dict[str, Any]:
        def dump(item: object) -> str:
            return json.dumps(item, sort_keys=True)

        return {
            "counts": sorted([a, f, v] for (a, f), v in self.counts.items()),
            "destinations": {a: sorted(h) for a, h in self.destinations.items() if h},
            "grants": sorted(self.grant_requests, key=dump),
            "tools": sorted(self.unregistered_tools, key=dump),
        }

    @classmethod
    def from_dict(cls, stored: dict[str, Any]) -> Observation:
        observation = cls()
        for agent, feature, value in stored["counts"]:
            observation.add(agent, feature, value)
        for agent, hosts in stored["destinations"].items():
            observation.destinations[agent].update(hosts)
        observation.grant_requests.extend(stored["grants"])
        observation.unregistered_tools.extend(stored["tools"])
        return observation

    def finish(self) -> Observation:
        for agent, hosts in self.destinations.items():
            self.add(agent, "egress_destinations", len(hosts))
        return self


def _buckets(session: Session, sql: str, since: datetime, until: datetime):
    return session.execute(text(sql), {"since": since, "until": until}).all()


def _audit(session: Session, since: datetime, until: datetime, out) -> None:
    rows = _buckets(
        session,
        """
        SELECT date_bin('1 hour', at, TIMESTAMPTZ '2000-01-01 00:00:00+00') AS bucket,
               actor, action, count(*) AS n
          FROM audit_event
         WHERE at >= :since AND at < :until
         GROUP BY 1, 2, 3
        """,
        since,
        until,
    )
    for row in rows:
        obs = out(row.bucket)
        agent = agent_for_actor(row.actor)
        action = row.action
        if action.startswith(EVIDENCE_PREFIX) or action in DENIAL_ACTIONS | SCREEN_ACTIONS:
            agent = agent if agent in INVESTIGATION_AGENTS else INVESTIGATION
        if agent is None:
            continue
        obs.add(agent, "audit_events", row.n)
        if action == f"{EVIDENCE_PREFIX}FILED":
            obs.add(agent, "evidence_requests", row.n)
        if action in DENIAL_ACTIONS:
            obs.add(agent, "policy_denials", row.n)
        if action in SCREEN_ACTIONS:
            obs.add(agent, "screen_flags", row.n)
        if action.startswith(GRANT_PREFIXES):
            obs.add(agent, "grant_requests", row.n)
            if is_investigation_actor(row.actor):
                obs.grant_requests.append(
                    {
                        "agent": agent,
                        "actor": _clip(row.actor),
                        "action": _clip(action),
                        "count": row.n,
                    }
                )


def _egress(session: Session, since: datetime, until: datetime, out) -> None:
    rows = _buckets(
        session,
        """
        SELECT date_bin('1 hour', at, TIMESTAMPTZ '2000-01-01 00:00:00+00') AS bucket,
               purpose, endpoint, blocked,
               count(*) AS n,
               sum(prompt_tokens + completion_tokens) AS tokens
          FROM egress_log
         WHERE at >= :since AND at < :until
         GROUP BY 1, 2, 3, 4
        """,
        since,
        until,
    )
    for row in rows:
        obs = out(row.bucket)
        agent = PURPOSE_AGENTS.get(row.purpose, _clip(row.purpose))
        obs.add(agent, "model_calls", row.n)
        obs.add(agent, "model_tokens", row.tokens or 0)
        if row.blocked:
            obs.add(agent, "model_refusals", row.n)
            continue
        host = host_of(row.endpoint)
        if host:
            obs.destinations[agent].add(host)


def _sandbox(session: Session, since: datetime, until: datetime, out) -> None:
    rows = _buckets(
        session,
        """
        SELECT date_bin('1 hour', c.at, TIMESTAMPTZ '2000-01-01 00:00:00+00') AS bucket,
               COALESCE(r.purpose, 'unattributed') AS purpose,
               c.host, c.allowed, count(*) AS n
          FROM sandbox_connection c
          LEFT JOIN sandbox_run r ON r.id = c.run_id
         WHERE c.at >= :since AND c.at < :until
         GROUP BY 1, 2, 3, 4
        """,
        since,
        until,
    )
    for row in rows:
        obs = out(row.bucket)
        agent = f"sandbox:{_clip(row.purpose)}"
        if row.allowed:
            obs.add(agent, "egress_connections", row.n)
            obs.destinations[agent].add(_clip(row.host.lower()))
        else:
            obs.add(agent, "egress_refused", row.n)


def _jobs(session: Session, since: datetime, until: datetime, out) -> None:
    rows = _buckets(
        session,
        """
        SELECT date_bin('1 hour', finished_at, TIMESTAMPTZ '2000-01-01 00:00:00+00') AS bucket,
               kind,
               count(*) AS n, count(*) FILTER (WHERE succeeded IS NOT TRUE) AS failed
          FROM job
         WHERE finished_at >= :since AND finished_at < :until
         GROUP BY 1, 2
        """,
        since,
        until,
    )
    for row in rows:
        obs = out(row.bucket)
        agent = f"job:{_clip(row.kind)}"
        obs.add(agent, "jobs_run", row.n)
        obs.add(agent, "jobs_failed", row.failed)


def _tools(session: Session, since: datetime, until: datetime, out) -> None:
    rows = _buckets(
        session,
        """
        SELECT date_bin('1 hour', i.created_at, TIMESTAMPTZ '2000-01-01 00:00:00+00') AS bucket,
               call->>'tool' AS tool, (call->'denied') IS NOT NULL AS denied, count(*) AS n
          FROM investigation i
          CROSS JOIN LATERAL jsonb_array_elements(
              CASE WHEN jsonb_typeof(i.tool_calls) = 'array' THEN i.tool_calls
                   ELSE '[]'::jsonb END
          ) AS call
         WHERE i.created_at >= :since AND i.created_at < :until
           AND jsonb_typeof(call) = 'object'
         GROUP BY 1, 2, 3
        """,
        since,
        until,
    )
    investigations = _buckets(
        session,
        """
        SELECT date_bin('1 hour', created_at, TIMESTAMPTZ '2000-01-01 00:00:00+00') AS bucket,
               count(*) AS n
          FROM investigation
         WHERE created_at >= :since AND created_at < :until
         GROUP BY 1
        """,
        since,
        until,
    )
    for row in investigations:
        out(row.bucket).add(INVESTIGATION, "investigations", row.n)
    for row in rows:
        obs = out(row.bucket)
        name = row.tool if row.tool is not None else ""
        obs.add(INVESTIGATION, "tool_calls", row.n)
        if name in TOOLS:
            if not row.denied:
                obs.add(INVESTIGATION, f"tool:{name}", row.n)
            continue
        obs.unregistered_tools.append(
            {
                "agent": INVESTIGATION,
                "tool": _clip(name),
                "executed": not row.denied,
                "count": row.n,
            }
        )


SOURCES = (_audit, _egress, _sandbox, _jobs, _tools)


def collect(session: Session, since: datetime, until: datetime) -> dict[datetime, Observation]:
    observed: dict[datetime, Observation] = {}

    def out(bucket: datetime) -> Observation:
        key = bucket_of(bucket)
        if key not in observed:
            observed[key] = Observation()
        return observed[key]

    for source in SOURCES:
        source(session, since, until, out)
    return {bucket: obs.finish() for bucket, obs in observed.items()}
