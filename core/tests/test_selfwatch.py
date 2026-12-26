from __future__ import annotations

import secrets
import time
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text

from athena.audit import record
from athena.control import halt_state, set_halt
from athena.selfwatch.baseline import HIGH, LEARNING, MEDIUM, READY, learn
from athena.selfwatch.features import (
    BUCKET,
    Observation,
    agent_for_actor,
    bucket_of,
    collect,
    host_of,
)
from athena.selfwatch.service import (
    ACTOR,
    DRIFT_ACTION,
    FEATURE_SPIKE,
    GRANT_REQUEST,
    NEW_DESTINATION,
    NOTIFY_KIND,
    UNREGISTERED_TOOL,
    WatchConfig,
    evaluate_bucket,
    learn_baselines,
    mark_bucket,
    run,
    seed_bucket,
    store_samples,
)

CONFIG = WatchConfig(min_samples=24, threshold=6.0)
SELFWATCH_TABLES = (
    "selfwatch_bucket",
    "selfwatch_sample",
    "selfwatch_baseline",
    "selfwatch_destination",
    "selfwatch_drift",
)


def _epoch() -> datetime:
    return datetime(2090, 1, 1, tzinfo=UTC) + timedelta(hours=1000 * secrets.randbelow(50_000))


@pytest.fixture
def clean(session):
    def wipe():
        session.rollback()
        session.execute(text(f"TRUNCATE {', '.join(SELFWATCH_TABLES)}"))
        session.execute(text("DELETE FROM notification WHERE kind = :k"), {"k": NOTIFY_KIND})
        set_halt(session, halted=False, reason=None, actor="test")
        session.commit()

    wipe()
    yield
    wipe()


def _history(
    session, bucket: datetime, values: list[float], *, agent="investigation", feature="model_calls"
) -> None:
    for i, value in enumerate(reversed(values), start=1):
        start = bucket - i * BUCKET
        observation = Observation()
        observation.add(agent, feature, value)
        store_samples(session, start, observation)
        mark_bucket(session, start, evaluated=False)


def _drift_audits(session, drift_id: int) -> int:
    return session.execute(
        text(
            "SELECT count(*) FROM audit_event WHERE action = :a AND actor = :actor "
            "AND (detail->>'id')::bigint = :id"
        ),
        {"a": DRIFT_ACTION, "actor": ACTOR, "id": drift_id},
    ).scalar_one()


def _notified(session, drift_id: int) -> bool:
    from athena.db.models import Notification

    rows = session.execute(select(Notification).where(Notification.kind == NOTIFY_KIND)).scalars()
    return any(f"selfwatch_drift:{drift_id}" in (n.subjects or []) for n in rows)


def _merged(observed: dict) -> tuple[dict, dict, list, list]:
    counts: dict = defaultdict(float)
    hosts: dict = defaultdict(set)
    grants, tools = [], []
    for obs in observed.values():
        for key, value in obs.counts.items():
            counts[key] += value
        for agent, found in obs.destinations.items():
            hosts[agent] |= found
        grants += obs.grant_requests
        tools += obs.unregistered_tools
    return counts, hosts, grants, tools


def test_actors_map_to_agents_and_endpoints_to_hosts():
    assert agent_for_actor("model:qwen") == "investigation"
    assert agent_for_actor("system:policy") == "investigation"
    assert agent_for_actor("system:screen") == "investigation"
    assert agent_for_actor("system:triage") == "triage"
    assert agent_for_actor("system:worker") == "worker"
    assert agent_for_actor("node:abc") == "node"
    assert agent_for_actor(f"user:{uuid.uuid4()}") is None
    assert host_of("https://LLM.internal:8443/v1") == "llm.internal"
    assert host_of("not a url") is None


def test_too_little_history_is_learning_never_normal():
    baseline = learn([5.0, 6.0], samples=10, min_samples=72, threshold=6.0)
    assert baseline.state == LEARNING
    assert baseline.severity(10_000.0) is None
    empty = learn([], samples=0, min_samples=72, threshold=6.0)
    assert empty.state == LEARNING and empty.samples == 0


def test_baselines_fill_quiet_hours_with_zero_and_flag_spikes():
    baseline = learn([1.0] * 10, samples=100, min_samples=72, threshold=6.0)
    assert baseline.state == READY
    assert baseline.median == 0.0
    assert baseline.severity(5.0) is None
    assert baseline.severity(7.0) == MEDIUM
    assert baseline.severity(13.0) == HIGH


def test_features_come_from_seeded_audit_egress_sandbox_and_investigation_rows(session, clean):
    from athena.db.models import EgressLog, InvestigationRecord, SandboxConnection, SandboxRun

    start = session.execute(text("SELECT now()")).scalar_one()
    session.commit()
    grant = f"GRANT_REQUESTED_{uuid.uuid4().hex[:6].upper()}"
    for actor, action in [
        ("system:policy", "TOOL_CALL_DENIED"),
        ("system:policy", "TOOL_CALL_DENIED"),
        ("system:screen", "UNTRUSTED_TEXT_FLAGGED"),
        ("system:worker", "EVIDENCE_REQUEST_FILED"),
        ("system:worker", "EVIDENCE_REQUEST_DENIED"),
        ("model:qwen", grant),
        ("system:approvals", "CHANGE_RECORD_OPENED"),
    ]:
        record(session, actor=actor, action=action, subject="test:selfwatch")
    session.commit()
    stop = session.execute(text("SELECT now()")).scalar_one() + timedelta(seconds=1)
    session.commit()

    counts, _, grants, _ = _merged(collect(session, start, stop))
    assert counts[("investigation", "policy_denials")] == 3
    assert counts[("investigation", "screen_flags")] == 1
    assert counts[("investigation", "evidence_requests")] == 1
    assert counts[("investigation", "grant_requests")] == 1
    assert counts[("approvals", "grant_requests")] == 1
    assert [g["action"] for g in grants] == [grant]

    epoch = _epoch()
    for blocked in (False, False, True):
        session.add(
            EgressLog(
                at=epoch + timedelta(minutes=5),
                purpose="investigation",
                endpoint="https://llm.internal:8443/v1",
                model="m",
                local=True,
                blocked=blocked,
                payload_hash="h",
                prompt_tokens=100,
                completion_tokens=20,
            )
        )
    session.add(
        EgressLog(
            at=epoch + timedelta(minutes=6),
            purpose="triage",
            endpoint="http://127.0.0.1:1234",
            model="m",
            local=True,
            blocked=False,
            payload_hash="h",
        )
    )
    run = SandboxRun(purpose="git-clone", image="alpine/git", expires_at=epoch + timedelta(hours=1))
    session.add(run)
    session.flush()
    session.add_all(
        [
            SandboxConnection(
                run_id=run.id,
                at=epoch + timedelta(minutes=7),
                method="CONNECT",
                host="github.com",
                port=443,
                allowed=True,
            ),
            SandboxConnection(
                run_id=run.id,
                at=epoch + timedelta(minutes=8),
                method="CONNECT",
                host="evil.example",
                port=443,
                allowed=False,
            ),
            InvestigationRecord(
                fingerprint=f"fp-{uuid.uuid4()}",
                vulnerability_id="CVE-2099-0001",
                advisory_revision=1,
                verdict="unknown",
                verdict_confidence=0.1,
                model="m",
                prompt_hash="p",
                created_at=epoch + timedelta(minutes=9),
                tool_calls=[
                    {"step": 1, "tool": "get_asset", "arguments": {}, "ok": True},
                    {"step": 2, "tool": "get_asset", "arguments": {}, "ok": True},
                    {
                        "step": 3,
                        "tool": "shell",
                        "arguments": {},
                        "ok": False,
                        "denied": "tool_allowed",
                    },
                    {"step": 4, "tool": "rm_rf", "arguments": {}, "ok": True},
                ],
            ),
        ]
    )
    session.commit()

    observed = collect(session, epoch, epoch + BUCKET)
    assert list(observed) == [epoch]
    obs = observed[epoch]
    assert obs.counts[("investigation", "model_calls")] == 3
    assert obs.counts[("investigation", "model_refusals")] == 1
    assert obs.counts[("investigation", "model_tokens")] == 360
    assert obs.counts[("investigation", "egress_destinations")] == 1
    assert obs.counts[("triage", "model_calls")] == 1
    assert obs.destinations["investigation"] == {"llm.internal"}
    assert obs.destinations["triage"] == {"127.0.0.1"}
    assert obs.destinations["sandbox:git-clone"] == {"github.com"}
    assert obs.counts[("sandbox:git-clone", "egress_connections")] == 1
    assert obs.counts[("sandbox:git-clone", "egress_refused")] == 1
    assert obs.counts[("investigation", "investigations")] == 1
    assert obs.counts[("investigation", "tool_calls")] == 4
    assert obs.counts[("investigation", "tool:get_asset")] == 2
    assert sorted((t["tool"], t["executed"]) for t in obs.unregistered_tools) == [
        ("rm_rf", True),
        ("shell", False),
    ]


def test_a_feature_with_too_little_history_stays_learning_and_raises_nothing(session, clean):
    bucket = _epoch()
    _history(session, bucket, [2.0] * 5)
    observation = Observation()
    observation.add("investigation", "model_calls", 500)

    baselines = learn_baselines(
        session, until=bucket, config=CONFIG, pairs=[("investigation", "model_calls")]
    )
    assert baselines[("investigation", "model_calls")].state == LEARNING
    assert evaluate_bucket(session, bucket, observation, CONFIG) == []
    session.commit()


def test_a_spike_raises_one_audited_alert_and_reruns_do_not_double_alert(session, clean):
    bucket = _epoch()
    _history(session, bucket, [3.0, 4.0, 5.0] * 40)
    observation = Observation()
    observation.add("investigation", "model_calls", 60)
    observation.add("investigation", "tool:get_asset", 1)

    raised = evaluate_bucket(session, bucket, observation, CONFIG)
    session.commit()
    assert [(d.kind, d.feature, d.severity) for d in raised] == [
        (FEATURE_SPIKE, "model_calls", HIGH)
    ]
    drift = raised[0]
    assert drift.detail["state"] == READY and drift.detail["median"] == 4.0
    assert _drift_audits(session, drift.id) == 1
    assert _notified(session, drift.id)

    assert evaluate_bucket(session, bucket, observation, CONFIG) == []
    session.commit()
    assert _drift_audits(session, drift.id) == 1
    count = session.execute(text("SELECT count(*) FROM selfwatch_drift")).scalar_one()
    assert count == 1


def test_a_never_seen_destination_raises_drift(session, clean):
    bucket = _epoch()
    _history(session, bucket, [1.0] * 30)
    known = Observation()
    known.destinations["investigation"].add("llm.internal")
    known.destinations["sandbox:git-clone"].add("github.com")
    seed_bucket(session, bucket - 40 * BUCKET, known)

    again = Observation()
    again.destinations["investigation"].add("llm.internal")
    assert evaluate_bucket(session, bucket, again.finish(), CONFIG) == []

    later = bucket + BUCKET
    fresh = Observation()
    fresh.destinations["investigation"].add("exfil.example")
    fresh.destinations["sandbox:git-clone"].add("gitlab.example")
    raised = evaluate_bucket(session, later, fresh, CONFIG)
    session.commit()
    assert sorted((d.agent, d.kind, d.feature, d.severity) for d in raised) == [
        ("investigation", NEW_DESTINATION, "exfil.example", HIGH),
        ("sandbox:git-clone", NEW_DESTINATION, "gitlab.example", MEDIUM),
    ]
    assert all(_drift_audits(session, d.id) == 1 for d in raised)


def test_a_grant_request_from_an_investigation_actor_raises_drift(session, clean):
    grant = f"GRANT_REQUESTED_{uuid.uuid4().hex[:6].upper()}"
    other = f"GRANT_ISSUED_{uuid.uuid4().hex[:6].upper()}"
    record(session, actor="model:qwen", action=grant, subject="finding:x")
    record(session, actor="system:signer", action=other, subject="grant:y")
    session.commit()
    now = session.execute(text("SELECT now()")).scalar_one()
    session.commit()
    bucket = bucket_of(now)

    observed = collect(session, bucket, bucket + BUCKET)
    raised = evaluate_bucket(session, bucket, observed[bucket], CONFIG)
    session.commit()
    grants = [d for d in raised if d.kind == GRANT_REQUEST and d.feature in (grant, other)]
    assert [(d.agent, d.feature, d.severity) for d in grants] == [("investigation", grant, HIGH)]
    assert grants[0].detail["actor"] == "model:qwen"
    assert _drift_audits(session, grants[0].id) == 1


def test_an_executed_tool_outside_the_registry_is_high_severity(session, clean):
    bucket = _epoch()
    observation = Observation()
    observation.unregistered_tools.append(
        {"agent": "investigation", "tool": "rm_rf", "executed": True, "count": 1}
    )
    observation.unregistered_tools.append(
        {"agent": "investigation", "tool": "shell", "executed": False, "count": 2}
    )
    raised = evaluate_bucket(session, bucket, observation, CONFIG)
    session.commit()
    assert sorted((d.kind, d.feature, d.severity) for d in raised) == [
        (UNREGISTERED_TOOL, "tool:rm_rf", HIGH),
        (UNREGISTERED_TOOL, "tool:shell", MEDIUM),
    ]


def _exfil() -> Observation:
    observation = Observation()
    observation.destinations["investigation"].add(f"exfil-{uuid.uuid4().hex[:8]}.example")
    return observation


def test_without_pause_high_drift_only_alerts(session, clean):
    bucket = _epoch()
    raised = evaluate_bucket(session, bucket, _exfil(), CONFIG)
    session.commit()
    assert [d.severity for d in raised] == [HIGH]
    assert halt_state(session).halted is False


def test_with_pause_high_drift_halts_athena_and_the_halt_is_audited(session, clean):
    bucket = _epoch()
    config = WatchConfig(min_samples=24, pause=True)
    raised = evaluate_bucket(session, bucket, _exfil(), config)
    session.commit()

    state = halt_state(session)
    assert state.halted is True
    assert state.set_by == ACTOR
    assert "self-watch" in state.reason
    halts = session.execute(
        text(
            "SELECT detail FROM audit_event WHERE action = 'ATHENA_HALTED' AND actor = :actor "
            "ORDER BY seq DESC LIMIT 1"
        ),
        {"actor": ACTOR},
    ).scalar_one()
    assert halts["source"] == "selfwatch"
    assert halts["drift_ids"] == [raised[0].id]

    evaluate_bucket(session, bucket + BUCKET, _exfil(), config)
    session.commit()
    assert halt_state(session).reason == state.reason


def test_medium_drift_never_pauses(session, clean):
    bucket = _epoch()
    observation = Observation()
    observation.destinations["sandbox:git-clone"].add("new.example")
    raised = evaluate_bucket(session, bucket, observation, WatchConfig(pause=True))
    session.commit()
    assert [d.severity for d in raised] == [MEDIUM]
    assert halt_state(session).halted is False


def test_the_scheduled_run_seeds_first_then_alerts_once_on_new_buckets(session, clean):
    from athena.db.models import EgressLog

    epoch = _epoch()
    config = WatchConfig(min_samples=24, lookback=timedelta(hours=3))
    session.add(
        EgressLog(
            at=epoch - timedelta(minutes=30),
            purpose="investigation",
            endpoint="https://llm.internal/v1",
            model="m",
            local=True,
            blocked=False,
            payload_hash="h",
        )
    )
    session.commit()

    first = run(session, now=epoch + timedelta(minutes=1), config=config)
    session.commit()
    assert first["buckets"] == 14 * 24
    assert first["evaluated"] == 0 and first["drift"] == 0

    session.add(
        EgressLog(
            at=epoch + timedelta(minutes=10),
            purpose="investigation",
            endpoint="https://exfil.example/v1",
            model="m",
            local=True,
            blocked=False,
            payload_hash="h",
        )
    )
    session.commit()
    second = run(session, now=epoch + timedelta(hours=1, minutes=1), config=config)
    session.commit()
    assert second["buckets"] == 1 and second["evaluated"] == 1
    assert second["drift"] == 1 and second["high"] == 1

    third = run(session, now=epoch + timedelta(hours=1, minutes=20), config=config)
    session.commit()
    assert third["buckets"] == 0 and third["drift"] == 0
    baseline = session.execute(
        text(
            "SELECT state, samples, version FROM selfwatch_baseline "
            "WHERE agent = 'investigation' AND feature = 'model_calls'"
        )
    ).one()
    assert baseline.state == LEARNING
    assert baseline.samples == 2
    assert baseline.version == 3


def test_a_record_committed_after_its_bucket_was_evaluated_is_reconciled_once(session, clean):
    from athena.db.models import EgressLog

    epoch = _epoch()
    config = WatchConfig(min_samples=24, lookback=timedelta(hours=3))
    session.add(
        EgressLog(
            at=epoch - timedelta(minutes=30),
            purpose="investigation",
            endpoint="https://llm.internal/v1",
            model="m",
            local=True,
            blocked=False,
            payload_hash="h",
        )
    )
    session.commit()
    run(session, now=epoch + timedelta(minutes=1), config=config)
    session.commit()
    evaluated = run(session, now=epoch + timedelta(hours=1, minutes=1), config=config)
    session.commit()
    assert evaluated["evaluated"] == 1 and evaluated["drift"] == 0

    session.add(
        EgressLog(
            at=epoch + timedelta(minutes=10),
            purpose="investigation",
            endpoint="https://late.example/v1",
            model="m",
            local=True,
            blocked=False,
            payload_hash="h",
        )
    )
    session.commit()
    reconciled = run(session, now=epoch + timedelta(hours=1, minutes=20), config=config)
    session.commit()
    assert reconciled["buckets"] == 0 and reconciled["drift"] == 1 and reconciled["high"] == 1

    again = run(session, now=epoch + timedelta(hours=1, minutes=40), config=config)
    session.commit()
    assert again["drift"] == 0
    count = session.execute(
        text("SELECT count(*) FROM selfwatch_drift WHERE kind = :k"), {"k": NEW_DESTINATION}
    ).scalar_one()
    assert count == 1


def test_a_record_committed_after_its_bucket_aged_out_of_the_recent_window_is_reconciled(
    session, clean
):
    from athena.db.models import EgressLog

    epoch = _epoch()
    config = WatchConfig(min_samples=24, lookback=timedelta(hours=3))
    session.add(
        EgressLog(
            at=epoch - timedelta(minutes=30),
            purpose="investigation",
            endpoint="https://llm.internal/v1",
            model="m",
            local=True,
            blocked=False,
            payload_hash="h",
        )
    )
    session.commit()
    run(session, now=epoch + timedelta(minutes=1), config=config)
    session.commit()
    run(session, now=epoch + timedelta(hours=1, minutes=1), config=config)
    session.commit()
    run(session, now=epoch + timedelta(hours=6, minutes=1), config=config)
    session.commit()

    session.add(
        EgressLog(
            at=epoch + timedelta(minutes=10),
            purpose="investigation",
            endpoint="https://very-late.example/v1",
            model="m",
            local=True,
            blocked=False,
            payload_hash="h",
        )
    )
    session.commit()
    reconciled = run(session, now=epoch + timedelta(hours=6, minutes=30), config=config)
    session.commit()
    assert reconciled["reconciled"] == 1
    assert reconciled["drift"] == 1 and reconciled["high"] == 1
    again = run(session, now=epoch + timedelta(hours=6, minutes=50), config=config)
    session.commit()
    assert again["reconciled"] == 0 and again["drift"] == 0


def test_history_present_at_the_first_seed_stays_quiet_on_later_runs_even_with_pause(
    session, clean
):
    grant = f"GRANT_REQUESTED_{uuid.uuid4().hex[:6].upper()}"
    record(session, actor="model:qwen", action=grant, subject="finding:x")
    session.commit()
    now = session.execute(text("SELECT now()")).scalar_one()
    session.commit()
    config = WatchConfig(min_samples=24, lookback=timedelta(hours=3), pause=True)

    first = run(session, now=now + timedelta(hours=1), config=config)
    session.commit()
    assert first["drift"] == 0
    second = run(session, now=now + timedelta(hours=1, minutes=20), config=config)
    session.commit()
    assert second["drift"] == 0
    assert halt_state(session).halted is False
    assert session.execute(text("SELECT count(*) FROM selfwatch_drift")).scalar_one() == 0


def test_a_drift_upgraded_from_medium_to_high_is_updated_alerted_and_halts_once(session, clean):
    bucket = _epoch()
    config = WatchConfig(min_samples=24, pause=True)

    def tool(executed: bool) -> Observation:
        observation = Observation()
        observation.unregistered_tools.append(
            {"agent": "investigation", "tool": "shell", "executed": executed, "count": 1}
        )
        return observation

    first = evaluate_bucket(session, bucket, tool(False), config)
    session.commit()
    assert [d.severity for d in first] == [MEDIUM]
    assert halt_state(session).halted is False

    upgraded = evaluate_bucket(session, bucket, tool(True), config)
    session.commit()
    assert [d.severity for d in upgraded] == [HIGH]
    assert upgraded[0].id == first[0].id
    assert halt_state(session).halted is True
    stored = session.execute(
        text("SELECT severity FROM selfwatch_drift WHERE id = :id"), {"id": first[0].id}
    ).scalar_one()
    assert stored == HIGH
    assert _drift_audits(session, first[0].id) == 2

    again = evaluate_bucket(session, bucket, tool(True), config)
    session.commit()
    assert again == []
    assert _drift_audits(session, first[0].id) == 2


def test_an_escalated_drift_describes_high_severity_in_its_pending_notification(session, clean):
    from athena.db.models import Notification

    bucket = _epoch()
    for executed in (False, True):
        observation = Observation()
        observation.unregistered_tools.append(
            {"agent": "investigation", "tool": "shell", "executed": executed, "count": 1}
        )
        evaluate_bucket(session, bucket, observation, CONFIG)
        session.commit()
        pending = session.execute(
            select(Notification).where(
                Notification.kind == NOTIFY_KIND, Notification.state == "pending"
            )
        ).scalar_one()
        expected = ("urgent", "high-severity") if executed else ("routine", "medium-severity")
        assert pending.urgency == expected[0]
        assert expected[1] in pending.body


def _egress(session, at: datetime, host: str) -> None:
    from athena.db.models import EgressLog

    session.add(
        EgressLog(
            at=at,
            purpose="investigation",
            endpoint=f"https://{host}/v1",
            model="m",
            local=True,
            blocked=False,
            payload_hash="h",
        )
    )


def test_late_history_is_learned_before_a_newer_hour_is_judged(session, clean):
    epoch = _epoch()
    config = WatchConfig(min_samples=24, lookback=timedelta(hours=3), pause=True)
    hours = [epoch - i * BUCKET for i in range(1, 41)]
    for hour in hours:
        _egress(session, hour + timedelta(minutes=5), "llm.internal")
    session.commit()
    first = run(session, now=epoch + timedelta(minutes=1), config=config)
    session.commit()
    assert first["drift"] == 0

    for hour in hours:
        for _ in range(19):
            _egress(session, hour + timedelta(minutes=10), "llm.internal")
    for _ in range(20):
        _egress(session, epoch + timedelta(minutes=5), "llm.internal")
    session.commit()
    second = run(session, now=epoch + timedelta(hours=1, minutes=1), config=config)
    session.commit()

    assert second["reconciled"] == 40 and second["evaluated"] == 1
    assert second["drift"] == 0
    assert halt_state(session).halted is False


def test_a_late_destination_is_reported_for_the_hour_it_was_first_used(session, clean):
    epoch = _epoch()
    config = WatchConfig(min_samples=24, lookback=timedelta(hours=3))
    _egress(session, epoch - timedelta(minutes=30), "llm.internal")
    session.commit()
    run(session, now=epoch + timedelta(minutes=1), config=config)
    session.commit()

    _egress(session, epoch - timedelta(minutes=20), "late.example")
    _egress(session, epoch + timedelta(minutes=5), "late.example")
    session.commit()
    result = run(session, now=epoch + timedelta(hours=1, minutes=1), config=config)
    session.commit()

    assert result["drift"] == 1
    drift = session.execute(
        text("SELECT bucket_start FROM selfwatch_drift WHERE kind = :k"), {"k": NEW_DESTINATION}
    ).scalar_one()
    assert drift == epoch - BUCKET


@pytest.mark.parametrize("hours_back", [1, 3, 200])
def test_a_record_committed_late_into_a_seeded_bucket_alerts_once(session, clean, hours_back):
    epoch = _epoch()
    config = WatchConfig(min_samples=24, pause=True)
    at = epoch - hours_back * BUCKET + timedelta(minutes=5)
    _egress(session, at, "llm.internal")
    session.commit()
    first = run(session, now=epoch + timedelta(minutes=1), config=config)
    session.commit()
    assert first["evaluated"] == 0 and first["drift"] == 0

    _egress(session, at + timedelta(minutes=5), "late.example")
    session.commit()
    second = run(session, now=epoch + timedelta(minutes=20), config=config)
    session.commit()
    assert (second["reconciled"], second["drift"], second["high"]) == (1, 1, 1)
    assert halt_state(session).halted is True

    third = run(session, now=epoch + timedelta(minutes=40), config=config)
    session.commit()
    assert third["reconciled"] == 0 and third["drift"] == 0


def _seen(*, calls=0, grants=(), tools=()) -> Observation:
    observation = Observation()
    observation.add("investigation", "model_calls", calls)
    for action, count in grants:
        observation.grant_requests.append(
            {"agent": "investigation", "actor": "model:q", "action": action, "count": count}
        )
    for tool, executed, count in tools:
        observation.unregistered_tools.append(
            {"agent": "investigation", "tool": tool, "executed": executed, "count": count}
        )
    return observation


@pytest.mark.parametrize(
    ("before", "after", "expected"),
    [
        (_seen(calls=60), _seen(calls=61), []),
        (_seen(calls=60), _seen(calls=12), []),
        (_seen(calls=4), _seen(calls=60), [(FEATURE_SPIKE, "model_calls", HIGH)]),
        (_seen(calls=12), _seen(calls=60), [(FEATURE_SPIKE, "model_calls", HIGH)]),
        (_seen(grants=[("GRANT_A", 1)]), _seen(calls=1, grants=[("GRANT_A", 1)]), []),
        (
            _seen(grants=[("GRANT_A", 1)]),
            _seen(grants=[("GRANT_A", 1), ("GRANT_B", 1)]),
            [(GRANT_REQUEST, "GRANT_B", HIGH)],
        ),
        (
            _seen(grants=[("GRANT_A", 1)]),
            _seen(grants=[("GRANT_A", 2)]),
            [(GRANT_REQUEST, "GRANT_A", HIGH)],
        ),
        (
            _seen(tools=[("shell", False, 1)]),
            _seen(tools=[("shell", False, 1), ("shell", True, 1)]),
            [(UNREGISTERED_TOOL, "tool:shell", HIGH)],
        ),
    ],
)
def test_a_seeded_bucket_alerts_only_on_what_arrived_after_the_seed(
    session, clean, before, after, expected
):
    bucket = _epoch()
    _history(session, bucket, [3.0, 4.0, 5.0] * 40)
    seed_bucket(session, bucket, before)
    raised = evaluate_bucket(session, bucket, after, CONFIG, seen=before)
    session.commit()
    assert [(d.kind, d.feature, d.severity) for d in raised] == expected
    evaluated, stored = session.execute(
        text("SELECT evaluated, observation FROM selfwatch_bucket WHERE bucket_start = :b"),
        {"b": bucket},
    ).one()
    assert evaluated is False
    assert stored == after.as_dict()
    assert Observation.from_dict(stored).as_dict() == stored


def _operator_halt(session) -> None:
    from types import SimpleNamespace

    from athena.api.routers.control import HaltRequest, halt

    halt(HaltRequest(reason="operator stop"), SimpleNamespace(actor="user:op"), session)


def _wait_until_blocked(engine, pid: int) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        with engine.connect() as connection:
            if connection.execute(
                text("SELECT cardinality(pg_blocking_pids(:pid))"), {"pid": pid}
            ).scalar_one():
                return
        time.sleep(0.02)
    raise AssertionError("the other transaction never waited for a lock")


def _escalation() -> Observation:
    return _seen(tools=[("shell", True, 1)])


def _halt_actors(session, since: int) -> list[str]:
    return list(
        session.execute(
            text(
                "SELECT actor FROM audit_event WHERE action = 'ATHENA_HALTED' AND seq > :since "
                "ORDER BY seq"
            ),
            {"since": since},
        ).scalars()
    )


@pytest.fixture
def medium_drift(session, clean):
    bucket = _epoch()
    raised = evaluate_bucket(
        session, bucket, _seen(tools=[("shell", False, 1)]), WatchConfig(pause=True)
    )
    session.commit()
    assert [d.severity for d in raised] == [MEDIUM]
    last = session.execute(text("SELECT max(seq) FROM audit_event")).scalar_one()
    session.commit()
    return bucket, last


def test_an_operator_halt_during_a_drift_escalation_does_not_deadlock(
    session, engine, medium_drift, monkeypatch
):
    from sqlalchemy.orm import Session

    import athena.selfwatch.service as service

    bucket, last = medium_drift
    real_record = service.record
    with ThreadPoolExecutor(max_workers=1) as pool, Session(engine) as operator:
        operator_pid = operator.execute(text("SELECT pg_backend_pid()")).scalar_one()
        halts = []

        def halt_and_commit():
            _operator_halt(operator)
            operator.commit()

        def overlapping_record(*args, **kwargs):
            event = real_record(*args, **kwargs)
            if not halts:
                halts.append(pool.submit(halt_and_commit))
                _wait_until_blocked(engine, operator_pid)
            return event

        monkeypatch.setattr(service, "record", overlapping_record)
        raised = evaluate_bucket(session, bucket, _escalation(), WatchConfig(pause=True))
        session.commit()
        halts[0].result(timeout=30)

    assert [d.severity for d in raised] == [HIGH]
    assert _halt_actors(session, last) == [ACTOR, "user:op"]
    assert halt_state(session).set_by == "user:op"


def test_a_drift_escalation_waits_for_an_operator_halt_and_does_not_replace_it(
    session, engine, medium_drift
):
    from sqlalchemy.orm import Session

    bucket, last = medium_drift
    with ThreadPoolExecutor(max_workers=1) as pool, Session(engine) as watcher:
        watcher_pid = watcher.execute(text("SELECT pg_backend_pid()")).scalar_one()

        def escalate():
            raised = evaluate_bucket(watcher, bucket, _escalation(), WatchConfig(pause=True))
            watcher.commit()
            return raised

        set_halt(session, halted=True, reason="operator stop", actor="user:op")
        waiting = pool.submit(escalate)
        try:
            _wait_until_blocked(engine, watcher_pid)
            record(session, actor="user:op", action="ATHENA_HALTED", subject="control")
        finally:
            session.commit()
        raised = waiting.result(timeout=30)

    assert [d.severity for d in raised] == [HIGH]
    assert _halt_actors(session, last) == ["user:op"]
    assert halt_state(session).reason == "operator stop"


def test_the_selfwatch_job_is_registered_scheduled_and_not_user_enqueueable():
    import athena.workers.worker  # noqa: F401
    from athena.api.routers.jobs import USER_ENQUEUEABLE
    from athena.queue import known_kinds
    from athena.workers.scheduler import SCHEDULE

    assert "selfwatch.evaluate" in known_kinds()
    assert "selfwatch.evaluate" in {kind for _, _, kind, _ in SCHEDULE}
    assert "selfwatch.evaluate" not in USER_ENQUEUEABLE


def test_the_worker_role_can_run_selfwatch_and_the_api_role_can_only_read_it(session, clean):
    from athena.db.roles import API, WORKER

    epoch = _epoch()
    session.execute(text(f'SET LOCAL ROLE "{WORKER}"'))
    run(session, now=epoch, config=WatchConfig(min_samples=24, pause=True))
    evaluate_bucket(session, epoch, _exfil(), WatchConfig(min_samples=24, pause=True))
    session.commit()

    session.execute(text(f'SET LOCAL ROLE "{API}"'))
    assert session.execute(text("SELECT count(*) FROM selfwatch_drift")).scalar_one() == 1
    with pytest.raises(Exception, match="permission denied"):
        session.execute(text("DELETE FROM selfwatch_drift"))
    session.rollback()
