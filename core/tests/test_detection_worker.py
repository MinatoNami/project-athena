from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from athena.db.models import (
    DetectionRule,
    DetectionRuleVersion,
    Evidence,
    Finding,
    IndicatorMatch,
)
from athena.detection import service as detection
from athena.detection.rules import parse_rule, set_status, sync_rules
from athena.findings.kinds import DETECTION_FINDING
from athena.intel.indicators import build, sync_record
from athena.inventory.service import register_asset
from athena.suppression import (
    SuppressionError,
    create_detection_suppression,
    revoke_detection_suppression,
)
from athena.telemetry.service import ingest_records
from tests.detection_fixtures import (
    RUNNER,
    clear_detection_side_effects,
    tetragon_exec,
    tetragon_write,
    zeek_dns,
)

SHADOW = uuid.UUID("6b1d3c2e-5a0f-4e7b-9d61-0c8a2f4e1a01")
TOKEN = uuid.UUID("6b1d3c2e-5a0f-4e7b-9d61-0c8a2f4e1a08")
WORKFLOW = uuid.UUID("6b1d3c2e-5a0f-4e7b-9d61-0c8a2f4e1a07")
LOOKUP = uuid.UUID("6b1d3c2e-5a0f-4e7b-9d61-0c8a2f4e1a10")


@pytest.fixture
def moment():
    return datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=30)


@pytest.fixture
def committed(engine):
    keys: list[str] = []
    yield keys
    clear_detection_side_effects(engine, batch_keys=tuple(keys))


def host() -> str:
    return f"det-{uuid.uuid4().hex[:10]}"


def ingest(session, records, *, fmt="tetragon", asset_id=None, now=None):
    batch_id = uuid.uuid4()
    ingest_records(
        session,
        batch_id=batch_id,
        source_id=f"det.{uuid.uuid4().hex[:10]}",
        fmt=fmt,
        records=records,
        asset_id=asset_id,
        now=now,
    )
    return batch_id


def shadow(node, moment, *, pid=52699, offset=0):
    return tetragon_exec(
        "/usr/bin/vssadmin",
        "delete shadows /all /quiet",
        node=node,
        pid=pid,
        time=(moment + timedelta(seconds=offset)).isoformat(),
    )


def findings_for(session, ref):
    return list(
        session.execute(
            select(Finding).where(Finding.kind == "detection", Finding.identity_ref == ref)
        ).scalars()
    )


def queued(session, finding_id) -> int:
    return session.execute(
        text("SELECT count(*) FROM job WHERE kind = 'investigate.detection' AND key = :k"),
        {"k": str(finding_id)},
    ).scalar_one()


def test_rules_sync_as_versioned_data(session):
    detection.ensure_rules_synced(session)
    assert detection.ensure_rules_synced(session) is False
    row = session.get(DetectionRule, SHADOW)
    assert row.version == 1 and row.status == "enabled" and row.attack_ids == ["T1490"]
    assert row.logsource == {"category": "process_creation"}

    original = parse_rule(row.yaml, row.source_path)
    changed = parse_rule(row.yaml.replace("level: high", "level: critical"), row.source_path)
    others = tuple(r for r in detection.bundled_rules() if r.id != SHADOW)
    set_status(session, SHADOW, "test", actor="user:admin")
    outcome = sync_rules(session, (*others, changed))
    session.refresh(row)
    assert outcome.updated == 1
    assert (row.version, row.level, row.status) == (2, "critical", "test")
    versions = session.execute(
        select(DetectionRuleVersion.version).where(DetectionRuleVersion.rule_id == SHADOW)
    ).scalars()
    assert sorted(versions) == [1, 2]

    assert sync_rules(session, others).retired == 1
    session.refresh(row)
    assert row.retired_at is not None
    assert SHADOW not in {r.id for r in detection.active_rules(session)}
    sync_rules(session, (*others, original))
    session.refresh(row)
    assert row.retired_at is None and row.version == 3
    actions = (
        session.execute(
            text("SELECT action FROM audit_event WHERE subject = :s "),
            {"s": f"detection_rule:{SHADOW}"},
        )
        .scalars()
        .all()
    )
    assert "DETECTION_RULE_STATUS_SET" in actions and "DETECTION_RULE_RETIRED" in actions


def test_a_hit_becomes_a_queued_detection_finding(session, moment):
    node = host()
    batch = ingest(session, [shadow(node, moment)], now=moment)
    result = detection.run_batch(session, batch)
    assert result.complete and result.hits == 1 and result.findings_created == 1
    (finding,) = findings_for(session, f"host:{node}")
    assert finding.class_uid == DETECTION_FINDING == 2004
    assert finding.severity == "high"
    assert finding.detail["attack_ids"] == ["T1490"]
    assert finding.detail["tactics"] == ["impact"]
    assert finding.detail["rule_id"] == str(SHADOW)
    events = finding.detail["telemetry_events"]
    assert len(events) == 1 and set(events[0]) == {"id", "time"}
    assert datetime.fromisoformat(events[0]["time"]) == moment
    assert "vssadmin" not in str(finding.detail)
    assert queued(session, finding.id) == 1
    assert detection.run_batch(session, batch) is None


def test_repeats_in_the_window_aggregate_into_one_finding(session, moment):
    node = host()
    first = ingest(session, [shadow(node, moment)], now=moment)
    detection.run_batch(session, first)
    again = ingest(
        session,
        [shadow(node, moment, pid=1, offset=5), shadow(node, moment, pid=2, offset=9)],
        now=moment,
    )
    result = detection.run_batch(session, again)
    assert result.findings_refreshed == 1 and result.findings_created == 0
    assert result.queued == 0
    (finding,) = findings_for(session, f"host:{node}")
    assert finding.detail["match_count"] == 3
    assert len(finding.detail["telemetry_events"]) == 3
    assert finding.detail["first_match_at"] == moment.isoformat()


def test_telemetry_event_list_is_capped(session, moment):
    node = host()
    records = [shadow(node, moment, pid=i, offset=i % 60) for i in range(1, 106)]
    detection.run_batch(session, ingest(session, records, now=moment))
    (finding,) = findings_for(session, f"host:{node}")
    assert finding.detail["match_count"] == 105
    assert len(finding.detail["telemetry_events"]) == detection.MAX_TELEMETRY_EVENTS
    assert finding.detail["telemetry_events_truncated"] is True


def test_an_asset_subject_is_used_when_the_batch_names_one(session, moment):
    asset, _ = register_asset(
        session, kind="host", identity_key=f"host:{host()}", display_name="det-asset"
    )
    detection.run_batch(
        session, ingest(session, [shadow(host(), moment)], asset_id=asset.id, now=moment)
    )
    found = session.execute(
        select(Finding).where(Finding.kind == "detection", Finding.asset_id == asset.id)
    ).scalar_one()
    assert found.identity_ref is None


def test_near_misses_and_unmapped_events_raise_nothing(session, moment):
    node = host()
    records = [
        tetragon_exec("/usr/bin/vssadmin", "list shadows", node=node, time=moment.isoformat()),
        tetragon_write(
            "/srv/app/.github/workflows/ci.yml", "/usr/bin/git", node=node, time=moment.isoformat()
        ),
    ]
    result = detection.run_batch(session, ingest(session, records, now=moment))
    assert result.hits == 0 and result.events == 2
    assert findings_for(session, f"host:{node}") == []


def test_test_rules_count_hits_without_findings_and_disabled_rules_stay_quiet(session, moment):
    detection.ensure_rules_synced(session)
    set_status(session, SHADOW, "test", actor="user:admin")
    node = host()
    result = detection.run_batch(session, ingest(session, [shadow(node, moment)], now=moment))
    assert result.test_hits == {str(SHADOW): 1}
    assert findings_for(session, f"host:{node}") == []
    set_status(session, SHADOW, "disabled", actor="user:admin")
    node = host()
    result = detection.run_batch(session, ingest(session, [shadow(node, moment)], now=moment))
    assert result.hits == 0 and result.test_hits == {}


def test_a_suppressed_detection_is_recorded_but_not_queued(session, moment):
    detection.ensure_rules_synced(session)
    node = host()
    suppression = create_detection_suppression(
        session,
        rule_id=SHADOW,
        reason_code="compensating_control",
        reason="Backup host prunes its own snapshots nightly",
        actor="user:op",
        subject_ref=f"host:{node}",
    )
    result = detection.run_batch(session, ingest(session, [shadow(node, moment)], now=moment))
    assert result.suppressed == 1 and result.queued == 0
    (finding,) = findings_for(session, f"host:{node}")
    assert finding.detail["suppressed_by"] == str(suppression.id)
    assert queued(session, finding.id) == 0

    other = host()
    detection.run_batch(session, ingest(session, [shadow(other, moment)], now=moment))
    (unsuppressed,) = findings_for(session, f"host:{other}")
    assert unsuppressed.detail["suppressed_by"] is None
    assert queued(session, unsuppressed.id) == 1

    revoke_detection_suppression(session, suppression=suppression, actor="user:op")
    later = ingest(session, [shadow(node, moment, pid=9, offset=3)], now=moment)
    result = detection.run_batch(session, later)
    assert result.queued == 1
    assert queued(session, finding.id) == 1


def test_everywhere_scope_and_expiry(session, moment):
    detection.ensure_rules_synced(session)
    everywhere = create_detection_suppression(
        session,
        rule_id=SHADOW,
        reason_code="accepted_risk",
        reason="Lab estate rebuilds snapshots by design",
        actor="user:op",
        scope="everywhere",
        expires_at=datetime.now(UTC) + timedelta(days=1),
    )
    assert everywhere.subject_ref is None and everywhere.asset_id is None
    node = host()
    result = detection.run_batch(session, ingest(session, [shadow(node, moment)], now=moment))
    assert result.suppressed == 1
    everywhere.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    session.flush()
    node = host()
    result = detection.run_batch(session, ingest(session, [shadow(node, moment)], now=moment))
    assert result.suppressed == 0 and result.queued == 1


def test_suppression_validation(session):
    detection.ensure_rules_synced(session)
    base = {"rule_id": SHADOW, "actor": "user:op", "subject_ref": "host:x"}
    with pytest.raises(SuppressionError, match="eight"):
        create_detection_suppression(session, reason_code="false_positive", reason="n/a", **base)
    with pytest.raises(SuppressionError, match="expiry"):
        create_detection_suppression(
            session, reason_code="accepted_risk", reason="long enough reason", **base
        )
    with pytest.raises(SuppressionError, match="subject"):
        create_detection_suppression(
            session,
            rule_id=SHADOW,
            actor="user:op",
            reason_code="false_positive",
            reason="long enough reason",
        )
    with pytest.raises(SuppressionError, match="No such"):
        create_detection_suppression(
            session,
            reason_code="false_positive",
            reason="long enough reason",
            **{**base, "rule_id": uuid.uuid4()},
        )
    create_detection_suppression(
        session, reason_code="false_positive", reason="long enough reason", **base
    )
    with pytest.raises(SuppressionError, match="already"):
        create_detection_suppression(
            session, reason_code="false_positive", reason="long enough reason", **base
        )


def _indicator(session, kind, value, *, attack_ids=("T1071.004",)):
    ref = f"det-{uuid.uuid4().hex}"
    sync_record(
        session,
        "opencti",
        ref,
        [
            build(
                source="opencti",
                source_ref=ref,
                kind=kind,
                value=value,
                valid_from=datetime.now(UTC) - timedelta(days=2),
                confidence=90,
                attack_ids=attack_ids,
            )
        ],
    )


def test_indicator_hits_raise_detection_findings(session, moment):
    domain = f"c2-{uuid.uuid4().hex[:8]}.example"
    _indicator(session, "domain", domain)
    batch = ingest(
        session, [zeek_dns(f"x.{domain}", ts=moment.timestamp())], fmt="zeek", now=moment
    )
    result = detection.run_batch(session, batch)
    assert result.indicator_matches == 1 and result.indicator_findings == 1
    match = session.execute(
        select(IndicatorMatch).where(IndicatorMatch.observable_value == f"x.{domain}")
    ).scalar_one()
    finding = session.get(Finding, match.finding_id)
    assert match.raised_finding is True
    assert finding.kind == "detection" and finding.severity == "high"
    assert finding.detail["source"] == "indicator"
    assert finding.detail["attack_ids"] == ["T1071.004"]
    assert finding.detail["telemetry_events"][0]["id"] > 0
    assert queued(session, finding.id) == 1


def test_indicator_hits_attach_to_a_rule_finding_for_the_same_event(session, moment):
    domain = f"{uuid.uuid4().hex[:8]}.webhook.site"
    _indicator(session, "domain", domain, attack_ids=())
    batch = ingest(session, [zeek_dns(domain, ts=moment.timestamp())], fmt="zeek", now=moment)
    result = detection.run_batch(session, batch)
    assert result.hits == 1 and result.indicator_findings == 0
    match = session.execute(
        select(IndicatorMatch).where(IndicatorMatch.observable_value == domain)
    ).scalar_one()
    finding = session.get(Finding, match.finding_id)
    assert finding.detail["rule_id"] == str(LOOKUP)
    assert match.raised_finding is False
    assert finding.detail["indicator_matches"][0]["match_id"] == match.id


def test_runner_tampering_rules_fire_on_runner_telemetry(session, moment):
    node = host()
    records = [
        tetragon_write(
            "/home/runner/work/a/a/.github/workflows/release.yml",
            "/usr/bin/node",
            node=node,
            time=moment.isoformat(),
        ),
        tetragon_exec(
            "/usr/bin/sh",
            "-c echo $ACTIONS_RUNTIME_TOKEN",
            parent=RUNNER,
            node=node,
            time=moment.isoformat(),
        ),
    ]
    detection.run_batch(session, ingest(session, records, now=moment))
    rules = {f.detail["rule_id"] for f in findings_for(session, f"host:{node}")}
    assert rules == {str(WORKFLOW), str(TOKEN)}


def test_a_broken_stored_rule_makes_the_run_partial(session, moment):
    detection.ensure_rules_synced(session)
    row = session.get(DetectionRule, SHADOW)
    row.yaml = "title: [broken"
    session.flush()
    result = detection.run_batch(session, ingest(session, [shadow(host(), moment)], now=moment))
    assert result.complete is False and str(SHADOW) in result.compile_errors


def test_coverage_counts_enabled_rules_per_tactic(session):
    detection.ensure_rules_synced(session)
    tactics = {t["tactic"]: t for t in detection.coverage(session)["tactics"]}
    assert set(next(iter(tactics.values()))) == {
        "tactic",
        "techniques_total",
        "techniques_covered",
        "rules",
    }
    assert tactics["impact"]["rules"] == 2 and tactics["impact"]["techniques_covered"] == 1
    assert tactics["impact"]["techniques_total"] >= 2
    assert tactics["reconnaissance"]["techniques_covered"] == 0
    set_status(session, SHADOW, "disabled", actor="user:admin")
    tactics = {t["tactic"]: t for t in detection.coverage(session)["tactics"]}
    assert tactics["impact"]["rules"] == 1


def test_investigation_attaches_context_and_respects_halts(engine, moment, monkeypatch, committed):
    from athena.control import Halted
    from athena.workers import investigate

    node = host()
    with Session(engine) as s:
        detection.run_batch(s, ingest(s, [shadow(node, moment)], now=moment))
        (finding,) = findings_for(s, f"host:{node}")
        finding_id = finding.id
        s.commit()

    monkeypatch.setattr("athena.control.is_investigation_blocked", lambda *_: True)
    with pytest.raises(Halted):
        investigate.investigate_detection({"finding_id": str(finding_id)})
    monkeypatch.undo()

    outcome = investigate.investigate_detection({"finding_id": str(finding_id)})
    assert outcome == {"status": "investigated", "events": 1, "events_complete": True}
    with Session(engine) as s:
        evidence = s.execute(
            select(Evidence).where(
                Evidence.finding_id == finding_id, Evidence.kind == "detection_context"
            )
        ).scalar_one()
        assert evidence.value["techniques"][0]["id"] == "T1490"
        assert evidence.value["events"][0]["class_uid"] == 1007
        assert (
            evidence.value["telemetry_events"]
            == s.get(Finding, finding_id).detail["telemetry_events"]
        )
        assert "vssadmin" not in str(evidence.value)
        notified = s.execute(
            text("SELECT urgency FROM notification WHERE group_key = :g"),
            {"g": f"finding.detection:{finding_id}"},
        ).scalar_one()
        audited = s.execute(
            text(
                "SELECT count(*) FROM audit_event WHERE action = 'DETECTION_INVESTIGATED' "
                "AND subject = :s"
            ),
            {"s": f"finding:{finding_id}"},
        ).scalar_one()
    assert notified == "urgent" and audited == 1
    assert investigate.investigate_detection({"finding_id": str(uuid.uuid4())}) == {
        "status": "skipped"
    }


def test_ingest_queues_detection_and_the_sweep_catches_missed_batches(engine, moment, committed):
    from athena.telemetry.service import stage_batch
    from athena.workers import detect, telemetry_jobs

    with Session(engine) as s:
        batch_id = stage_batch(
            s,
            source_id=f"det.{uuid.uuid4().hex[:8]}",
            fmt="tetragon",
            records=[shadow(host(), moment)],
            received_by="user:test",
        )
        s.commit()
    committed.append(str(batch_id))
    telemetry_jobs.ingest({"batch_id": str(batch_id)})
    with Session(engine) as s:
        kind = s.execute(
            text("SELECT kind FROM job WHERE kind = 'detect.batch' AND key = :k"),
            {"k": str(batch_id)},
        ).scalar_one()
        assert kind == "detect.batch"
        s.execute(
            text("DELETE FROM job WHERE kind = 'detect.batch' AND key = :k"), {"k": str(batch_id)}
        )
        s.commit()
    assert detect.detect_sweep({})["queued"] >= 1
    first = detect.detect_batch({"batch_id": str(batch_id)})
    assert first["status"] == "ok" and first["hits"] == 1
    assert detect.detect_batch({"batch_id": str(batch_id)})["status"] == "skipped"
    with Session(engine) as s:
        swept = s.execute(
            text(
                "SELECT count(*) FROM detection_batch WHERE batch_id = :b "
                "AND processed_at IS NOT NULL"
            ),
            {"b": batch_id},
        ).scalar_one()
    assert swept == 1
