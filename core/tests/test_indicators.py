from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from athena.db.models import Asset, AuditEvent, Finding, Indicator
from athena.db.models import IndicatorMatch as IndicatorMatchRow
from athena.intel import indicators
from athena.intel.indicators import (
    IndicatorValueError,
    NormalisedIndicator,
    Observable,
    attach_finding,
    base_confidence,
    build,
    candidates,
    default_valid_until,
    effective_confidence,
    match_indicators,
    normalise,
    sync_record,
)

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    "kind,raw,expected",
    [
        ("ipv4", " 203.0.113.7 ", "203.0.113.7"),
        ("ipv6", "2001:DB8:0:0::1", "2001:db8::1"),
        ("domain", "Evil.Example.COM.", "evil.example.com"),
        ("domain", "bücher.example", "xn--bcher-kva.example"),
        ("url", "HTTP://Evil.Example.com:8080/a?b=1#frag", "http://evil.example.com:8080/a?b=1"),
        ("url", "https://203.0.113.7", "https://203.0.113.7/"),
        ("md5", "D41D8CD98F00B204E9800998ECF8427E", "d41d8cd98f00b204e9800998ecf8427e"),
        (
            "sha1",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        ),
        ("email", "Bad.Actor@Example.ORG", "bad.actor@example.org"),
        ("process", "  curl   -s http://x  | sh ", "curl -s http://x | sh"),
    ],
)
def test_values_are_normalised_per_type(kind, raw, expected):
    assert normalise(kind, raw) == expected


@pytest.mark.parametrize(
    "kind,raw",
    [
        ("ipv4", "2001:db8::1"),
        ("ipv4", "999.1.1.1"),
        ("domain", "localhost"),
        ("domain", "bad_label-.example"),
        ("url", "/relative/path"),
        ("url", "javascript:alert(1)"),
        ("sha256", "d41d8cd98f00b204e9800998ecf8427e"),
        ("md5", "zz1d8cd98f00b204e9800998ecf8427e"),
        ("email", "no-at-sign"),
        ("ja3", "abc"),
        ("domain", ""),
    ],
)
def test_malformed_values_are_refused(kind, raw):
    with pytest.raises(IndicatorValueError):
        normalise(kind, raw)


def test_confidence_takes_the_feed_value_clamped_or_the_source_default():
    assert base_confidence("misp", None) == 50
    assert base_confidence("opencti", None) == 60
    assert base_confidence("cisa_stix", None) == 80
    assert base_confidence("unheard", None) == indicators.DEFAULT_CONFIDENCE
    assert base_confidence("misp", 85) == 85
    assert base_confidence("misp", 140) == 100
    assert base_confidence("misp", -3) == 0
    assert base_confidence("misp", "not a number") == 50


def test_confidence_halves_each_half_life_and_never_rises_with_a_clock_skew():
    asserted = NOW - timedelta(days=14)
    assert effective_confidence(80, "ipv4", asserted, NOW) == 40
    assert effective_confidence(80, "ipv4", NOW - timedelta(days=28), NOW) == 20
    assert effective_confidence(80, "sha256", asserted, NOW) > 77
    assert effective_confidence(80, "ipv4", NOW + timedelta(days=3), NOW) == 80


def test_a_missing_expiry_takes_the_type_default():
    assert default_valid_until("ipv4", NOW) == NOW + timedelta(days=30)
    assert default_valid_until("domain", NOW) == NOW + timedelta(days=90)
    assert default_valid_until("sha256", NOW) == NOW + timedelta(days=365)
    item = build(source="misp", source_ref="r", kind="ipv4", value="198.51.100.1", valid_from=NOW)
    assert item.resolved_valid_until() == NOW + timedelta(days=30)
    assert item.resolved_asserted_at() == NOW


def test_observables_expand_to_the_indicators_they_could_hit():
    assert candidates("ip", "2001:db8::1") == [("ipv6", "2001:db8::1", "exact")]
    assert candidates("hash", "D41D8CD98F00B204E9800998ECF8427E") == [
        ("md5", "d41d8cd98f00b204e9800998ecf8427e", "exact")
    ]
    assert candidates("domain", "a.b.evil.test") == [
        ("domain", "a.b.evil.test", "exact"),
        ("domain", "b.evil.test", "parent_domain"),
        ("domain", "evil.test", "parent_domain"),
    ]
    assert candidates("url", "https://cdn.evil.test/x") == [
        ("url", "https://cdn.evil.test/x", "exact"),
        ("domain", "cdn.evil.test", "url_host"),
        ("domain", "evil.test", "parent_domain"),
    ]
    assert candidates("url", "http://198.51.100.9/p") == [
        ("url", "http://198.51.100.9/p", "exact"),
        ("ipv4", "198.51.100.9", "url_host"),
    ]
    assert candidates("ip", "not an ip") == []
    assert candidates("registry_key", "HKLM\\x") == []


def _ref() -> str:
    return f"test-{uuid.uuid4().hex}"


def _ip() -> str:
    raw = uuid.uuid4().int
    return f"10.{raw % 250}.{(raw >> 8) % 250}.{(raw >> 16) % 250 + 1}"


def _item(source_ref: str, value: str, kind: str = "ipv4", **extra) -> NormalisedIndicator:
    extra.setdefault("valid_from", NOW - timedelta(days=1))
    return build(source="misp", source_ref=source_ref, kind=kind, value=value, **extra)


def _indicator(session, source_ref: str, value: str, kind: str = "ipv4") -> Indicator:
    return session.execute(
        select(Indicator).where(
            Indicator.source_ref == source_ref, Indicator.type == kind, Indicator.value == value
        )
    ).scalar_one()


def _finding(session) -> Finding:
    asset = Asset(kind="host", identity_key=f"h-{uuid.uuid4().hex}", display_name="h")
    session.add(asset)
    session.flush()
    finding = Finding(
        kind="detection",
        class_uid=2004,
        group_key=f"detection:{uuid.uuid4().hex}",
        asset_id=asset.id,
        fingerprint=f"detection:{uuid.uuid4().hex}",
        title="connection to a known C2 address",
        severity="high",
        state="discovered",
    )
    session.add(finding)
    session.flush()
    return finding


def _audits(session, subject: str, action: str) -> list[AuditEvent]:
    return session.query(AuditEvent).filter_by(subject=subject, action=action).all()


def test_sync_reports_new_unchanged_and_revised(session):
    ref, value = _ref(), _ip()
    assert sync_record(session, "misp", ref, [_item(ref, value)], now=NOW) == {"new": 1}
    assert sync_record(session, "misp", ref, [_item(ref, value)], now=NOW) == {"unchanged": 1}
    revised = _item(ref, value, confidence=90, attack_ids=("T1071.001",))
    assert sync_record(session, "misp", ref, [revised], now=NOW) == {"revised": 1}
    row = _indicator(session, ref, value)
    assert (row.confidence, row.attack_ids) == (90, ["T1071.001"])
    assert row.valid_until == NOW - timedelta(days=1) + timedelta(days=30)


def test_a_withdrawn_record_never_seen_creates_nothing(session):
    ref, value = _ref(), _ip()
    outcome = sync_record(session, "misp", ref, [_item(ref, value)], withdrawn_reason="deleted")
    assert outcome == {"ignored": 1}
    assert session.query(Indicator).filter_by(source_ref=ref).count() == 0


def test_a_value_dropped_from_a_record_is_withdrawn_not_deleted(session):
    ref, kept, dropped = _ref(), _ip(), _ip()
    sync_record(session, "misp", ref, [_item(ref, kept), _item(ref, dropped)], now=NOW)
    outcome = sync_record(session, "misp", ref, [_item(ref, kept)], now=NOW)
    assert outcome == {"unchanged": 1, "withdrawn": 1}
    gone = _indicator(session, ref, dropped)
    assert gone.revoked_at == NOW
    assert gone.revoked_reason == indicators.NO_LONGER_ASSERTED
    assert _indicator(session, ref, kept).revoked_at is None


def test_matching_links_evidence_and_is_idempotent(session):
    ref, value = _ref(), _ip()
    sync_record(session, "misp", ref, [_item(ref, value, attack_ids=("T1071",))], now=NOW)
    evidence = f"event:{uuid.uuid4()}"
    observables = [
        Observable("ip", value, evidence),
        Observable("ip", "192.0.2.250", evidence),
        Observable("ip", "garbage", evidence),
    ]
    first = match_indicators(session, observables, now=NOW)
    assert len(first) == 1
    hit = first[0]
    assert (hit.source, hit.source_ref, hit.indicator_value) == ("misp", ref, value)
    assert (hit.match_kind, hit.evidence_ref, hit.new) == ("exact", evidence, True)
    assert hit.attack_ids == ("T1071",)
    assert hit.confidence == effective_confidence(50, "ipv4", NOW - timedelta(days=1), NOW)

    again = match_indicators(session, observables, now=NOW)
    assert [m.match_id for m in again] == [hit.match_id]
    assert again[0].new is False


def test_a_domain_indicator_matches_subdomains_and_url_hosts(session):
    ref = _ref()
    domain = f"c2-{uuid.uuid4().hex[:8]}.test"
    sync_record(session, "misp", ref, [_item(ref, domain, kind="domain")], now=NOW)
    evidence = f"event:{uuid.uuid4()}"
    hits = match_indicators(
        session,
        [
            Observable("domain", f"beacon.{domain}", evidence),
            Observable("url", f"https://{domain}/stage2", evidence),
        ],
        now=NOW,
    )
    assert sorted(m.match_kind for m in hits) == ["parent_domain", "url_host"]


def test_expired_and_not_yet_valid_indicators_do_not_match_but_stay_stored(session):
    ref, old, future = _ref(), _ip(), _ip()
    sync_record(
        session,
        "misp",
        ref,
        [
            _item(
                ref, old, valid_from=NOW - timedelta(days=60), valid_until=NOW - timedelta(days=1)
            ),
            _item(ref, future, valid_from=NOW + timedelta(days=1)),
        ],
        now=NOW,
    )
    evidence = f"event:{uuid.uuid4()}"
    found = match_indicators(
        session, [Observable("ip", old, evidence), Observable("ip", future, evidence)], now=NOW
    )
    assert found == []
    assert indicators.status(_indicator(session, ref, old), NOW) == "expired"
    assert indicators.status(_indicator(session, ref, future), NOW) == "pending"
    earlier = match_indicators(
        session,
        [Observable("ip", old, evidence, observed_at=NOW - timedelta(days=5))],
        now=NOW,
    )
    assert len(earlier) == 1, "an event observed while the indicator was valid still matches"


def test_min_confidence_drops_decayed_indicators(session):
    ref, value = _ref(), _ip()
    sync_record(
        session,
        "misp",
        ref,
        [_item(ref, value, asserted_at=NOW - timedelta(days=28), confidence=80)],
        now=NOW,
    )
    observable = Observable("ip", value, f"event:{uuid.uuid4()}")
    assert match_indicators(session, [observable], min_confidence=30, now=NOW) == []
    assert match_indicators(session, [observable], min_confidence=20, now=NOW)[0].confidence == 20


def test_a_withdrawn_indicator_retracts_its_matches_and_the_finding_it_alone_raised(session):
    ref, value = _ref(), _ip()
    sync_record(session, "misp", ref, [_item(ref, value)], now=NOW)
    finding = _finding(session)
    evidence = f"event:{uuid.uuid4()}"
    [hit] = match_indicators(
        session,
        [Observable("ip", value, evidence, finding_id=finding.id, raised_finding=True)],
        now=NOW,
    )

    outcome = sync_record(session, "misp", ref, [_item(ref, value)], withdrawn_reason="deleted")
    assert outcome == {"withdrawn": 1}
    row = session.get(IndicatorMatchRow, hit.match_id)
    session.refresh(row)
    assert row.retracted_at is not None
    assert row.retracted_reason == "indicator withdrawn: deleted"
    session.refresh(finding)
    assert finding.state == "unmatched"
    indicator = _indicator(session, ref, value)
    [withdrawn] = _audits(session, f"indicator:{indicator.id}", "INDICATOR_WITHDRAWN")
    assert withdrawn.detail["retracted"] == 1
    assert withdrawn.detail["findings_unmatched"] == 1
    assert len(_audits(session, f"finding:{finding.id}", "FINDING_UNMATCHED")) == 1
    assert match_indicators(session, [Observable("ip", value, evidence)], now=NOW) == []

    assert sync_record(session, "misp", ref, [_item(ref, value)], withdrawn_reason="deleted") == {
        "unchanged": 1
    }


def test_a_finding_another_live_match_raised_stays_open(session):
    ref_a, ref_b, value = _ref(), _ref(), _ip()
    sync_record(session, "misp", ref_a, [_item(ref_a, value)], now=NOW)
    sync_record(
        session,
        "opencti",
        ref_b,
        [
            build(
                source="opencti",
                source_ref=ref_b,
                kind="ipv4",
                value=value,
                valid_from=NOW - timedelta(days=1),
            )
        ],
        now=NOW,
    )
    finding = _finding(session)
    hits = match_indicators(
        session,
        [
            Observable(
                "ip", value, f"event:{uuid.uuid4()}", finding_id=finding.id, raised_finding=True
            )
        ],
        now=NOW,
    )
    assert {m.source for m in hits} == {"misp", "opencti"}

    sync_record(session, "misp", ref_a, [], withdrawn_reason="false positive")
    session.refresh(finding)
    assert finding.state == "discovered", "OpenCTI still asserts the address"


def test_a_finding_the_match_only_corroborates_is_left_alone(session):
    ref, value = _ref(), _ip()
    sync_record(session, "misp", ref, [_item(ref, value)], now=NOW)
    finding = _finding(session)
    match_indicators(
        session,
        [Observable("ip", value, f"event:{uuid.uuid4()}", finding_id=finding.id)],
        now=NOW,
    )
    sync_record(session, "misp", ref, [], withdrawn_reason="deleted")
    session.refresh(finding)
    assert finding.state == "discovered"


def test_a_closed_finding_is_not_reopened_or_unmatched(session):
    ref, value = _ref(), _ip()
    sync_record(session, "misp", ref, [_item(ref, value)], now=NOW)
    finding = _finding(session)
    match_indicators(
        session,
        [
            Observable(
                "ip", value, f"event:{uuid.uuid4()}", finding_id=finding.id, raised_finding=True
            )
        ],
        now=NOW,
    )
    finding.state = "false_positive"
    session.flush()
    sync_record(session, "misp", ref, [], withdrawn_reason="deleted")
    session.refresh(finding)
    assert finding.state == "false_positive"


def test_a_reinstated_indicator_reopens_the_finding_once_it_matches_again(session):
    ref, value = _ref(), _ip()
    sync_record(session, "misp", ref, [_item(ref, value)], now=NOW)
    finding = _finding(session)
    evidence = f"event:{uuid.uuid4()}"
    observable = Observable("ip", value, evidence, finding_id=finding.id, raised_finding=True)
    match_indicators(session, [observable], now=NOW)
    sync_record(session, "misp", ref, [], withdrawn_reason="warninglist: RFC1918")
    session.refresh(finding)
    assert finding.state == "unmatched"

    assert sync_record(session, "misp", ref, [_item(ref, value)], now=NOW) == {"reinstated": 1}
    indicator = _indicator(session, ref, value)
    assert indicator.revoked_at is None
    assert len(_audits(session, f"indicator:{indicator.id}", "INDICATOR_REINSTATED")) == 1
    session.refresh(finding)
    assert finding.state == "unmatched", "matches stay retracted until the evidence is rematched"

    [hit] = match_indicators(session, [Observable("ip", value, evidence)], now=NOW)
    assert hit.new is False
    session.refresh(finding)
    assert finding.state == "discovered"
    assert len(_audits(session, f"finding:{finding.id}", "FINDING_REOPENED")) == 1


def test_attach_finding_links_a_match_after_the_finding_is_raised(session):
    ref, value = _ref(), _ip()
    sync_record(session, "misp", ref, [_item(ref, value)], now=NOW)
    [hit] = match_indicators(session, [Observable("ip", value, f"event:{uuid.uuid4()}")], now=NOW)
    finding = _finding(session)
    attach_finding(session, hit.match_id, finding.id)
    sync_record(session, "misp", ref, [], withdrawn_reason="deleted")
    session.refresh(finding)
    assert finding.state == "unmatched"
    with pytest.raises(ValueError, match="retracted"):
        attach_finding(session, hit.match_id, finding.id)


def test_a_record_cannot_carry_another_records_indicator(session):
    with pytest.raises(ValueError, match="different source record"):
        sync_record(session, "misp", _ref(), [_item(_ref(), _ip())])
