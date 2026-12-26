from __future__ import annotations

import json
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import select

from athena.config import Settings
from athena.db.models import Asset, AuditEvent, Finding, Indicator, IntelSource
from athena.intel import feeds
from athena.intel.indicator_sources import parse_misp_attribute, parse_opencti_node
from athena.intel.indicators import Observable, match_indicators
from athena.intel.stix import StixPatternError, parse_bundle, parse_pattern
from athena.queue import known_kinds
from athena.workers import intel_jobs, scheduler

MISP_URL = "https://misp.internal.test"
OPENCTI_URL = "https://opencti.internal.test"
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


@pytest.mark.parametrize(
    "pattern,expected",
    [
        ("[ipv4-addr:value = '198.51.100.3']", [("ipv4", "198.51.100.3")]),
        ("[ipv4-addr:value = '198.51.100.3/32']", [("ipv4", "198.51.100.3")]),
        ("[ipv6-addr:value = '2001:DB8::5']", [("ipv6", "2001:db8::5")]),
        ("[domain-name:value = 'Evil.Test']", [("domain", "evil.test")]),
        ("[url:value = 'http://evil.test/a']", [("url", "http://evil.test/a")]),
        ("[email-addr:value = 'x@evil.test']", [("email", "x@evil.test")]),
        (f"[file:hashes.'SHA-256' = '{SHA256.upper()}']", [("sha256", SHA256)]),
        (f"[file:hashes.SHA256 = '{SHA256}']", [("sha256", SHA256)]),
        (
            "[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']",
            [("md5", "d41d8cd98f00b204e9800998ecf8427e")],
        ),
        (
            "[file:hashes.'SHA-1' = 'da39a3ee5e6b4b0d3255bfef95601890afd80709']",
            [("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709")],
        ),
        ("[process:command_line = 'sh -c \\'curl x\\'']", [("process", "sh -c 'curl x'")]),
        (
            "[domain-name:value = 'a.test' OR domain-name:value = 'b.test']",
            [("domain", "a.test"), ("domain", "b.test")],
        ),
        (
            "[ipv4-addr:value = '192.0.2.1'] OR [domain-name:value = 'a.test']"
            " or [ipv4-addr:value = '192.0.2.1']",
            [("ipv4", "192.0.2.1"), ("domain", "a.test")],
        ),
    ],
)
def test_the_supported_stix_subset_parses(pattern, expected):
    assert parse_pattern(pattern) == expected


@pytest.mark.parametrize(
    "pattern,reason",
    [
        ("", "empty"),
        ("[ipv4-addr:value = '192.0.2.1' AND ipv4-addr:value = '192.0.2.2']", "and"),
        ("[ipv4-addr:value = '192.0.2.1'] AND [domain-name:value = 'a.test']", "and"),
        ("[ipv4-addr:value = '192.0.2.1'] FOLLOWEDBY [domain-name:value = 'a.test']", "qualifier"),
        ("[ipv4-addr:value = '192.0.2.1'] WITHIN 300 SECONDS", "qualifier"),
        ("[ipv4-addr:value = '192.0.2.1'] REPEATS 5 TIMES", "qualifier"),
        ("[url:value MATCHES '^http']", "operator"),
        ("[domain-name:value LIKE '%.evil.test']", "operator"),
        ("[ipv4-addr:value != '192.0.2.1']", "operator"),
        ("[ipv4-addr:value IN ('192.0.2.1', '192.0.2.2')]", "operator"),
        ("([ipv4-addr:value = '192.0.2.1'])", "grouping"),
        ("[network-traffic:dst_port = '443']", "path"),
        ("[windows-registry-key:key = 'HKLM\\\\x']", "path"),
        ("[ipv4-addr:value = '10.0.0.0/8']", "cidr"),
        ("[ipv4-addr:value = 'not-an-ip']", "value"),
        ("[ipv4-addr:value = '192.0.2.1'", "syntax"),
        ("[ipv4-addr:value = '192.0.2.1'] [domain-name:value = 'a.test']", "syntax"),
        ("[ipv4-addr:value = '\\x41']", "syntax"),
        ("ipv4-addr:value = '192.0.2.1'", "syntax"),
        ("[ipv4-addr:value = '192.0.2.1'] ; DROP", "syntax"),
        ("[" + " OR ".join(["domain-name:value = 'a.test'"] * 2000) + "]", "too_long"),
    ],
)
def test_patterns_outside_the_subset_are_rejected_with_a_reason(pattern, reason):
    with pytest.raises(StixPatternError) as caught:
        parse_pattern(pattern)
    assert caught.value.reason == reason


def _stix_indicator(ref: str, pattern: str, **extra) -> dict:
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": ref,
        "created": "2026-12-01T00:00:00.000Z",
        "modified": "2026-12-10T00:00:00.000Z",
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": "2026-12-01T00:00:00Z",
        **extra,
    }


def _bundle(*objects) -> dict:
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": list(objects)}


def test_a_cisa_bundle_yields_indicators_with_attack_ids_and_counted_rejections():
    good = f"indicator--{uuid.uuid4()}"
    pattern_ref = f"attack-pattern--{uuid.uuid4()}"
    bundle = _bundle(
        _stix_indicator(
            good,
            "[ipv4-addr:value = '203.0.113.9'] OR [domain-name:value = 'c2.evil.test']",
            valid_until="2027-03-01T00:00:00Z",
            confidence=85,
            labels=["malicious-activity"],
            external_references=[{"source_name": "mitre-attack", "external_id": "T1071.001"}],
        ),
        {
            "type": "attack-pattern",
            "id": pattern_ref,
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1105"}],
        },
        {
            "type": "relationship",
            "id": f"relationship--{uuid.uuid4()}",
            "relationship_type": "indicates",
            "source_ref": good,
            "target_ref": pattern_ref,
        },
        _stix_indicator(f"indicator--{uuid.uuid4()}", "[url:value MATCHES 'x']"),
        _stix_indicator(f"indicator--{uuid.uuid4()}", "[a:b = 'c'] AND [d:e = 'f']"),
        _stix_indicator(f"indicator--{uuid.uuid4()}", "rule x {}", pattern_type="yara"),
        _stix_indicator(
            f"indicator--{uuid.uuid4()}",
            "[ipv4-addr:value = '203.0.113.10']",
            external_references=[{"source_name": "mitre-attack", "external_id": "T9999"}],
        ),
    )
    result = parse_bundle(bundle)
    items = result.records[good]
    assert [(i.type, i.value) for i in items] == [
        ("ipv4", "203.0.113.9"),
        ("domain", "c2.evil.test"),
    ]
    assert items[0].attack_ids == ("T1071.001", "T1105")
    assert items[0].confidence == 85
    assert items[0].valid_until == datetime(2027, 3, 1, tzinfo=UTC)
    assert items[0].asserted_at == datetime(2026, 12, 10, tzinfo=UTC)
    assert result.rejected == {"operator": 1, "and": 1, "pattern_type": 1}
    assert result.unknown_attack_ids == {"T9999": 1}


def test_the_latest_version_of_a_revoked_stix_indicator_withdraws_it():
    ref = f"indicator--{uuid.uuid4()}"
    bundle = _bundle(
        _stix_indicator(ref, "[ipv4-addr:value = '203.0.113.9']"),
        _stix_indicator(
            ref,
            "[ipv4-addr:value = '203.0.113.9']",
            modified="2026-12-15T00:00:00.000Z",
            revoked=True,
        ),
    )
    result = parse_bundle(bundle)
    assert result.withdrawn == {ref: "revoked by the publisher"}
    assert result.records[ref] == []


def test_a_document_that_is_not_a_bundle_is_refused():
    with pytest.raises(StixPatternError):
        parse_bundle({"type": "indicator"})


def _misp_attribute(**extra) -> dict:
    base = {
        "uuid": str(uuid.uuid4()),
        "type": "ip-dst",
        "value": "198.51.100.20",
        "to_ids": True,
        "deleted": False,
        "timestamp": str(int(datetime(2026, 12, 20, tzinfo=UTC).timestamp())),
        "Tag": [
            {"name": 'misp-galaxy:mitre-attack-pattern="Web Protocols - T1071.001"'},
            {"name": 'estimative-language:confidence-in-analytic-judgment="high"'},
            {"name": "tlp:amber"},
        ],
    }
    return base | extra


def test_a_misp_attribute_parses_with_confidence_and_attack_ids():
    record = parse_misp_attribute(_misp_attribute())
    [item] = record.indicators
    assert (item.type, item.value, item.confidence) == ("ipv4", "198.51.100.20", 90)
    assert item.attack_ids == ("T1071.001",)
    assert item.labels == (
        'estimative-language:confidence-in-analytic-judgment="high"',
        "tlp:amber",
    )
    assert item.valid_from == datetime(2026, 12, 20, tzinfo=UTC)
    assert record.withdrawn_reason is None


@pytest.mark.parametrize(
    "kind,value,expected",
    [
        ("ip-dst|port", "2001:db8::7|443", [("ipv6", "2001:db8::7")]),
        ("domain|ip", "evil.test|192.0.2.4", [("domain", "evil.test"), ("ipv4", "192.0.2.4")]),
        ("filename|sha256", f"a.exe|{SHA256}", [("sha256", SHA256)]),
        ("hostname", "Beacon.Evil.Test", [("domain", "beacon.evil.test")]),
        ("email-src", "x@evil.test", [("email", "x@evil.test")]),
    ],
)
def test_composite_misp_types_split_into_indicators(kind, value, expected):
    record = parse_misp_attribute(_misp_attribute(type=kind, value=value))
    assert [(i.type, i.value) for i in record.indicators] == expected


@pytest.mark.parametrize(
    "extra,reason",
    [
        ({"deleted": True}, "deleted in MISP"),
        ({"to_ids": False}, "IDS flag cleared in MISP"),
        (
            {"warnings": [{"warninglist_name": "List of RFC 5735 CIDR blocks"}]},
            "on a MISP warninglist: List of RFC 5735 CIDR blocks",
        ),
    ],
)
def test_deleted_unflagged_or_warninglisted_misp_attributes_are_withdrawals(extra, reason):
    assert parse_misp_attribute(_misp_attribute(**extra)).withdrawn_reason == reason


@pytest.mark.parametrize(
    "extra,reason",
    [
        ({"type": "regkey"}, "unsupported_type"),
        ({"value": "not-an-ip"}, "value"),
        ({"uuid": ""}, "no_uuid"),
        ({"timestamp": None}, "no_timestamp"),
    ],
)
def test_unusable_misp_attributes_are_rejected_with_a_reason(extra, reason):
    assert parse_misp_attribute(_misp_attribute(**extra)).rejected == reason


def _opencti_node(**extra) -> dict:
    base = {
        "id": str(uuid.uuid4()),
        "standard_id": f"indicator--{uuid.uuid4()}",
        "pattern_type": "stix",
        "pattern": "[domain-name:value = 'opencti.evil.test']",
        "valid_from": "2026-12-01T00:00:00.000Z",
        "valid_until": "2027-01-01T00:00:00.000Z",
        "confidence": 75,
        "revoked": False,
        "updated_at": "2026-12-19T10:00:00.000Z",
        "objectLabel": [{"value": "T1567.002"}, {"value": "exfil"}],
    }
    return base | extra


def test_an_opencti_indicator_parses():
    record = parse_opencti_node(_opencti_node())
    [item] = record.indicators
    assert (item.type, item.value, item.confidence) == ("domain", "opencti.evil.test", 75)
    assert item.valid_until == datetime(2027, 1, 1, tzinfo=UTC)
    assert item.attack_ids == ("T1567.002",)
    assert item.source_ref.startswith("indicator--")


def test_revoked_and_unsupported_opencti_indicators():
    assert parse_opencti_node(_opencti_node(revoked=True)).withdrawn_reason == "revoked in OpenCTI"
    assert parse_opencti_node(_opencti_node(pattern_type="sigma")).rejected == "pattern_type"
    complex_pattern = "[a:b = 'c'] FOLLOWEDBY [d:e = 'f']"
    assert parse_opencti_node(_opencti_node(pattern=complex_pattern)).rejected == "qualifier"


def test_misp_versions_below_2_5_52_are_refused():
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"version": "2.5.51"})

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        with pytest.raises(feeds.FeedError, match="older than"):
            feeds.misp_version(client, MISP_URL, "k")
    assert feeds.misp_version_tuple("2.5.52") >= feeds.MISP_MIN_VERSION
    assert feeds.misp_version_tuple("2.10.0") >= feeds.MISP_MIN_VERSION


def test_indicator_sources_refuse_plain_http():
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200))) as client:
        with pytest.raises(feeds.FeedError, match="non-https"):
            feeds.misp_version(client, "http://misp.internal.test", "k")


def test_the_new_handlers_are_registered():
    for kind in ("intel.poll.misp", "intel.poll.opencti", "intel.import.cisa_stix"):
        assert kind in known_kinds()


def test_indicator_polls_are_scheduled_only_when_configured(monkeypatch):
    monkeypatch.setattr("athena.config._settings", Settings())
    assert scheduler.indicator_schedule() == []
    monkeypatch.setattr(
        "athena.config._settings",
        Settings(misp_url=MISP_URL, misp_api_key="k", opencti_url=OPENCTI_URL, opencti_token="t")  # noqa: S106,
    )
    assert [kind for _, _, kind, _ in scheduler.indicator_schedule()] == [
        "intel.poll.misp",
        "intel.poll.opencti",
    ]


def test_there_is_no_default_misp_or_opencti_instance():
    settings = Settings()
    assert (settings.misp_url, settings.misp_api_key) == ("", None)
    assert (settings.opencti_url, settings.opencti_token) == ("", None)


def test_the_misp_key_is_read_from_its_secret_file(tmp_path):
    secret = tmp_path / "misp_api_key"
    secret.write_text("from-a-file\n", encoding="utf-8")
    assert Settings(misp_api_key_file=str(secret)).misp_api_key == "from-a-file"


@pytest.fixture
def job(session, monkeypatch):
    @contextmanager
    def same_session():
        yield session
        session.flush()

    monkeypatch.setattr(intel_jobs, "session_scope", same_session)
    for name in ("misp", "opencti", "cisa_stix"):
        source = session.get(IntelSource, name)
        if source is not None:
            session.delete(source)
    session.flush()

    def run(handler, handle, settings: Settings, **payload):
        monkeypatch.setattr(intel_jobs, "get_settings", lambda: settings)
        monkeypatch.setattr(
            feeds,
            "http_client",
            lambda timeout=None: httpx.Client(transport=httpx.MockTransport(handle)),
        )
        return handler(payload)

    return run


def _misp_site(pages: list[list[dict]], *, version: str = "2.5.52", seen: list | None = None):
    def handle(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "misp-test-key"
        if request.url.path == "/servers/getVersion":
            return httpx.Response(200, json={"version": version})
        if request.url.path == "/attributes/restSearch":
            body = json.loads(request.content)
            if seen is not None:
                seen.append(body)
            index = body["page"] - 1
            attributes = pages[index] if index < len(pages) else []
            return httpx.Response(200, json={"response": {"Attribute": attributes}})
        return httpx.Response(404)

    return handle


MISP_SETTINGS = Settings(misp_url=MISP_URL, misp_api_key="misp-test-key")


def test_the_misp_poll_ingests_then_withdraws_and_retracts(job, session, monkeypatch):
    attribute = _misp_attribute(value="198.51.100.77")
    seen: list[dict] = []
    result = job(intel_jobs.poll_misp, _misp_site([[attribute]], seen=seen), MISP_SETTINGS)
    assert result["status"] == "ok"
    assert result["new"] == 1
    assert seen[0]["deleted"] == [0, 1]
    assert seen[0]["includeWarninglistHits"] is True
    source = session.get(IntelSource, "misp")
    assert source.cursor == attribute["timestamp"]
    assert source.last_error is None

    asset = Asset(kind="host", identity_key=f"h-{uuid.uuid4().hex}", display_name="h")
    session.add(asset)
    session.flush()
    finding = Finding(
        kind="detection",
        class_uid=2004,
        group_key="detection:c2",
        asset_id=asset.id,
        fingerprint=f"detection:{uuid.uuid4().hex}",
        title="c2",
        severity="high",
    )
    session.add(finding)
    session.flush()
    observable = Observable(
        "ip", "198.51.100.77", f"event:{uuid.uuid4()}", finding_id=finding.id, raised_finding=True
    )
    assert len(match_indicators(session, [observable])) == 1

    later = str(int(attribute["timestamp"]) + 60)
    warned = attribute | {"timestamp": later, "warnings": [{"warninglist_name": "RFC 5737"}]}
    result = job(intel_jobs.poll_misp, _misp_site([[warned]], seen=seen), MISP_SETTINGS)
    assert result["withdrawn"] == 1
    assert seen[-1]["timestamp"] == int(attribute["timestamp"])
    session.refresh(finding)
    assert finding.state == "unmatched"
    indicator = session.execute(
        select(Indicator).where(Indicator.source_ref == attribute["uuid"])
    ).scalar_one()
    assert indicator.revoked_reason == "on a MISP warninglist: RFC 5737"
    assert session.get(IntelSource, "misp").cursor == later


def test_the_misp_poll_pages_until_a_short_page(job, session, monkeypatch):
    monkeypatch.setattr(intel_jobs, "INDICATOR_PAGE", 2)
    pages = [
        [_misp_attribute(value=f"198.51.100.{n}") for n in (1, 2)],
        [_misp_attribute(value=f"198.51.100.{n}") for n in (3, 4)],
        [_misp_attribute(value="198.51.100.5"), _misp_attribute(type="regkey")],
        [_misp_attribute(value="198.51.100.6")],
    ]
    result = job(intel_jobs.poll_misp, _misp_site(pages), MISP_SETTINGS)
    assert (result["status"], result["new"], result["rejected"]) == (
        "ok",
        6,
        {"unsupported_type": 1},
    )
    assert "rejected: unsupported_type=1" in session.get(IntelSource, "misp").last_error


def test_a_misp_poll_cut_short_by_its_budget_keeps_the_cursor(job, session, monkeypatch):
    monkeypatch.setattr(intel_jobs, "INDICATOR_PAGE", 2)
    pages = [[_misp_attribute(value=f"198.51.100.{n}") for n in (11, 12)]] * 3
    result = job(intel_jobs.poll_misp, _misp_site(pages), MISP_SETTINGS, limit=2)
    assert result["status"] == "partial"
    source = session.get(IntelSource, "misp")
    assert source.cursor is None
    assert "per-poll limit" in source.last_error


def test_an_old_misp_instance_is_a_recorded_failure(job, session):
    result = job(intel_jobs.poll_misp, _misp_site([], version="2.4.200"), MISP_SETTINGS)
    assert result["status"] == "failed"
    assert "older than" in session.get(IntelSource, "misp").last_error


@pytest.mark.parametrize(
    "settings,reason",
    [
        (Settings(), "MISP is not configured"),
        (Settings(misp_url=MISP_URL), "MISP is not configured"),
        (Settings(misp_url="http://misp.internal.test", misp_api_key="k"), "https"),
    ],
)
def test_misp_is_refused_without_its_own_https_instance(job, settings, reason):
    def never(request):
        raise AssertionError("no request may be made")

    result = job(intel_jobs.poll_misp, never, settings)
    assert result["status"] == "refused"
    assert reason in result["reason"]


OPENCTI_SETTINGS = Settings(opencti_url=OPENCTI_URL, opencti_token="opencti-test-token")  # noqa: S106


def _opencti_site(pages: list[list[dict]], *, seen: list | None = None, errors=None):
    def handle(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/graphql"
        assert request.headers["Authorization"] == "Bearer opencti-test-token"
        if errors:
            return httpx.Response(200, json={"errors": errors})
        body = json.loads(request.content)
        if seen is not None:
            seen.append(body["variables"])
        index = int(body["variables"]["after"] or 0)
        nodes = pages[index] if index < len(pages) else []
        return httpx.Response(
            200,
            json={
                "data": {
                    "indicators": {
                        "edges": [{"node": node} for node in nodes],
                        "pageInfo": {
                            "endCursor": str(index + 1),
                            "hasNextPage": index + 1 < len(pages),
                        },
                    }
                }
            },
        )

    return handle


def test_the_opencti_poll_pages_and_advances_its_cursor(job, session):
    first = _opencti_node(updated_at="2026-12-19T10:00:00.000Z")
    second = _opencti_node(
        pattern="[ipv4-addr:value = '203.0.113.50']", updated_at="2026-12-19T11:00:00.000Z"
    )
    seen: list[dict] = []
    result = job(
        intel_jobs.poll_opencti, _opencti_site([[first], [second]], seen=seen), OPENCTI_SETTINGS
    )
    assert (result["status"], result["new"]) == ("ok", 2)
    assert seen[0]["filters"] is None
    assert seen[1]["after"] == "1"
    assert session.get(IntelSource, "opencti").cursor == "2026-12-19T11:00:00.000Z"

    revoked = first | {"revoked": True, "updated_at": "2026-12-20T09:00:00.000Z"}
    result = job(intel_jobs.poll_opencti, _opencti_site([[revoked]], seen=seen), OPENCTI_SETTINGS)
    assert result["withdrawn"] == 1
    assert seen[-1]["filters"]["filters"][0] == {
        "key": "updated_at",
        "values": ["2026-12-19T11:00:00.000Z"],
        "operator": "gte",
    }


def test_an_opencti_pattern_that_becomes_unsupported_withdraws_what_it_asserted(job, session):
    node = _opencti_node()
    job(intel_jobs.poll_opencti, _opencti_site([[node]]), OPENCTI_SETTINGS)
    changed = node | {"pattern": "[domain-name:value LIKE '%.evil.test']"}
    result = job(intel_jobs.poll_opencti, _opencti_site([[changed]]), OPENCTI_SETTINGS)
    assert result["withdrawn"] == 1
    assert result["rejected"] == {"operator": 1}
    indicator = session.execute(
        select(Indicator).where(Indicator.source_ref == node["standard_id"])
    ).scalar_one()
    assert indicator.revoked_reason == "no longer a supported indicator (operator)"


def test_graphql_errors_are_a_recorded_failure(job, session):
    result = job(
        intel_jobs.poll_opencti,
        _opencti_site([], errors=[{"message": "Access denied"}]),
        OPENCTI_SETTINGS,
    )
    assert result["status"] == "failed"
    assert "Access denied" in session.get(IntelSource, "opencti").last_error


def test_the_cisa_import_reads_only_from_its_directory(job, session, tmp_path):
    inbox = tmp_path / "stix"
    inbox.mkdir()
    ref = f"indicator--{uuid.uuid4()}"
    (inbox / "aa26-001a.json").write_text(
        json.dumps(_bundle(_stix_indicator(ref, "[domain-name:value = 'cisa.evil.test']")))
    )
    (tmp_path / "outside.json").write_text(json.dumps(_bundle()))
    settings = Settings(stix_import_dir=str(inbox))

    def never(request):
        raise AssertionError("the import makes no request")

    for name in ("../outside.json", "/etc/passwd", "", "missing.json"):
        result = job(intel_jobs.import_cisa_stix, never, settings, file=name)
        assert result["status"] == "refused", name
    assert (
        job(intel_jobs.import_cisa_stix, never, Settings(), file="aa26-001a.json")["status"]
        == "refused"
    )

    result = job(intel_jobs.import_cisa_stix, never, settings, file="aa26-001a.json")
    assert (result["status"], result["new"]) == ("ok", 1)
    row = session.execute(select(Indicator).where(Indicator.source_ref == ref)).scalar_one()
    assert (row.source, row.confidence) == ("cisa_stix", 80)
    assert session.get(IntelSource, "cisa_stix").cursor.startswith("aa26-001a.json@")
    audit = (
        session.execute(
            select(AuditEvent).where(
                AuditEvent.subject == "stix:aa26-001a.json",
                AuditEvent.action == "INDICATORS_IMPORTED",
            )
        )
        .scalars()
        .all()
    )
    assert len(audit) == 1

    revoked = _stix_indicator(
        ref,
        "[domain-name:value = 'cisa.evil.test']",
        modified="2026-12-20T00:00:00.000Z",
        revoked=True,
    )
    (inbox / "aa26-001b.json").write_text(json.dumps(_bundle(revoked)))
    result = job(intel_jobs.import_cisa_stix, never, settings, file="aa26-001b.json")
    assert result["withdrawn"] == 1
    session.refresh(row)
    assert row.revoked_reason == "revoked by the publisher"


def test_a_malformed_bundle_is_a_recorded_failure(job, session, tmp_path):
    (tmp_path / "bad.json").write_text("{not json")
    result = job(
        intel_jobs.import_cisa_stix,
        lambda r: None,
        Settings(stix_import_dir=str(tmp_path)),
        file="bad.json",
    )
    assert result["status"] == "failed"
    assert session.get(IntelSource, "cisa_stix").last_error.startswith("bad.json")


def test_default_expiry_counts_from_the_last_assertion():
    old_first_seen = _misp_attribute(first_seen="2025-01-01T00:00:00+00:00")
    [item] = parse_misp_attribute(old_first_seen).indicators
    assert item.resolved_valid_until() == datetime(2026, 12, 20, tzinfo=UTC) + timedelta(days=30)
