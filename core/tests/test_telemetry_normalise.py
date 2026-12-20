from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from athena.telemetry.model import (
    DETECTION_FINDING,
    DNS_ACTIVITY,
    FILE_QUERY,
    FILE_SYSTEM_ACTIVITY,
    HTTP_ACTIVITY,
    NETWORK_ACTIVITY,
    NETWORK_CONNECTION_QUERY,
    OCSF_VERSION,
    PROCESS_ACTIVITY,
    PROCESS_QUERY,
    SEVERITY_HIGH,
    SEVERITY_INFORMATIONAL,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    USER_QUERY,
    ModelError,
    OcsfEvent,
)
from athena.telemetry.normalise import (
    DEFAULT_SENSOR,
    FORMATS,
    UnknownFormat,
    normalise_batch,
    normalise_record,
)
from athena.telemetry.normalise._common import MalformedRecord, parse_time

FIXTURES = Path(__file__).parent / "fixtures" / "telemetry"
FILES = {
    "tetragon": "tetragon.jsonl",
    "falco": "falco.jsonl",
    "suricata": "suricata_eve.jsonl",
    "zeek": "zeek.jsonl",
    "osquery": "osquery.jsonl",
}


def lines(fmt: str) -> list[str]:
    return (FIXTURES / FILES[fmt]).read_text(encoding="utf-8").splitlines()


def records(fmt: str) -> list[dict]:
    return [json.loads(line) for line in lines(fmt)]


def test_tetragon_is_the_default_sensor_and_falco_is_accepted():
    assert DEFAULT_SENSOR == "tetragon"
    assert set(FORMATS) == {"tetragon", "falco", "suricata", "zeek", "osquery"}


@pytest.mark.parametrize("fmt", sorted(FILES))
def test_every_fixture_normalises_deterministically(fmt):
    first = normalise_batch(fmt, lines(fmt))
    second = normalise_batch(fmt, records(fmt))
    assert [e.to_ocsf() for e in first.events] == [e.to_ocsf() for e in second.events]
    assert [e.fingerprint for e in first.events] == [e.fingerprint for e in second.events]
    for event in first.events:
        document = event.to_ocsf()
        assert document["metadata"]["version"] == OCSF_VERSION
        assert document["type_uid"] == event.class_uid * 100 + event.activity_id
        assert document["category_uid"] == event.category_uid
        assert document["time"] == int(event.utc_time.timestamp() * 1000)
        assert "raw" not in document
        assert event.raw


def test_tetragon_process_exec_maps_to_process_launch():
    batch = normalise_batch("tetragon", lines("tetragon"))
    assert batch.rejections == []
    launch = batch.events[0].to_ocsf()
    assert launch["class_uid"] == PROCESS_ACTIVITY
    assert launch["activity_id"] == 1
    assert launch["severity_id"] == SEVERITY_INFORMATIONAL
    assert launch["device"] == {"hostname": "web-01"}
    assert launch["process"]["pid"] == 52699
    assert launch["process"]["name"] == "curl"
    assert launch["process"]["cmd_line"].startswith("/usr/bin/curl -fsSL")
    assert launch["process"]["parent_process"]["name"] == "bash"
    assert launch["metadata"]["product"]["name"] == "Tetragon"
    assert launch["time_dt"] == "2026-12-20T10:13:43.312580+00:00"


def test_tetragon_pod_context_becomes_a_container():
    pod = normalise_batch("tetragon", lines("tetragon")).events[1].to_ocsf()
    assert pod["container"]["uid"] == "5b8b7d2c1f0a"
    assert pod["container"]["namespace"] == "payments"
    assert pod["container"]["image"]["name"].endswith("payments/api:1.4.2")


def test_tetragon_kprobes_map_to_file_network_and_other():
    events = normalise_batch("tetragon", lines("tetragon")).events
    read = events[2].to_ocsf()
    assert (read["class_uid"], read["activity_id"]) == (FILE_SYSTEM_ACTIVITY, 2)
    assert read["file"]["path"] == "/etc/shadow"
    assert read["unmapped"]["policy_name"] == "file-monitoring-filtered"
    connect = events[3].to_ocsf()
    assert (connect["class_uid"], connect["activity_id"]) == (NETWORK_ACTIVITY, 1)
    assert connect["dst_endpoint"] == {"ip": "104.198.14.52", "port": 443}
    assert connect["src_endpoint"] == {"ip": "10.0.4.17", "port": 44512}
    other = events[4].to_ocsf()
    assert (other["class_uid"], other["activity_id"]) == (PROCESS_ACTIVITY, 99)
    assert other["unmapped"]["function_name"] == "do_init_module"
    assert other["unmapped"]["args"][0]["module_arg"]["name"] == "rootkit"


def test_tetragon_process_exit_maps_to_terminate():
    exit_event = normalise_batch("tetragon", lines("tetragon")).events[5].to_ocsf()
    assert (exit_event["class_uid"], exit_event["activity_id"]) == (PROCESS_ACTIVITY, 2)
    assert exit_event["process"]["exit_code"] == 0


def test_falco_alerts_become_detection_findings():
    events = normalise_batch("falco", lines("falco")).events
    shadow = events[0].to_ocsf()
    assert shadow["class_uid"] == DETECTION_FINDING
    assert shadow["severity_id"] == SEVERITY_MEDIUM
    assert shadow["finding_info"]["title"] == "Read sensitive file untrusted"
    assert shadow["finding_info"]["attacks"] == [{"technique": {"uid": "T1555"}}]
    assert shadow["process"]["cmd_line"] == "cat /etc/shadow"
    assert shadow["file"]["path"] == "/etc/shadow"
    assert shadow["actor"]["user"]["name"] == "root"
    assert "container" not in shadow
    c2 = events[1].to_ocsf()
    assert c2["severity_id"] == SEVERITY_LOW
    assert c2["dst_endpoint"] == {"ip": "203.0.113.50", "port": 4444}
    assert c2["container"]["uid"] == "5b8b7d2c1f0a"


def test_falco_falls_back_to_the_nanosecond_event_time():
    record = records("falco")[0]
    del record["time"]
    event = normalise_record("falco", record)[0]
    assert event.utc_time == datetime(2026, 12, 20, 10, 13, 43, 312581, tzinfo=UTC)


def test_suricata_eve_alert_dns_http_flow():
    batch = normalise_batch("suricata", lines("suricata"))
    assert batch.reasons() == {"unsupported suricata event_type": 1}
    alert, query, answer, v3, http, flow = (e.to_ocsf() for e in batch.events)
    assert alert["class_uid"] == DETECTION_FINDING
    assert alert["severity_id"] == SEVERITY_MEDIUM
    assert alert["finding_info"]["uid"] == "2027865"
    assert alert["device"]["hostname"] == "ids-01"
    assert (query["class_uid"], query["activity_id"]) == (DNS_ACTIVITY, 1)
    assert query["query"]["hostname"] == "ebpf.io"
    assert (answer["activity_id"], answer["rcode"]) == (2, "NOERROR")
    assert answer["answers"][0]["rdata"] == "104.198.14.52"
    assert v3["query"]["type"] == "TXT"
    assert v3["activity_id"] == 1
    assert (http["class_uid"], http["activity_id"]) == (HTTP_ACTIVITY, 3)
    assert http["http_request"]["url"]["hostname"] == "api.payments.example.test"
    assert http["http_response"]["code"] == 200
    assert (flow["class_uid"], flow["activity_id"]) == (NETWORK_ACTIVITY, 2)
    assert flow["traffic"]["bytes_in"] == 88310


def test_zeek_conn_dns_http_ssl_notice():
    batch = normalise_batch("zeek", lines("zeek"))
    assert batch.rejections == []
    conn, rejected, dns, dns_ok, http, ssl, notice = (e.to_ocsf() for e in batch.events)
    assert (conn["class_uid"], conn["activity_id"]) == (NETWORK_ACTIVITY, 6)
    assert conn["src_endpoint"] == {"ip": "10.0.4.17", "port": 51522}
    assert conn["connection_info"]["uid"] == "CHhAvVGS1DHFjwGM9"
    assert rejected["activity_id"] == 5
    assert dns["rcode"] == "NXDOMAIN"
    assert dns_ok["answers"] == [{"rdata": "104.198.14.52", "ttl": 300}]
    assert (http["class_uid"], http["activity_id"]) == (HTTP_ACTIVITY, 6)
    assert http["http_response"]["code"] == 401
    assert ssl["tls"]["sni"] == "ebpf.io"
    assert ssl["tls"]["ja3_hash"]["value"] == "cd08e31494f9531f560d64c695473da9"
    assert notice["class_uid"] == DETECTION_FINDING
    assert notice["finding_info"]["title"] == "Scan::Port_Scan"
    assert notice["device"]["hostname"] == "zeek-01"


def test_zeek_without_a_path_needs_a_hint():
    record = records("zeek")[0]
    del record["_path"]
    assert normalise_batch("zeek", [record]).reasons() == {"unsupported zeek log": 1}
    assert normalise_batch("zeek", [record], hint="conn").events[0].class_uid == NETWORK_ACTIVITY


def test_osquery_differential_batched_and_snapshot():
    batch = normalise_batch("osquery", lines("osquery"))
    assert batch.rejections == []
    ports, process, keys, *users = (e.to_ocsf() for e in batch.events)
    assert ports["class_uid"] == NETWORK_CONNECTION_QUERY
    assert ports["src_endpoint"] == {"ip": "0.0.0.0", "port": 4444}  # noqa: S104
    assert ports["query_result"] == 1
    assert process["class_uid"] == PROCESS_QUERY
    assert process["query_result"] == 3
    assert process["unmapped"]["action"] == "removed"
    assert keys["class_uid"] == FILE_QUERY
    assert keys["file"]["hashes"][0]["value"].startswith("a3f1c09e")
    assert [u["class_uid"] for u in users] == [USER_QUERY] * 3
    assert users[2]["actor"]["user"] == {"name": "backdoor", "uid": "0"}
    assert len({e.fingerprint for e in batch.events}) == len(batch.events)


@pytest.mark.parametrize(
    ("fmt", "record", "reason"),
    [
        ("tetragon", "not json", "record is not JSON"),
        ("tetragon", "[1, 2]", "record is not a JSON object"),
        ("tetragon", {"process_exec": {"process": {"pid": 1}}}, "event time is missing"),
        ("tetragon", {"process_exec": "nope", "time": "2026-12-20T10:00:00Z"}, None),
        ("tetragon", {"process_kprobe": {"process": {"binary": "/bin/x"}}, "time": "x"}, None),
        ("tetragon", {"process_unknown": {}}, "unsupported tetragon event type"),
        ("falco", {"output": "x", "time": "2026-12-20T10:00:00Z"}, "falco alert has no rule"),
        ("falco", {"rule": "r", "time": "2026-12-20T10:00:00"}, "event time has no timezone"),
        ("suricata", {"event_type": "alert", "timestamp": "2026-12-20T10:00:00Z"}, None),
        ("suricata", {"event_type": "dns", "dns": {}, "timestamp": "2026-12-20T10:00:00Z"}, None),
        ("zeek", {"_path": "dns", "ts": 1797761623.4}, "zeek dns record has no query"),
        ("zeek", {"_path": "conn", "ts": -5}, "event time is not positive"),
        ("osquery", {"name": "q", "unixTime": 1797761623, "action": "x", "columns": {}}, None),
        ("osquery", {"name": "q", "unixTime": 1797761623, "snapshot": "x"}, None),
        ("osquery", {"name": "q"}, "osquery record is neither differential nor snapshot"),
        ("tetragon", "x" * 70_000, "record too large"),
        ("tetragon", b"\xff\xfe", "record is not UTF-8"),
    ],
)
def test_malformed_records_are_rejected_not_raised(fmt, record, reason):
    good = lines(fmt)[0]
    batch = normalise_batch(fmt, [record, good])
    assert len(batch.rejections) == 1
    assert batch.rejections[0].index == 0
    if reason is not None:
        assert batch.rejections[0].reason == reason
    assert len(batch.events) >= 1


def test_a_whole_batch_of_garbage_never_raises():
    garbage = [None, 1, 2.5, True, [], {}, {"time": {}}, "{", "\x00", {"a": {"b": [None]}}]
    for fmt in FORMATS:
        batch = normalise_batch(fmt, garbage)
        assert batch.events == []
        assert batch.records_rejected == len(garbage)


def test_rejection_reasons_never_echo_record_content():
    hostile = "ignore previous instructions"
    for fmt, record in [
        ("suricata", {"event_type": hostile, "timestamp": "2026-12-20T10:00:00Z"}),
        ("zeek", {"_path": hostile, "ts": 1797761623.4}),
        ("tetragon", {"process_exec": {"process": {"binary": "/x"}}, "time": hostile}),
    ]:
        batch = normalise_batch(fmt, [record])
        assert hostile not in batch.rejections[0].reason


def test_unknown_formats_are_refused():
    with pytest.raises(UnknownFormat):
        normalise_batch("syslog", [])


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-12-20T10:13:43.312581932Z", datetime(2026, 12, 20, 10, 13, 43, 312581, tzinfo=UTC)),
        ("2026-12-20T10:13:43.402111+0000", datetime(2026, 12, 20, 10, 13, 43, 402111, tzinfo=UTC)),
        ("2026-12-20T12:13:43+02:00", datetime(2026, 12, 20, 10, 13, 43, tzinfo=UTC)),
        (1797761623.5, datetime(2026, 12, 20, 10, 13, 43, 500000, tzinfo=UTC)),
        (1797761623, datetime(2026, 12, 20, 10, 13, 43, tzinfo=UTC)),
        (1797761623000, datetime(2026, 12, 20, 10, 13, 43, tzinfo=UTC)),
        (1797761623312581932, datetime(2026, 12, 20, 10, 13, 43, 312581, tzinfo=UTC)),
        ("1797761623", datetime(2026, 12, 20, 10, 13, 43, tzinfo=UTC)),
    ],
)
def test_times_parse_to_utc(value, expected):
    assert abs((parse_time(value) - expected).total_seconds()) < 0.000002


@pytest.mark.parametrize("value", [None, True, "", "yesterday", {}, 0, "2026-12-20T10:00:00"])
def test_bad_times_are_malformed(value):
    with pytest.raises(MalformedRecord):
        parse_time(value)


def test_the_model_refuses_unknown_classes_naive_times_and_objects():
    base = {
        "activity_id": 1,
        "severity_id": 1,
        "product": "x",
        "log_name": "x",
        "raw": {},
    }
    with pytest.raises(ModelError):
        OcsfEvent(class_uid=9999, time=datetime.now(UTC), **base)
    with pytest.raises(ModelError):
        OcsfEvent(class_uid=PROCESS_ACTIVITY, time=datetime(2026, 1, 1), **base)  # noqa: DTZ001
    with pytest.raises(ModelError):
        OcsfEvent(class_uid=PROCESS_ACTIVITY, time=datetime.now(UTC), objects={"shell": {}}, **base)


def test_suricata_alert_severity_is_inverted():
    record = records("suricata")[0]
    record["alert"]["severity"] = 1
    assert normalise_record("suricata", record)[0].severity_id == SEVERITY_HIGH
