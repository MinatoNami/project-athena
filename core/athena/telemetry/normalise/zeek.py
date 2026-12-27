from __future__ import annotations

from typing import Any

from athena.telemetry.model import (
    DETECTION_FINDING,
    DNS_ACTIVITY,
    HTTP_ACTIVITY,
    NETWORK_ACTIVITY,
    SEVERITY_INFORMATIONAL,
    SEVERITY_MEDIUM,
    OcsfEvent,
)
from athena.telemetry.normalise._common import (
    MalformedRecord,
    endpoint,
    integer,
    number,
    parse_time,
    text,
)
from athena.telemetry.normalise.suricata import HTTP_METHODS

PRODUCT = "Zeek"
VENDOR = "Zeek"

NETWORK_RESET = 3
NETWORK_FAIL = 4
NETWORK_REFUSE = 5
NETWORK_TRAFFIC = 6
DNS_QUERY = 1
DNS_RESPONSE = 2

CONN_STATE_ACTIVITY = {
    "REJ": NETWORK_REFUSE,
    "S0": NETWORK_FAIL,
    "RSTO": NETWORK_RESET,
    "RSTR": NETWORK_RESET,
    "RSTOS0": NETWORK_RESET,
    "RSTRH": NETWORK_RESET,
}


def _strings(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [s for s in (text(v) for v in value) if s is not None]


def _base(record: dict[str, Any]) -> dict[str, Any]:
    objects: dict[str, Any] = {
        "src_endpoint": endpoint(record.get("id.orig_h"), record.get("id.orig_p")),
        "dst_endpoint": endpoint(record.get("id.resp_h"), record.get("id.resp_p")),
        "connection_info": {
            "uid": text(record.get("uid")),
            "protocol_name": text(record.get("proto")),
        },
    }
    sensor = text(record.get("_system_name"))
    if sensor:
        objects["device"] = {"hostname": sensor}
    return objects


def _event(record: dict[str, Any], kind: str, **kwargs: Any) -> OcsfEvent:
    kwargs.setdefault("severity_id", SEVERITY_INFORMATIONAL)
    return OcsfEvent(
        product=PRODUCT,
        vendor=VENDOR,
        log_name=f"zeek.{kind}",
        time=parse_time(record.get("ts")),
        raw=record,
        **kwargs,
    )


def _conn(record: dict[str, Any]) -> OcsfEvent:
    objects = _base(record)
    objects["traffic"] = {
        "bytes_out": integer(record.get("orig_bytes")),
        "bytes_in": integer(record.get("resp_bytes")),
        "packets_out": integer(record.get("orig_pkts")),
        "packets_in": integer(record.get("resp_pkts")),
    }
    state = text(record.get("conn_state"))
    return _event(
        record,
        "conn",
        class_uid=NETWORK_ACTIVITY,
        activity_id=CONN_STATE_ACTIVITY.get(state or "", NETWORK_TRAFFIC),
        objects=objects,
        unmapped={
            "service": text(record.get("service")),
            "conn_state": state,
            "duration": number(record.get("duration")),
            "history": text(record.get("history")),
        },
    )


def _dns(record: dict[str, Any]) -> OcsfEvent:
    query = text(record.get("query"))
    if query is None:
        raise MalformedRecord("zeek dns record has no query")
    objects = _base(record)
    objects["query"] = {
        "hostname": query,
        "type": text(record.get("qtype_name")),
        "uid": text(record.get("trans_id")),
    }
    ttls = record.get("TTLs") if isinstance(record.get("TTLs"), list) else []
    objects["answers"] = [
        {"rdata": answer, "ttl": integer(ttls[i]) if i < len(ttls) else None}
        for i, answer in enumerate(_strings(record.get("answers")))
    ] or None
    rcode = text(record.get("rcode_name"))
    if rcode:
        objects["rcode"] = rcode
    return _event(
        record,
        "dns",
        class_uid=DNS_ACTIVITY,
        activity_id=DNS_RESPONSE if rcode else DNS_QUERY,
        objects=objects,
        message=query,
    )


def _http(record: dict[str, Any]) -> OcsfEvent:
    objects = _base(record)
    method = (text(record.get("method")) or "").upper()
    objects["http_request"] = {
        "http_method": method or None,
        "user_agent": text(record.get("user_agent")),
        "referrer": text(record.get("referrer")),
        "version": text(record.get("version")),
        "url": {"hostname": text(record.get("host")), "path": text(record.get("uri"))},
        "length": integer(record.get("request_body_len")),
    }
    objects["http_response"] = {
        "code": integer(record.get("status_code")),
        "status": text(record.get("status_msg")),
        "length": integer(record.get("response_body_len")),
    }
    return _event(
        record,
        "http",
        class_uid=HTTP_ACTIVITY,
        activity_id=HTTP_METHODS.get(method, 99),
        objects=objects,
    )


def _ssl(record: dict[str, Any]) -> OcsfEvent:
    objects = _base(record)
    objects["tls"] = {
        "version": text(record.get("version")),
        "cipher": text(record.get("cipher")),
        "sni": text(record.get("server_name")),
        "certificate": {
            "subject": text(record.get("subject")),
            "issuer": text(record.get("issuer")),
        },
        "ja3_hash": {"value": text(record.get("ja3"))} if record.get("ja3") else None,
    }
    return _event(
        record,
        "ssl",
        class_uid=NETWORK_ACTIVITY,
        activity_id=NETWORK_TRAFFIC,
        objects=objects,
        unmapped={
            "established": record.get("established")
            if isinstance(record.get("established"), bool)
            else None,
            "validation_status": text(record.get("validation_status")),
        },
    )


def _notice(record: dict[str, Any]) -> OcsfEvent:
    note = text(record.get("note"))
    if note is None:
        raise MalformedRecord("zeek notice has no note")
    objects = _base(record)
    if objects["src_endpoint"] is None:
        objects["src_endpoint"] = endpoint(record.get("src"))
    if objects["dst_endpoint"] is None:
        objects["dst_endpoint"] = endpoint(record.get("dst"), record.get("p"))
    objects["finding_info"] = {
        "uid": text(record.get("fuid")) or text(record.get("uid")),
        "title": note,
        "desc": text(record.get("msg")),
        "types": [note.split("::", 1)[0]],
    }
    return _event(
        record,
        "notice",
        class_uid=DETECTION_FINDING,
        activity_id=1,
        severity_id=SEVERITY_MEDIUM,
        objects=objects,
        message=text(record.get("msg")),
        unmapped={"sub": text(record.get("sub")), "actions": _strings(record.get("actions"))},
    )


KINDS = {"conn": _conn, "dns": _dns, "http": _http, "ssl": _ssl, "notice": _notice}


def normalise(record: dict[str, Any], hint: str | None = None) -> list[OcsfEvent]:
    kind = text(record.get("_path")) or hint
    build = KINDS.get(kind or "")
    if build is None:
        raise MalformedRecord("unsupported zeek log")
    return [build(record)]
