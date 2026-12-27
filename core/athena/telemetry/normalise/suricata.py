from __future__ import annotations

from typing import Any

from athena.telemetry.model import (
    DETECTION_FINDING,
    DNS_ACTIVITY,
    HTTP_ACTIVITY,
    NETWORK_ACTIVITY,
    SEVERITY_HIGH,
    SEVERITY_INFORMATIONAL,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    OcsfEvent,
)
from athena.telemetry.normalise._common import (
    MalformedRecord,
    endpoint,
    integer,
    optional_dict,
    parse_time,
    require_dict,
    text,
)

PRODUCT = "Suricata"
VENDOR = "OISF"

ALERT_SEVERITY = {1: SEVERITY_HIGH, 2: SEVERITY_MEDIUM, 3: SEVERITY_LOW}
HTTP_METHODS = {
    "CONNECT": 1,
    "DELETE": 2,
    "GET": 3,
    "HEAD": 4,
    "OPTIONS": 5,
    "POST": 6,
    "PUT": 7,
    "TRACE": 8,
}
DNS_QUERY = 1
DNS_RESPONSE = 2
NETWORK_CLOSE = 2
NETWORK_TRAFFIC = 6


def _base(record: dict[str, Any]) -> dict[str, Any]:
    objects: dict[str, Any] = {
        "src_endpoint": endpoint(record.get("src_ip"), record.get("src_port")),
        "dst_endpoint": endpoint(record.get("dest_ip"), record.get("dest_port")),
        "connection_info": {
            "protocol_name": (text(record.get("proto")) or "").lower() or None,
            "uid": text(record.get("flow_id")),
            "direction": text(record.get("direction")),
        },
    }
    host = text(record.get("host"))
    if host:
        objects["device"] = {"hostname": host, "interface_name": text(record.get("in_iface"))}
    return objects


def _event(record: dict[str, Any], kind: str, **kwargs: Any) -> OcsfEvent:
    kwargs.setdefault("severity_id", SEVERITY_INFORMATIONAL)
    return OcsfEvent(
        product=PRODUCT,
        vendor=VENDOR,
        log_name=f"eve.{kind}",
        time=parse_time(record.get("timestamp")),
        raw=record,
        **kwargs,
    )


def _alert(record: dict[str, Any]) -> OcsfEvent:
    alert = require_dict(record.get("alert"), "alert")
    signature = text(alert.get("signature"))
    if signature is None:
        raise MalformedRecord("suricata alert has no signature")
    objects = _base(record)
    objects["finding_info"] = {
        "uid": text(alert.get("signature_id")),
        "title": signature,
        "types": [c for c in [text(alert.get("category"))] if c] or None,
    }
    http = optional_dict(record.get("http"))
    if http:
        objects["http_request"] = _http_request(http)
    return _event(
        record,
        "alert",
        class_uid=DETECTION_FINDING,
        activity_id=1,
        severity_id=ALERT_SEVERITY.get(integer(alert.get("severity")) or 0, SEVERITY_INFORMATIONAL),
        objects=objects,
        message=signature,
        unmapped={
            "action": text(alert.get("action")),
            "gid": integer(alert.get("gid")),
            "rev": integer(alert.get("rev")),
        },
    )


def _dns(record: dict[str, Any]) -> OcsfEvent:
    dns = require_dict(record.get("dns"), "dns")
    objects = _base(record)
    kind = (text(dns.get("type")) or "").lower()
    queries = dns.get("queries") if isinstance(dns.get("queries"), list) else []
    first = optional_dict(queries[0]) if queries else {}
    hostname = text(dns.get("rrname")) or text(first.get("rrname"))
    if hostname is None:
        raise MalformedRecord("suricata dns record has no rrname")
    objects["query"] = {
        "hostname": hostname,
        "type": text(dns.get("rrtype")) or text(first.get("rrtype")),
        "uid": text(dns.get("id")),
    }
    answers = dns.get("answers") if isinstance(dns.get("answers"), list) else []
    objects["answers"] = [
        {
            "rdata": text(optional_dict(a).get("rdata")),
            "type": text(optional_dict(a).get("rrtype")),
            "ttl": integer(optional_dict(a).get("ttl")),
        }
        for a in answers
    ] or None
    rcode = text(dns.get("rcode"))
    if rcode:
        objects["rcode"] = rcode
    response = kind in ("answer", "response") or rcode is not None
    return _event(
        record,
        "dns",
        class_uid=DNS_ACTIVITY,
        activity_id=DNS_RESPONSE if response else DNS_QUERY,
        objects=objects,
        message=hostname,
    )


def _http_request(http: dict[str, Any]) -> dict[str, Any]:
    return {
        "http_method": text(http.get("http_method")),
        "user_agent": text(http.get("http_user_agent")),
        "referrer": text(http.get("http_refer")),
        "version": text(http.get("protocol")),
        "url": {"hostname": text(http.get("hostname")), "path": text(http.get("url"))},
    }


def _http(record: dict[str, Any]) -> OcsfEvent:
    http = require_dict(record.get("http"), "http")
    objects = _base(record)
    objects["http_request"] = _http_request(http)
    objects["http_response"] = {
        "code": integer(http.get("status")),
        "length": integer(http.get("length")),
        "content_type": text(http.get("http_content_type")),
    }
    method = (text(http.get("http_method")) or "").upper()
    return _event(
        record,
        "http",
        class_uid=HTTP_ACTIVITY,
        activity_id=HTTP_METHODS.get(method, 99),
        objects=objects,
    )


def _flow(record: dict[str, Any]) -> OcsfEvent:
    flow = require_dict(record.get("flow"), "flow")
    objects = _base(record)
    objects["traffic"] = {
        "packets_out": integer(flow.get("pkts_toserver")),
        "packets_in": integer(flow.get("pkts_toclient")),
        "bytes_out": integer(flow.get("bytes_toserver")),
        "bytes_in": integer(flow.get("bytes_toclient")),
    }
    closed = (text(flow.get("state")) or "").lower() == "closed"
    return _event(
        record,
        "flow",
        class_uid=NETWORK_ACTIVITY,
        activity_id=NETWORK_CLOSE if closed else NETWORK_TRAFFIC,
        objects=objects,
        unmapped={
            "app_proto": text(record.get("app_proto")),
            "state": text(flow.get("state")),
            "reason": text(flow.get("reason")),
            "start": text(flow.get("start")),
            "end": text(flow.get("end")),
            "alerted": flow.get("alerted") if isinstance(flow.get("alerted"), bool) else None,
        },
    )


KINDS = {"alert": _alert, "dns": _dns, "http": _http, "flow": _flow}


def normalise(record: dict[str, Any], hint: str | None = None) -> list[OcsfEvent]:
    kind = text(record.get("event_type"))
    build = KINDS.get(kind or "")
    if build is None:
        raise MalformedRecord("unsupported suricata event_type")
    return [build(record)]
