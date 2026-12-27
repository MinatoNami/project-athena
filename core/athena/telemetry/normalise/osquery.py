from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from athena.telemetry.model import (
    FILE_QUERY,
    LIVE_EVIDENCE_INFO,
    NETWORK_CONNECTION_QUERY,
    PROCESS_QUERY,
    SERVICE_QUERY,
    SEVERITY_INFORMATIONAL,
    USER_QUERY,
    OcsfEvent,
)
from athena.telemetry.normalise._common import (
    MalformedRecord,
    endpoint,
    integer,
    optional_dict,
    parse_time,
    text,
)

PRODUCT = "osquery"
VENDOR = "osquery"
QUERY = 1
RESULT_EXISTS = 1
RESULT_ABSENT = 3
MAX_SNAPSHOT_ROWS = 2000

CLASS_BY_TABLE = (
    (("listening_ports", "process_open_sockets", "socket"), NETWORK_CONNECTION_QUERY),
    (("process",), PROCESS_QUERY),
    (("systemd_units", "services", "service", "launchd"), SERVICE_QUERY),
    (("users", "logged_in_users", "user"), USER_QUERY),
    (("file", "hash", "authorized_keys", "crontab"), FILE_QUERY),
)


def _query_class(name: str) -> int:
    lowered = name.lower()
    for needles, class_uid in CLASS_BY_TABLE:
        if any(needle in lowered for needle in needles):
            return class_uid
    return LIVE_EVIDENCE_INFO


def _columns(row: Any) -> dict[str, Any]:
    if not isinstance(row, dict):
        raise MalformedRecord("osquery row is not an object")
    return {str(k): v for k, v in row.items()}


def _objects(class_uid: int, row: dict[str, Any]) -> dict[str, Any]:
    objects: dict[str, Any] = {}
    if class_uid in (PROCESS_QUERY, NETWORK_CONNECTION_QUERY) and (
        "pid" in row or "cmdline" in row
    ):
        objects["process"] = {
            "pid": integer(row.get("pid")),
            "name": text(row.get("name")),
            "cmd_line": text(row.get("cmdline")),
            "file": {"path": text(row.get("path"))} if row.get("path") else None,
            "user": {"uid": text(row.get("uid"))} if row.get("uid") not in (None, "") else None,
        }
    if class_uid == NETWORK_CONNECTION_QUERY:
        objects["src_endpoint"] = endpoint(
            row.get("local_address") or row.get("address"), row.get("local_port") or row.get("port")
        )
        objects["dst_endpoint"] = endpoint(row.get("remote_address"), row.get("remote_port"))
    if class_uid == FILE_QUERY and row.get("path"):
        objects["file"] = {
            "path": text(row.get("path")),
            "hashes": [{"algorithm": "SHA-256", "value": text(row.get("sha256"))}]
            if row.get("sha256")
            else None,
            "size": integer(row.get("size")),
        }
    if class_uid == USER_QUERY and (row.get("username") or row.get("user")):
        objects["actor"] = {
            "user": {
                "name": text(row.get("username") or row.get("user")),
                "uid": text(row.get("uid")),
            }
        }
    return objects


def _event(
    header: dict[str, Any], row: dict[str, Any], *, action: str, raw: dict[str, Any]
) -> OcsfEvent:
    name = text(header.get("name"))
    if name is None:
        raise MalformedRecord("osquery result has no query name")
    stamp = header.get("unixTime")
    if stamp is None:
        stamp = header.get("calendarTime")
    class_uid = _query_class(name)
    objects = _objects(class_uid, row)
    host = text(header.get("hostIdentifier"))
    if host:
        objects["device"] = {"hostname": host}
    objects["query_info"] = {"name": name, "uid": text(header.get("counter"))}
    objects["query_result"] = RESULT_ABSENT if action == "removed" else RESULT_EXISTS
    return OcsfEvent(
        product=PRODUCT,
        vendor=VENDOR,
        log_name=f"osquery.{'snapshot' if action == 'snapshot' else 'differential'}",
        class_uid=class_uid,
        activity_id=QUERY,
        severity_id=SEVERITY_INFORMATIONAL,
        time=parse_time(_parse_calendar(stamp)),
        raw=raw,
        objects=objects,
        unmapped={
            "action": action,
            "columns": row,
            "decorations": optional_dict(header.get("decorations")) or None,
            "epoch": integer(header.get("epoch")),
        },
    )


def _parse_calendar(stamp: Any) -> Any:
    if isinstance(stamp, str) and stamp.endswith(" UTC"):
        try:
            parsed = datetime.strptime(stamp, "%a %b %d %H:%M:%S %Y UTC")
            return parsed.replace(tzinfo=UTC).isoformat()
        except ValueError as exc:
            raise MalformedRecord("osquery calendarTime is not parseable") from exc
    return stamp


def normalise(record: dict[str, Any], hint: str | None = None) -> list[OcsfEvent]:
    header = {k: v for k, v in record.items() if k not in ("snapshot", "diffResults", "columns")}
    if "snapshot" in record:
        rows = record["snapshot"]
        if not isinstance(rows, list):
            raise MalformedRecord("osquery snapshot is not a list")
        if len(rows) > MAX_SNAPSHOT_ROWS:
            raise MalformedRecord(f"osquery snapshot has more than {MAX_SNAPSHOT_ROWS} rows")
        return [
            _event(header, row, action="snapshot", raw={**header, "snapshot_row": row})
            for row in (_columns(r) for r in rows)
        ]
    if "diffResults" in record:
        diff = optional_dict(record["diffResults"])
        events: list[OcsfEvent] = []
        for action in ("added", "removed"):
            rows = diff.get(action) or []
            if not isinstance(rows, list):
                raise MalformedRecord(f"osquery diffResults.{action} is not a list")
            for row in rows:
                columns = _columns(row)
                events.append(
                    _event(header, columns, action=action, raw={**header, action: columns})
                )
        if len(events) > MAX_SNAPSHOT_ROWS:
            raise MalformedRecord(f"osquery diff has more than {MAX_SNAPSHOT_ROWS} rows")
        return events
    if "columns" in record:
        action = text(record.get("action"))
        if action not in ("added", "removed"):
            raise MalformedRecord("unsupported osquery action")
        return [_event(header, _columns(record["columns"]), action=action, raw=record)]
    raise MalformedRecord("osquery record is neither differential nor snapshot")
