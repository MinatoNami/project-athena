from __future__ import annotations

import re
from typing import Any

from athena.telemetry.model import (
    DETECTION_FINDING,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_INFORMATIONAL,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_UNKNOWN,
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

PRODUCT = "Falco"
VENDOR = "Falco"
FINDING_CREATE = 1

PRIORITY_SEVERITY = {
    "emergency": SEVERITY_CRITICAL,
    "alert": SEVERITY_CRITICAL,
    "critical": SEVERITY_CRITICAL,
    "error": SEVERITY_HIGH,
    "warning": SEVERITY_MEDIUM,
    "notice": SEVERITY_LOW,
    "informational": SEVERITY_INFORMATIONAL,
    "info": SEVERITY_INFORMATIONAL,
    "debug": SEVERITY_INFORMATIONAL,
}

_TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def normalise(record: dict[str, Any], hint: str | None = None) -> list[OcsfEvent]:
    rule = text(record.get("rule"))
    if rule is None:
        raise MalformedRecord("falco alert has no rule")
    priority = (text(record.get("priority")) or "").lower()
    fields = optional_dict(record.get("output_fields"))
    stamp = record.get("time")
    if stamp is None:
        stamp = fields.get("evt.time")
    tags = [t for t in record.get("tags") or [] if isinstance(t, str)]

    process = {
        "pid": integer(fields.get("proc.pid")),
        "name": text(fields.get("proc.name")),
        "cmd_line": text(fields.get("proc.cmdline")),
        "file": {"path": text(fields.get("proc.exepath"))} if fields.get("proc.exepath") else None,
        "parent_process": (
            {"name": text(fields.get("proc.pname")), "pid": integer(fields.get("proc.ppid"))}
            if fields.get("proc.pname") or fields.get("proc.ppid")
            else None
        ),
    }
    objects: dict[str, Any] = {
        "finding_info": {
            "uid": text(record.get("uuid")),
            "title": rule,
            "desc": text(record.get("output")),
            "types": tags or None,
            "attacks": [{"technique": {"uid": t}} for t in tags if _TECHNIQUE.match(t)] or None,
        },
        "process": process,
    }
    host = text(record.get("hostname"))
    if host:
        objects["device"] = {"hostname": host}
    user = {
        "name": text(fields.get("user.name")),
        "uid": text(fields.get("user.uid")),
        "loginuid": integer(fields.get("user.loginuid")),
    }
    if any(v is not None for v in user.values()):
        objects["actor"] = {"user": user}
    fd_name = text(fields.get("fd.name"))
    if fd_name and fd_name.startswith("/"):
        objects["file"] = {"path": fd_name, "name": fd_name.rsplit("/", 1)[-1]}
    if fields.get("fd.sip") or fields.get("fd.cip"):
        objects["src_endpoint"] = endpoint(fields.get("fd.cip"), fields.get("fd.cport"))
        objects["dst_endpoint"] = endpoint(fields.get("fd.sip"), fields.get("fd.sport"))
    container_id = text(fields.get("container.id"))
    if container_id and container_id != "host":
        objects["container"] = {
            "uid": container_id,
            "name": text(fields.get("container.name")),
            "image": {"name": text(fields.get("container.image.repository"))},
        }

    return [
        OcsfEvent(
            product=PRODUCT,
            vendor=VENDOR,
            log_name=f"falco.{text(record.get('source')) or 'syscall'}",
            class_uid=DETECTION_FINDING,
            activity_id=FINDING_CREATE,
            severity_id=PRIORITY_SEVERITY.get(priority, SEVERITY_UNKNOWN),
            time=parse_time(stamp),
            raw=record,
            objects=objects,
            message=text(record.get("output")),
            unmapped={"priority": text(record.get("priority")), "output_fields": fields},
        )
    ]
