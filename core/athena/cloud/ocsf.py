from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

COMPLIANCE_FINDING = 2003
DETECTION_FINDING = 2004
ACCEPTED_CLASSES = frozenset({COMPLIANCE_FINDING, DETECTION_FINDING})

FAIL = "FAIL"
PASS = "PASS"  # noqa: S105
MANUAL = "MANUAL"
UNKNOWN = "UNKNOWN"

SEVERITY_BY_ID = {
    1: "informational",
    2: "low",
    3: "medium",
    4: "high",
    5: "critical",
    6: "critical",
}
SEVERITY_BY_NAME = {
    "informational": "informational",
    "info": "informational",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
    "fatal": "critical",
}

_CHECK_ID = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,199}$")


class RecordRejected(ValueError):
    pass


@dataclass(frozen=True)
class CloudResource:
    uid: str
    name: str
    region: str | None
    service: str | None
    type: str | None
    metadata: dict[str, Any] = field(default_factory=dict, compare=False, hash=False)


@dataclass(frozen=True)
class ProwlerResult:
    check_id: str
    status: str
    severity: str
    title: str
    provider: str | None
    account_uid: str | None
    resource: CloudResource
    status_detail: str
    risk: str
    remediation: str
    references: tuple[str, ...]
    class_uid: int


def _text(value: Any, limit: int) -> str:
    return value.strip()[:limit] if isinstance(value, str) else ""


def _status(record: dict[str, Any]) -> str:
    code = record.get("status_code")
    if isinstance(code, str) and code.strip().upper() in (FAIL, PASS, MANUAL):
        return code.strip().upper()
    return UNKNOWN


def _severity(record: dict[str, Any]) -> str:
    severity_id = record.get("severity_id")
    if isinstance(severity_id, int) and severity_id in SEVERITY_BY_ID:
        return SEVERITY_BY_ID[severity_id]
    name = record.get("severity")
    if isinstance(name, str) and name.strip().lower() in SEVERITY_BY_NAME:
        return SEVERITY_BY_NAME[name.strip().lower()]
    return "medium"


def _resource(record: dict[str, Any]) -> CloudResource:
    resources = record.get("resources")
    if not isinstance(resources, list) or not resources or not isinstance(resources[0], dict):
        raise RecordRejected("no resource")
    first = resources[0]
    uid = _text(first.get("uid"), 2048)
    if not uid:
        raise RecordRejected("resource has no uid")
    group = first.get("group") if isinstance(first.get("group"), dict) else {}
    data = first.get("data") if isinstance(first.get("data"), dict) else {}
    metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    return CloudResource(
        uid=uid,
        name=_text(first.get("name"), 300) or uid[-300:],
        region=_text(first.get("region"), 64) or None,
        service=_text(group.get("name"), 64) or None,
        type=_text(first.get("type"), 128) or None,
        metadata=metadata,
    )


def parse_record(record: dict[str, Any]) -> ProwlerResult:
    class_uid = record.get("class_uid")
    if class_uid not in ACCEPTED_CLASSES:
        raise RecordRejected("unsupported class")
    metadata = record.get("metadata") if isinstance(record.get("metadata"), dict) else {}
    check_id = _text(metadata.get("event_code"), 200).lower()
    if not _CHECK_ID.fullmatch(check_id):
        raise RecordRejected("no usable check id")
    info = record.get("finding_info") if isinstance(record.get("finding_info"), dict) else {}
    cloud = record.get("cloud") if isinstance(record.get("cloud"), dict) else {}
    account = cloud.get("account") if isinstance(cloud.get("account"), dict) else {}
    remediation = record.get("remediation") if isinstance(record.get("remediation"), dict) else {}
    references = remediation.get("references")
    return ProwlerResult(
        check_id=check_id,
        status=_status(record),
        severity=_severity(record),
        title=_text(info.get("title"), 300) or check_id,
        provider=_text(cloud.get("provider"), 16).lower() or None,
        account_uid=_text(account.get("uid"), 128) or None,
        resource=_resource(record),
        status_detail=_text(record.get("status_detail"), 1000),
        risk=_text(record.get("risk_details"), 1000),
        remediation=_text(remediation.get("desc"), 1000),
        references=tuple(
            _text(r, 500)
            for r in (references if isinstance(references, list) else [])[:10]
            if isinstance(r, str)
        ),
        class_uid=class_uid,
    )
