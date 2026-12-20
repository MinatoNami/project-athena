from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

OCSF_VERSION = "1.10.0"

CATEGORY_SYSTEM = 1
CATEGORY_FINDINGS = 2
CATEGORY_NETWORK = 4
CATEGORY_DISCOVERY = 5

CATEGORY_NAMES = {
    CATEGORY_SYSTEM: "System Activity",
    CATEGORY_FINDINGS: "Findings",
    CATEGORY_NETWORK: "Network Activity",
    CATEGORY_DISCOVERY: "Discovery",
}

FILE_SYSTEM_ACTIVITY = 1001
PROCESS_ACTIVITY = 1007
DETECTION_FINDING = 2004
NETWORK_ACTIVITY = 4001
HTTP_ACTIVITY = 4002
DNS_ACTIVITY = 4003
FILE_QUERY = 5007
NETWORK_CONNECTION_QUERY = 5012
PROCESS_QUERY = 5015
SERVICE_QUERY = 5016
USER_QUERY = 5018
LIVE_EVIDENCE_INFO = 5040

CLASSES: dict[int, tuple[str, int]] = {
    FILE_SYSTEM_ACTIVITY: ("File System Activity", CATEGORY_SYSTEM),
    PROCESS_ACTIVITY: ("Process Activity", CATEGORY_SYSTEM),
    DETECTION_FINDING: ("Detection Finding", CATEGORY_FINDINGS),
    NETWORK_ACTIVITY: ("Network Activity", CATEGORY_NETWORK),
    HTTP_ACTIVITY: ("HTTP Activity", CATEGORY_NETWORK),
    DNS_ACTIVITY: ("DNS Activity", CATEGORY_NETWORK),
    FILE_QUERY: ("File Query", CATEGORY_DISCOVERY),
    NETWORK_CONNECTION_QUERY: ("Network Connection Query", CATEGORY_DISCOVERY),
    PROCESS_QUERY: ("Process Query", CATEGORY_DISCOVERY),
    SERVICE_QUERY: ("Service Query", CATEGORY_DISCOVERY),
    USER_QUERY: ("User Query", CATEGORY_DISCOVERY),
    LIVE_EVIDENCE_INFO: ("Live Evidence Info", CATEGORY_DISCOVERY),
}

SEVERITY_UNKNOWN = 0
SEVERITY_INFORMATIONAL = 1
SEVERITY_LOW = 2
SEVERITY_MEDIUM = 3
SEVERITY_HIGH = 4
SEVERITY_CRITICAL = 5
SEVERITY_FATAL = 6
SEVERITY_NAMES = {
    SEVERITY_UNKNOWN: "Unknown",
    SEVERITY_INFORMATIONAL: "Informational",
    SEVERITY_LOW: "Low",
    SEVERITY_MEDIUM: "Medium",
    SEVERITY_HIGH: "High",
    SEVERITY_CRITICAL: "Critical",
    SEVERITY_FATAL: "Fatal",
}

ACTIVITY_OTHER = 99

OBJECT_KEYS = frozenset(
    {
        "device",
        "actor",
        "process",
        "file",
        "src_endpoint",
        "dst_endpoint",
        "connection_info",
        "traffic",
        "query",
        "answers",
        "rcode",
        "http_request",
        "http_response",
        "tls",
        "finding_info",
        "container",
        "query_info",
        "query_result",
        "status",
    }
)


class ModelError(ValueError):
    pass


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _prune(value: Any) -> Any:
    if isinstance(value, dict):
        pruned = {k: _prune(v) for k, v in value.items()}
        return {k: v for k, v in pruned.items() if v not in (None, {}, [], "")}
    if isinstance(value, list):
        return [_prune(v) for v in value if v is not None]
    return value


@dataclass(frozen=True)
class OcsfEvent:
    class_uid: int
    activity_id: int
    severity_id: int
    time: datetime
    product: str
    log_name: str
    raw: dict[str, Any]
    objects: dict[str, Any] = field(default_factory=dict)
    message: str | None = None
    unmapped: dict[str, Any] = field(default_factory=dict)
    vendor: str | None = None

    def __post_init__(self) -> None:
        if self.class_uid not in CLASSES:
            raise ModelError(f"unknown class_uid {self.class_uid}")
        if self.severity_id not in SEVERITY_NAMES and self.severity_id != ACTIVITY_OTHER:
            raise ModelError(f"unknown severity_id {self.severity_id}")
        if self.time.tzinfo is None:
            raise ModelError("event time must be timezone-aware")
        unknown = set(self.objects) - OBJECT_KEYS
        if unknown:
            raise ModelError(f"unknown OCSF objects {sorted(unknown)}")

    @property
    def category_uid(self) -> int:
        return CLASSES[self.class_uid][1]

    @property
    def class_name(self) -> str:
        return CLASSES[self.class_uid][0]

    @property
    def type_uid(self) -> int:
        return self.class_uid * 100 + self.activity_id

    @property
    def utc_time(self) -> datetime:
        return self.time.astimezone(UTC)

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(
            canonical({"product": self.product, "log": self.log_name, "raw": self.raw})
        ).hexdigest()

    def obj(self, name: str) -> dict[str, Any]:
        value = self.objects.get(name)
        return value if isinstance(value, dict) else {}

    @property
    def hostname(self) -> str | None:
        value = self.obj("device").get("hostname")
        return value if isinstance(value, str) and value else None

    def to_ocsf(self) -> dict[str, Any]:
        stamp = self.utc_time
        document: dict[str, Any] = {
            "class_uid": self.class_uid,
            "class_name": self.class_name,
            "category_uid": self.category_uid,
            "category_name": CATEGORY_NAMES[self.category_uid],
            "activity_id": self.activity_id,
            "type_uid": self.type_uid,
            "severity_id": self.severity_id,
            "severity": SEVERITY_NAMES.get(self.severity_id, "Other"),
            "time": int(stamp.timestamp() * 1000),
            "time_dt": stamp.isoformat(),
            "metadata": {
                "version": OCSF_VERSION,
                "log_name": self.log_name,
                "product": {"name": self.product, "vendor_name": self.vendor},
            },
            "message": self.message,
            **self.objects,
        }
        if self.unmapped:
            document["unmapped"] = self.unmapped
        return _prune(document)
