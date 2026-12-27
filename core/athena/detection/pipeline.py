from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sigma.matching import Event, EventLogSource
from sigma.policy.profiles import SafePolicy
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation

from athena.telemetry.model import (
    DNS_ACTIVITY,
    FILE_SYSTEM_ACTIVITY,
    HTTP_ACTIVITY,
    NETWORK_ACTIVITY,
    PROCESS_ACTIVITY,
    PROCESS_QUERY,
)

PIPELINE_NAME = "athena-ocsf-1.10"

PROCESS_LAUNCH = 1
FILE_CREATE = 1
FILE_READ = 2
FILE_UPDATE = 3
FILE_RENAME = 5
FILE_OPEN = 14

MAX_FLAT_KEYS = 512
MAX_VALUE_LENGTH = 8192

PROCESS_FIELDS = {
    "Image": "process.file.path",
    "CommandLine": "process.cmd_line",
    "ProcessId": "process.pid",
    "CurrentDirectory": "process.cwd",
    "User": "actor.user.name",
    "ParentImage": "process.parent_process.file.path",
    "ParentCommandLine": "process.parent_process.cmd_line",
    "ParentProcessId": "process.parent_process.pid",
    "Computer": "device.hostname",
}

FIELD_MAPPINGS: dict[str, dict[str, str]] = {
    "process_creation": dict(PROCESS_FIELDS),
    "network_connection": {
        **PROCESS_FIELDS,
        "DestinationIp": "dst_endpoint.ip",
        "DestinationPort": "dst_endpoint.port",
        "DestinationHostname": "dst_endpoint.hostname",
        "SourceIp": "src_endpoint.ip",
        "SourcePort": "src_endpoint.port",
        "Protocol": "connection_info.protocol_name",
    },
    "dns_query": {
        **PROCESS_FIELDS,
        "QueryName": "query.hostname",
        "QueryType": "query.type",
        "DestinationIp": "dst_endpoint.ip",
        "SourceIp": "src_endpoint.ip",
    },
    "file_event": {**PROCESS_FIELDS, "TargetFilename": "file.path"},
    "file_access": {**PROCESS_FIELDS, "TargetFilename": "file.path"},
    "proxy": {
        "cs-host": "http_request.url.hostname",
        "c-uri": "http_request.url.path",
        "cs-method": "http_request.http_method",
        "c-useragent": "http_request.user_agent",
        "dst_ip": "dst_endpoint.ip",
        "src_ip": "src_endpoint.ip",
        "Computer": "device.hostname",
    },
}

CATEGORIES = tuple(FIELD_MAPPINGS)

LINUX_PRODUCTS = frozenset({"Tetragon", "Falco"})


def category_of(class_uid: int, activity_id: int) -> str | None:
    if class_uid == PROCESS_ACTIVITY and activity_id == PROCESS_LAUNCH:
        return "process_creation"
    if class_uid == PROCESS_QUERY:
        return "process_creation"
    if class_uid == NETWORK_ACTIVITY:
        return "network_connection"
    if class_uid == DNS_ACTIVITY:
        return "dns_query"
    if class_uid == HTTP_ACTIVITY:
        return "proxy"
    if class_uid == FILE_SYSTEM_ACTIVITY:
        if activity_id in (FILE_CREATE, FILE_UPDATE, FILE_RENAME):
            return "file_event"
        if activity_id in (FILE_READ, FILE_OPEN):
            return "file_access"
    return None


def product_of(document: dict[str, Any]) -> str | None:
    os_type = ((document.get("device") or {}).get("os") or {}).get("type")
    if isinstance(os_type, str) and os_type.strip():
        return os_type.strip().lower()
    product = ((document.get("metadata") or {}).get("product") or {}).get("name")
    if product in LINUX_PRODUCTS:
        return "linux"
    return None


def flatten(document: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}

    def put(key: str, value: Any) -> None:
        if len(out) >= MAX_FLAT_KEYS:
            return
        if isinstance(value, str) and len(value) > MAX_VALUE_LENGTH:
            value = value[:MAX_VALUE_LENGTH]
        if key in out:
            existing = out[key]
            out[key] = [*existing, value] if isinstance(existing, list) else [existing, value]
        else:
            out[key] = value

    def walk(prefix: str, value: Any) -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                walk(f"{prefix}.{k}" if prefix else str(k), v)
        elif isinstance(value, list):
            for item in value:
                walk(prefix, item)
        elif value is not None and prefix:
            put(prefix, value)

    walk("", document)
    return out


def ocsf_pipeline() -> ProcessingPipeline:
    items = [
        ProcessingItem(
            identifier=f"athena-ocsf-{category}",
            transformation=FieldMappingTransformation(mapping),
            rule_conditions=[LogsourceCondition(category=category)],
        )
        for category, mapping in FIELD_MAPPINGS.items()
    ]
    return ProcessingPipeline(name=PIPELINE_NAME, priority=20, items=items, policy=SafePolicy)


@dataclass(frozen=True)
class MappedEvent:
    category: str
    product: str | None
    event: Event


def to_sigma_event(document: dict[str, Any], timestamp: datetime) -> MappedEvent | None:
    category = category_of(
        int(document.get("class_uid") or 0), int(document.get("activity_id") or 0)
    )
    if category is None:
        return None
    product = product_of(document)
    return MappedEvent(
        category=category,
        product=product,
        event=Event(
            timestamp=timestamp,
            logsource=EventLogSource(category=category, product=product),
            data=flatten(document),
        ),
    )
