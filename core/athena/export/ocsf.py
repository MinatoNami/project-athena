from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from athena import __version__
from athena.db.models import VULNERABILITY, Asset, Component, Finding, Node, Vulnerability
from athena.export.cyclonedx import component_purl
from athena.findings.kinds import (
    APPLICATION_SECURITY_POSTURE_FINDING,
    COMPLIANCE_FINDING,
    DATA_SECURITY_FINDING,
    DETECTION_FINDING,
    INCIDENT_FINDING,
    VULNERABILITY_FINDING,
)

OCSF_VERSION = "1.10.0"
FINDINGS_CATEGORY_UID = 2

CLASS_NAMES = {
    VULNERABILITY_FINDING: "Vulnerability Finding",
    COMPLIANCE_FINDING: "Compliance Finding",
    DETECTION_FINDING: "Detection Finding",
    INCIDENT_FINDING: "Incident Finding",
    DATA_SECURITY_FINDING: "Data Security Finding",
    APPLICATION_SECURITY_POSTURE_FINDING: "Application Security Posture Finding",
}

ACTIVITY_CREATE = 1
ACTIVITY_UPDATE = 2
ACTIVITY_CLOSE = 3
ACTIVITY_NAMES = {ACTIVITY_CREATE: "Create", ACTIVITY_UPDATE: "Update", ACTIVITY_CLOSE: "Close"}

SEVERITY_IDS = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
SEVERITY_NAMES = {0: "Unknown", 1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}

STATUS_NEW = 1
STATUS_IN_PROGRESS = 2
STATUS_SUPPRESSED = 3
STATUS_RESOLVED = 4
STATUS_NAMES = {
    STATUS_NEW: "New",
    STATUS_IN_PROGRESS: "In Progress",
    STATUS_SUPPRESSED: "Suppressed",
    STATUS_RESOLVED: "Resolved",
}

STATE_STATUS = {
    "discovered": STATUS_NEW,
    "no_fix_available": STATUS_NEW,
    "regressed": STATUS_NEW,
    "investigating": STATUS_IN_PROGRESS,
    "confirmed": STATUS_IN_PROGRESS,
    "remediation_found": STATUS_IN_PROGRESS,
    "patch_prepared": STATUS_IN_PROGRESS,
    "awaiting_approval": STATUS_IN_PROGRESS,
    "remediating": STATUS_IN_PROGRESS,
    "verifying": STATUS_IN_PROGRESS,
    "false_positive": STATUS_SUPPRESSED,
    "accepted_risk": STATUS_SUPPRESSED,
    "deferred": STATUS_SUPPRESSED,
    "resolved": STATUS_RESOLVED,
    "mitigated": STATUS_RESOLVED,
}

INCIDENT_STATUS_NEW = 1
INCIDENT_STATUS_IN_PROGRESS = 2
INCIDENT_STATUS_RESOLVED = 4
INCIDENT_STATUS_CLOSED = 5
INCIDENT_STATUS_NAMES = {
    INCIDENT_STATUS_NEW: "New",
    INCIDENT_STATUS_IN_PROGRESS: "In Progress",
    3: "On Hold",
    INCIDENT_STATUS_RESOLVED: "Resolved",
    INCIDENT_STATUS_CLOSED: "Closed",
}
INCIDENT_STATUS = {
    STATUS_NEW: INCIDENT_STATUS_NEW,
    STATUS_IN_PROGRESS: INCIDENT_STATUS_IN_PROGRESS,
    STATUS_SUPPRESSED: INCIDENT_STATUS_CLOSED,
    STATUS_RESOLVED: INCIDENT_STATUS_RESOLVED,
}

COMPLIANCE_FAIL = 3
DETECTION_SYSTEM_DEVELOPER_SECURITY = 11
DETECTION_SYSTEM_ENDPOINT = 1

BASE_FIELDS: dict[str, type | tuple[type, ...]] = {
    "activity_id": int,
    "activity_name": str,
    "category_uid": int,
    "category_name": str,
    "class_uid": int,
    "class_name": str,
    "type_uid": int,
    "type_name": str,
    "severity_id": int,
    "severity": str,
    "status_id": int,
    "status": str,
    "time": int,
    "metadata": dict,
}
METADATA_FIELDS: dict[str, type | tuple[type, ...]] = {"version": str, "product": dict}
FINDING_INFO_FIELDS: dict[str, type | tuple[type, ...]] = {
    "uid": str,
    "title": str,
    "first_seen_time": int,
    "last_seen_time": int,
}
CLASS_FIELDS: dict[int, dict[str, type | tuple[type, ...]]] = {
    VULNERABILITY_FINDING: {"finding_info": dict, "vulnerabilities": list, "resources": list},
    COMPLIANCE_FINDING: {"finding_info": dict, "compliance": dict, "resources": list},
    DETECTION_FINDING: {"finding_info": dict, "evidences": list, "resources": list},
    INCIDENT_FINDING: {"finding_info_list": list},
    DATA_SECURITY_FINDING: {"finding_info": dict, "data_security": dict, "resources": list},
    APPLICATION_SECURITY_POSTURE_FINDING: {
        "finding_info": dict,
        "compliance": dict,
        "resources": list,
    },
}
VULNERABILITY_FIELDS: dict[str, type | tuple[type, ...]] = {
    "title": str,
    "severity": str,
    "affected_packages": list,
    "is_fix_available": bool,
}


def _ms(moment: datetime | None) -> int:
    return int((moment or datetime.now(UTC)).timestamp() * 1000)


def _severity_id(name: str | None) -> int:
    return SEVERITY_IDS.get((name or "").lower(), 0)


def cvss_version(vector: str | None) -> str | None:
    if not vector:
        return None
    if vector.startswith("CVSS:"):
        version = vector.split("/", 1)[0].removeprefix("CVSS:")
        return version or None
    if vector.startswith("AV:"):
        return "2.0"
    return None


def _activity_id(status_id: int, state: str) -> int:
    if status_id == STATUS_RESOLVED:
        return ACTIVITY_CLOSE
    if state == "discovered":
        return ACTIVITY_CREATE
    return ACTIVITY_UPDATE


def _asset_resource(asset: Asset) -> dict[str, Any]:
    return {"uid": str(asset.id), "name": asset.display_name, "type": asset.kind}


def _resources(finding: Finding, asset: Asset | None, node: Node | None) -> list[dict[str, Any]]:
    resources: list[dict[str, Any]] = []
    if asset is not None:
        resources.append(_asset_resource(asset))
    if node is not None:
        resources.append({"uid": str(node.id), "name": node.display_name, "type": "node"})
    if finding.cloud_resource_ref:
        resources.append({"uid": finding.cloud_resource_ref, "type": "cloud_resource"})
    if finding.identity_ref:
        resources.append({"uid": finding.identity_ref, "type": "identity"})
    return resources


def _envelope(
    finding: Finding, *, class_uid: int, severity: str | None, title: str
) -> dict[str, Any]:
    status_id = STATE_STATUS.get(finding.state, 99)
    activity_id = _activity_id(status_id, finding.state)
    severity_id = _severity_id(severity)
    class_name = CLASS_NAMES[class_uid]
    return {
        "activity_id": activity_id,
        "activity_name": ACTIVITY_NAMES[activity_id],
        "category_uid": FINDINGS_CATEGORY_UID,
        "category_name": "Findings",
        "class_uid": class_uid,
        "class_name": class_name,
        "type_uid": class_uid * 100 + activity_id,
        "type_name": f"{class_name}: {ACTIVITY_NAMES[activity_id]}",
        "severity_id": severity_id,
        "severity": SEVERITY_NAMES[severity_id],
        "status_id": status_id,
        "status": STATUS_NAMES.get(status_id, "Other"),
        "time": _ms(finding.last_evaluated_at),
        "metadata": {
            "version": OCSF_VERSION,
            "product": {"name": "Athena", "vendor_name": "Athena", "version": __version__},
            "uid": str(finding.id),
        },
        "finding_info": {
            "uid": str(finding.id),
            "title": title,
            "types": [finding.kind],
            "created_time": _ms(finding.first_seen),
            "first_seen_time": _ms(finding.first_seen),
            "last_seen_time": _ms(finding.last_evaluated_at),
            "modified_time": _ms(finding.state_changed_at),
        },
        "unmapped": {"athena_state": finding.state, "athena_kind": finding.kind},
    }


def vulnerability_event(
    finding: Finding, vulnerability: Vulnerability, asset: Asset, component: Component
) -> dict[str, Any]:
    severity = finding.risk_band or vulnerability.severity
    title = vulnerability.summary or vulnerability.id
    event = _envelope(finding, class_uid=VULNERABILITY_FINDING, severity=severity, title=title)
    package: dict[str, Any] = {"name": component.name, "version": component.version}
    if purl := component_purl(component):
        package["purl"] = purl
    if finding.fixed_version:
        package["fixed_in_version"] = finding.fixed_version
    cve: dict[str, Any] = {"uid": vulnerability.id}
    version = cvss_version(vulnerability.cvss_vector)
    if vulnerability.cvss_score is not None and version is not None:
        cve["cvss"] = [
            {
                "base_score": float(vulnerability.cvss_score),
                "version": version,
                "vector_string": vulnerability.cvss_vector,
            }
        ]
    if vulnerability.epss_score is not None:
        cve["epss"] = {
            "score": str(vulnerability.epss_score),
            **(
                {"percentile": vulnerability.epss_percentile}
                if vulnerability.epss_percentile is not None
                else {}
            ),
        }
    item: dict[str, Any] = {
        "cve": cve,
        "title": title,
        "desc": vulnerability.details or vulnerability.summary or vulnerability.id,
        "severity": SEVERITY_NAMES[_severity_id(vulnerability.severity)],
        "affected_packages": [package],
        "is_fix_available": finding.fixed_version is not None,
        "is_exploit_available": bool(vulnerability.exploit_public or vulnerability.kev),
    }
    if vulnerability.cwe:
        cve["related_cwes"] = [{"uid": uid} for uid in vulnerability.cwe]
    event["vulnerabilities"] = [item]
    event["resources"] = [_asset_resource(asset)]
    event["unmapped"].update(
        {
            "kev": vulnerability.kev,
            "malicious": vulnerability.malicious,
            "match_method": finding.match_method,
            "match_confidence": finding.match_confidence,
            "risk_score": finding.risk_score,
            "cvss_score": vulnerability.cvss_score,
        }
    )
    return event


def generic_event(finding: Finding, asset: Asset | None, node: Node | None) -> dict[str, Any]:
    event = _envelope(
        finding,
        class_uid=finding.class_uid,
        severity=finding.severity,
        title=finding.title or finding.kind,
    )
    detail = finding.detail or {}
    resources = _resources(finding, asset, node)
    event["finding_info"]["uid"] = finding.fingerprint or str(finding.id)
    code = detail.get("code") if isinstance(detail.get("code"), dict) else {}
    rule = detail.get("rule") or code.get("rule_id") or finding.group_key
    if finding.class_uid in (COMPLIANCE_FINDING, APPLICATION_SECURITY_POSTURE_FINDING):
        event["compliance"] = {
            "standards": list(detail.get("standards") or ["Athena"]),
            "control": str(detail.get("control") or rule),
            "status_id": COMPLIANCE_FAIL,
            "status": "Fail",
        }
    elif finding.class_uid == DATA_SECURITY_FINDING:
        event["data_security"] = {
            "detection_pattern": str(rule),
            "detection_system_id": (
                DETECTION_SYSTEM_DEVELOPER_SECURITY if code else DETECTION_SYSTEM_ENDPOINT
            ),
            "detection_system": "Developer Security" if code else "Endpoint",
        }
    elif finding.class_uid == DETECTION_FINDING:
        event["evidences"] = [{"data": detail}]
        event["is_alert"] = True
    if finding.class_uid == INCIDENT_FINDING:
        info = event.pop("finding_info")
        event["finding_info_list"] = [info]
        incident_status = INCIDENT_STATUS.get(event["status_id"], 99)
        event["status_id"] = incident_status
        event["status"] = INCIDENT_STATUS_NAMES.get(incident_status, "Other")
    else:
        event["resources"] = resources
    event["unmapped"]["detail"] = detail
    return event


def _check(where: str, obj: Any, fields: dict[str, type | tuple[type, ...]]) -> list[str]:
    if not isinstance(obj, dict):
        return [f"{where} is not an object"]
    errors: list[str] = []
    for name, kind in fields.items():
        if name not in obj:
            errors.append(f"{where}.{name} is missing")
        elif not isinstance(obj[name], kind) or isinstance(obj[name], bool) and kind is int:
            errors.append(f"{where}.{name} has the wrong type")
    return errors


def validate(event: dict[str, Any]) -> list[str]:
    errors = _check("event", event, BASE_FIELDS)
    if errors:
        return errors
    class_uid = event["class_uid"]
    if class_uid not in CLASS_FIELDS:
        return [f"event.class_uid {class_uid} is not a finding class"]
    errors += _check("event.metadata", event["metadata"], METADATA_FIELDS)
    errors += _check("event", event, CLASS_FIELDS[class_uid])
    for index, info in enumerate(
        [event.get("finding_info")]
        if class_uid != INCIDENT_FINDING
        else list(event.get("finding_info_list") or [])
    ):
        where = "event.finding_info" if class_uid != INCIDENT_FINDING else (
            f"event.finding_info_list[{index}]"
        )
        if info is not None:
            errors += _check(where, info, FINDING_INFO_FIELDS)
    if event["category_uid"] != FINDINGS_CATEGORY_UID:
        errors.append("event.category_uid is not Findings")
    if event["type_uid"] != class_uid * 100 + event["activity_id"]:
        errors.append("event.type_uid does not match class_uid and activity_id")
    if event["metadata"].get("version") != OCSF_VERSION:
        errors.append("event.metadata.version is not the pinned OCSF version")
    if event["severity_id"] not in SEVERITY_NAMES:
        errors.append("event.severity_id is out of range")
    if class_uid == VULNERABILITY_FINDING:
        for index, item in enumerate(event.get("vulnerabilities") or []):
            errors += _check(f"event.vulnerabilities[{index}]", item, VULNERABILITY_FIELDS)
            if not isinstance(item.get("cve"), dict) or not item["cve"].get("uid"):
                errors.append(f"event.vulnerabilities[{index}].cve.uid is missing")
        if not event.get("vulnerabilities"):
            errors.append("event.vulnerabilities is empty")
    if class_uid != INCIDENT_FINDING and not event.get("resources"):
        errors.append("event.resources is empty")
    return errors


def ocsf_findings(
    session: Session, *, asset_id: str | None = None, kind: str | None = None
) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    if kind in (None, VULNERABILITY):
        stmt = (
            select(Finding, Vulnerability, Asset, Component)
            .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
            .join(Asset, Asset.id == Finding.asset_id)
            .join(Component, Component.id == Finding.component_id)
            .where(
                Finding.kind == VULNERABILITY,
                Finding.state != "unmatched",
                Asset.tombstoned_at.is_(None),
                Vulnerability.withdrawn_at.is_(None),
            )
            .order_by(Finding.vulnerability_id, Asset.display_name, Component.name)
        )
        if asset_id:
            stmt = stmt.where(Finding.asset_id == asset_id)
        events += [vulnerability_event(*row) for row in session.execute(stmt).all()]
    if kind != VULNERABILITY:
        generic = (
            select(Finding, Asset, Node)
            .outerjoin(Asset, Asset.id == Finding.asset_id)
            .outerjoin(Node, Node.id == Finding.node_id)
            .where(Finding.kind != VULNERABILITY, Asset.tombstoned_at.is_(None))
            .order_by(Finding.kind, Finding.first_seen, Finding.id)
        )
        if kind:
            generic = generic.where(Finding.kind == kind)
        if asset_id:
            generic = generic.where(or_(Finding.asset_id == asset_id, Node.asset_id == asset_id))
        events += [generic_event(*row) for row in session.execute(generic).all()]
    return events
