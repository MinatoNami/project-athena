from __future__ import annotations

import json
import secrets
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from athena.codefindings import CodeObservation, record_code_scan
from athena.db.models import Asset, Component, Finding, Node, Vulnerability
from athena.export.ocsf import OCSF_VERSION, cvss_version, generic_event, ocsf_findings
from athena.findings.kinds import RECORDABLE_KINDS, FindingSpec, Subject, record_finding

SCHEMA = json.loads(
    (Path(__file__).parent / "fixtures" / "ocsf" / "ocsf-1.10.0-findings-subset.json").read_text()
)
PRIMITIVES = {
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, int | float) and not isinstance(v, bool),
    "string": lambda v: isinstance(v, str),
    "boolean": lambda v: isinstance(v, bool),
    "object": lambda v: isinstance(v, dict),
    "any": lambda v: True,
}


def _class_definition(class_uid: int) -> tuple[dict[str, Any], dict[str, Any], list]:
    definition = SCHEMA["classes"][str(class_uid)]
    attributes: dict[str, Any] = {}
    enums: dict[str, Any] = {}
    chain = []
    parent = definition["extends"]
    while parent:
        base = SCHEMA["base"][parent]
        chain.append(base)
        parent = base["extends"]
    for layer in [*reversed(chain), definition]:
        attributes.update(layer["attributes"])
        enums.update(layer.get("enums", {}))
    return attributes, enums, [definition.get("constraints", {})]


def _check_value(where: str, value: Any, type_name: str) -> list[str]:
    if type_name.endswith("[]"):
        if not isinstance(value, list):
            return [f"{where} is not an array"]
        errors: list[str] = []
        for index, item in enumerate(value):
            errors += _check_value(f"{where}[{index}]", item, type_name[:-2])
        return errors
    if type_name in SCHEMA["types"]:
        primitive = SCHEMA["types"][type_name]
        return [] if PRIMITIVES[primitive](value) else [f"{where} is not {type_name}"]
    obj = SCHEMA["objects"][type_name]
    return _check_object(
        where, value, obj["attributes"], obj.get("enums", {}), [obj.get("constraints", {})]
    )


def _check_constraints(where: str, value: dict, constraints: list[dict]) -> list[str]:
    errors = []
    for constraint in constraints:
        if (names := constraint.get("at_least_one")) and not any(n in value for n in names):
            errors.append(f"{where} needs at least one of {names}")
        if (names := constraint.get("just_one")) and sum(n in value for n in names) != 1:
            errors.append(f"{where} needs exactly one of {names}")
    return errors


def _check_object(
    where: str, value: Any, attributes: dict, enums: dict, constraints: list[dict]
) -> list[str]:
    if not isinstance(value, dict):
        return [f"{where} is not an object"]
    errors = []
    for name, spec in attributes.items():
        if spec["requirement"] == "required" and name not in value:
            errors.append(f"{where}.{name} is required")
    for name, item in value.items():
        if name not in attributes:
            errors.append(f"{where}.{name} is not an OCSF {OCSF_VERSION} attribute")
            continue
        errors += _check_value(f"{where}.{name}", item, attributes[name]["type"])
        if name in enums and str(item) not in enums[name]:
            errors.append(f"{where}.{name}={item} is not in its enum")
    return errors + _check_constraints(where, value, constraints)


def schema_errors(event: dict[str, Any]) -> list[str]:
    if str(event.get("class_uid")) not in SCHEMA["classes"]:
        return [f"class_uid {event.get('class_uid')} is not in the vendored subset"]
    attributes, enums, constraints = _class_definition(event["class_uid"])
    errors = _check_object("event", event, attributes, enums, constraints)
    if event.get("class_name") != SCHEMA["classes"][str(event["class_uid"])]["name"]:
        errors.append("event.class_name does not match the schema")
    if event.get("type_uid") != event["class_uid"] * 100 + event.get("activity_id", -1):
        errors.append("event.type_uid is not class_uid * 100 + activity_id")
    return errors


def test_the_vendored_subset_is_the_pinned_version():
    assert SCHEMA["ocsf_version"] == OCSF_VERSION
    assert SCHEMA["source"].endswith(f"v{OCSF_VERSION}")


def test_the_checker_catches_misnamed_and_missing_fields():
    good = {
        "activity_id": 1,
        "category_uid": 2,
        "class_uid": 2006,
        "class_name": "Data Security Finding",
        "type_uid": 200601,
        "severity_id": 4,
        "time": 1,
        "metadata": {"version": OCSF_VERSION, "product": {"name": "Athena"}},
        "finding_info": {"uid": "x"},
        "data_security": {"detection_pattern": "rule"},
    }
    assert schema_errors(good) == []
    renamed = {**good, "data_security": {"category": "Credential"}}
    assert "event.data_security.category is not an OCSF 1.10.0 attribute" in schema_errors(renamed)
    assert "event.data_security needs at least one of" in " ".join(schema_errors(renamed))
    missing = {k: v for k, v in good.items() if k != "finding_info"}
    assert "event.finding_info is required" in schema_errors(missing)
    vulnerable = {k: v for k, v in good.items() if k != "data_security"} | {
        "class_uid": 2002,
        "class_name": "Vulnerability Finding",
        "type_uid": 200201,
        "vulnerabilities": [{"cve": {"uid": "CVE-1"}, "cwe": {"uid": "CWE-1"}}],
    }
    assert "event.vulnerabilities[0] needs exactly one of" in " ".join(schema_errors(vulnerable))
    no_version = {
        **vulnerable,
        "vulnerabilities": [{"cve": {"uid": "C", "cvss": [{"base_score": 1.0}]}}],
    }
    assert "event.vulnerabilities[0].cve.cvss[0].version is required" in schema_errors(no_version)


def test_cvss_versions_come_from_the_vector():
    assert cvss_version("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == "3.1"
    assert cvss_version("CVSS:4.0/AV:N") == "4.0"
    assert cvss_version("AV:N/AC:L/Au:N/C:P/I:P/A:P") == "2.0"
    assert cvss_version(None) is None and cvss_version("junk") is None


@pytest.mark.usefixtures("engine")
def test_every_exported_finding_matches_the_pinned_schema(session):
    asset = Asset(
        kind="repository",
        identity_key=f"schema:{uuid.uuid4()}",
        display_name=f"schema-{uuid.uuid4().hex[:6]}",
    )
    session.add(asset)
    session.flush()
    node = Node(asset_id=asset.id, display_name="n", public_key=secrets.token_bytes(32))
    component = Component(ecosystem="pypi", name=f"pkg-{uuid.uuid4().hex[:8]}", version="1.0")
    vulnerability = Vulnerability(
        id=f"CVE-S-{uuid.uuid4().hex[:8]}",
        summary="schema test",
        severity="high",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        epss_score=0.5,
        epss_percentile=0.9,
        cwe=["CWE-79", "CWE-80"],
        content_hash=uuid.uuid4().hex,
        published_at=datetime.now(UTC),
    )
    session.add_all([node, component, vulnerability])
    session.flush()
    session.add(
        Finding(
            group_key=vulnerability.id,
            vulnerability_id=vulnerability.id,
            asset_id=asset.id,
            component_id=component.id,
            state="discovered",
            match_method="ecosystem_range",
            match_confidence=0.9,
            fixed_version="1.1",
            advisory_revision=1,
        )
    )
    for kind in sorted(RECORDABLE_KINDS):
        record_finding(
            session,
            FindingSpec(
                kind=kind,
                subject=Subject(asset_id=asset.id, node_id=node.id),
                key="k",
                title=kind,
                severity="medium",
                detail={"rule": "r"},
            ),
        )
    record_code_scan(
        session,
        asset=asset,
        kind="secret",
        tool="gitleaks",
        tool_version="1",
        status="succeeded",
        observations=[
            CodeObservation(
                kind="secret",
                rule_id="aws-key",
                title="t",
                severity="critical",
                path="a.py",
                line=1,
                fingerprint="f",
                detail={},
            )
        ],
    )
    session.flush()

    events = ocsf_findings(session, asset_id=str(asset.id))
    assert {e["class_uid"] for e in events} >= {2002, 2003, 2004, 2006, 2007}
    for event in events:
        assert schema_errors(event) == [], event
    vuln = next(e for e in events if e["class_uid"] == 2002)
    cve = vuln["vulnerabilities"][0]["cve"]
    assert cve["cvss"] == [
        {"base_score": 9.8, "version": "3.1", "vector_string": vulnerability.cvss_vector}
    ]
    assert cve["related_cwes"] == [{"uid": "CWE-79"}, {"uid": "CWE-80"}]
    code_secret = next(
        e for e in events if e["class_uid"] == 2006 and e["unmapped"]["detail"].get("code")
    )
    assert code_secret["data_security"]["detection_pattern"] == "aws-key"
    assert code_secret["data_security"]["detection_system_id"] == 11


def test_an_incident_exports_as_an_incident_finding():
    finding = Finding(
        id=uuid.uuid4(),
        kind="incident",
        class_uid=2005,
        group_key="incident:x",
        identity_ref="user:1",
        fingerprint="incident:x",
        title="incident",
        severity="high",
        detail={},
        state="resolved",
        first_seen=datetime.now(UTC),
        state_changed_at=datetime.now(UTC),
        last_evaluated_at=datetime.now(UTC),
    )
    event = generic_event(finding, None, None)
    assert "finding_info" not in event and event["finding_info_list"][0]["uid"] == "incident:x"
    assert event["status_id"] == 4 and event["status"] == "Resolved"
    errors = schema_errors(event)
    assert errors == ["event needs at least one of ['assignee', 'assignee_group']"]
