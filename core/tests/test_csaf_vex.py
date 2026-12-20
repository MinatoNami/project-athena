from __future__ import annotations

import copy
import hashlib
import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, func, select

from athena.config import Settings
from athena.db.models import AuditEvent, Component, Finding, Vulnerability
from athena.export.csaf_vex import (
    NothingToExport,
    csaf_vex_document,
    validation_errors,
)
from athena.export.schema_check import (
    SCHEMA_DIR,
    Registry,
    SchemaError,
    Validator,
    csaf_schema_errors,
    csaf_vex_profile_errors,
)
from tests.test_exports import estate  # noqa: F401

pytestmark = pytest.mark.usefixtures("engine")

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)

PINNED = {
    "csaf-2.0.json": "29c114b35b0a30831f1674f2ab8b3ed9b2890cfeaa63b924ac6ed9d70ef44262",
    "csaf-2.1.json": "72fcadc3e1a4dc48a7c6dcca8840e38fa3bceb7e3aba00c7ac2254f6e24659e7",
}


def test_vendored_schemas_match_their_pins():
    for name, digest in PINNED.items():
        assert hashlib.sha256((SCHEMA_DIR / name).read_bytes()).hexdigest() == digest
        assert name in (SCHEMA_DIR / "NOTICE-csaf.md").read_text(encoding="utf-8")
        assert digest in (SCHEMA_DIR / "NOTICE-csaf.md").read_text(encoding="utf-8")


def _doc(session, image, version):
    return csaf_vex_document(
        session, version=version, asset_id=str(image.id), settings=Settings(), now=NOW
    )


def _status_of(doc, finding):
    pid = f"CSAFPID-{finding.asset_id}-{finding.component_id}"
    [vulnerability] = [
        v
        for v in doc["vulnerabilities"]
        if v.get("cve") == finding.vulnerability_id
        or any(i["text"] == finding.vulnerability_id for i in v.get("ids", []))
    ]
    [state] = [s for s, ids in vulnerability["product_status"].items() if pid in ids]
    return state, vulnerability, pid


@pytest.mark.parametrize("version", ["2.0", "2.1"])
def test_the_export_is_valid_csaf_vex(session, estate, version):  # noqa: F811
    image, _ = estate
    doc = _doc(session, image, version)
    assert csaf_schema_errors(doc, version) == []
    assert csaf_vex_profile_errors(doc) == []
    assert doc["document"]["category"] == "csaf_vex"
    assert doc["document"]["csaf_version"] == version


@pytest.mark.parametrize("version", ["2.0", "2.1"])
def test_product_status_follows_finding_state_and_who_decided(session, estate, version):  # noqa: F811
    image, found = estate
    doc = _doc(session, image, version)

    state, vulnerability, pid = _status_of(doc, found["applicable"])
    assert state == "known_affected"
    [remedy] = [r for r in vulnerability["remediations"] if pid in r["product_ids"]]
    assert remedy["category"] == "vendor_fix"

    for key in ("model_says_no", "unlooked"):
        assert _status_of(doc, found[key])[0] == "under_investigation"

    state, vulnerability, pid = _status_of(doc, found["human_says_no"])
    assert state == "known_not_affected"
    assert vulnerability["flags"] == [
        {"label": "inline_mitigations_already_exist", "product_ids": [pid]}
    ]
    [impact] = [t for t in vulnerability["threats"] if t["category"] == "impact"]
    assert "WAF rule 42" in impact["details"]
    assert "user:alice" in impact["details"]

    state, vulnerability, pid = _status_of(doc, found["accepted"])
    assert state == "known_affected"
    assert vulnerability["remediations"][0]["category"] == "no_fix_planned"

    state, vulnerability, _ = _status_of(doc, found["malware"])
    assert state == "known_affected"
    assert vulnerability["remediations"][0]["category"] == "mitigation"

    assert _status_of(doc, found["resolved"])[0] == "fixed"

    exported = json.dumps(doc)
    for key in ("withdrawn_malware", "withdrawn_cve"):
        assert found[key].vulnerability_id not in exported


def test_a_fix_scheduled_suppression_maps_per_version(session, estate):  # noqa: F811
    from athena.db.models import Suppression

    image, found = estate
    target = found["unlooked"]
    session.add(
        Suppression(
            vulnerability_id=target.vulnerability_id,
            asset_id=target.asset_id,
            component_id=target.component_id,
            reason_code="fix_scheduled",
            reason="Upgrade lands in the next release train",
            created_by="user:bob",
        )
    )
    session.flush()
    for version, category in (("2.0", "vendor_fix"), ("2.1", "fix_planned")):
        doc = _doc(session, image, version)
        state, vulnerability, _ = _status_of(doc, target)
        assert state == "known_affected"
        assert vulnerability["remediations"][0]["category"] == category
        assert validation_errors(doc, version) == []


def test_versions_differ_where_the_schemas_do(session, estate):  # noqa: F811
    image, _ = estate
    old, new = _doc(session, image, "2.0"), _doc(session, image, "2.1")
    assert "$schema" not in old
    assert new["$schema"] == "https://docs.oasis-open.org/csaf/csaf/v2.1/schema/csaf.json"
    assert "relationships" in old["product_tree"] and "product_paths" not in old["product_tree"]
    assert "product_paths" in new["product_tree"] and "relationships" not in new["product_tree"]
    clear = Settings(csaf_tlp_label="CLEAR")
    for version, label in (("2.0", "WHITE"), ("2.1", "CLEAR")):
        doc = csaf_vex_document(
            session, version=version, asset_id=str(image.id), settings=clear, now=NOW
        )
        assert doc["document"]["distribution"]["tlp"]["label"] == label


def test_cve_and_other_identifiers(session, estate):  # noqa: F811
    from athena.export.csaf_vex import _identifiers

    real = Vulnerability(id="GHSA-aaaa-bbbb-cccc", aliases=["CVE-2024-3094", "PYSEC-2024-1"])
    assert _identifiers(real) == {
        "cve": "CVE-2024-3094",
        "ids": [
            {"system_name": "GHSA", "text": "GHSA-aaaa-bbbb-cccc"},
            {"system_name": "PYSEC", "text": "PYSEC-2024-1"},
        ],
    }
    image, found = estate
    doc = _doc(session, image, "2.0")
    _, malware, _ = _status_of(doc, found["malware"])
    assert "cve" not in malware
    assert {"system_name": "MAL", "text": found["malware"].vulnerability_id} in malware["ids"]


def test_an_empty_scope_is_refused_rather_than_exported_invalid(session):
    with pytest.raises(NothingToExport):
        csaf_vex_document(session, vulnerability_id=f"CVE-1900-{uuid.uuid4().hex[:6]}")


@pytest.mark.parametrize("version", ["2.0", "2.1"])
def test_the_validator_catches_what_the_schema_and_profile_forbid(session, estate, version):  # noqa: F811
    image, found = estate
    good = _doc(session, image, version)

    broken = copy.deepcopy(good)
    del broken["document"]["publisher"]
    assert any("publisher" in e for e in csaf_schema_errors(broken, version))

    broken = copy.deepcopy(good)
    broken["vulnerabilities"][0]["product_status"] = {"maybe": ["x"]}
    assert csaf_schema_errors(broken, version) or csaf_vex_profile_errors(broken)

    broken = copy.deepcopy(good)
    broken["document"]["tracking"]["initial_release_date"] = "yesterday"
    assert any("date-time" in e for e in csaf_schema_errors(broken, version))

    broken = copy.deepcopy(good)
    _, vulnerability, pid = _status_of(broken, found["human_says_no"])
    vulnerability.pop("flags")
    vulnerability["threats"] = [t for t in vulnerability["threats"] if pid not in t["product_ids"]]
    if not vulnerability["threats"]:
        vulnerability.pop("threats")
    assert any("impact statement" in e for e in csaf_vex_profile_errors(broken))

    broken = copy.deepcopy(good)
    _, vulnerability, _ = _status_of(broken, found["applicable"])
    vulnerability.pop("remediations")
    assert any("action statement" in e for e in csaf_vex_profile_errors(broken))

    broken = copy.deepcopy(good)
    broken["vulnerabilities"][0]["product_status"]["under_investigation"] = ["CSAFPID-ghost"]
    assert any("not in the product tree" in e for e in csaf_vex_profile_errors(broken))

    broken = copy.deepcopy(good)
    broken["document"]["category"] = "csaf_base"
    assert csaf_vex_profile_errors(broken)


def test_the_validator_refuses_to_skip_what_it_cannot_check():
    registry = Registry({"urn:t": {"type": "object", "patternProperties": {}}})
    with pytest.raises(SchemaError):
        Validator(registry, "urn:t").errors({})
    registry = Registry({"urn:t": {"$ref": "https://www.first.org/cvss/cvss-v3.1.json"}})
    with pytest.raises(SchemaError, match="not vendored"):
        Validator(registry, "urn:t").errors({})
    registry = Registry({"urn:t": {"oneOf": [{"type": "string"}, {"minLength": 1}]}})
    assert Validator(registry, "urn:t").errors("ab")
    assert Validator(registry, "urn:t").errors(3) == []


def test_the_csaf_route_defaults_to_2_0_opts_into_2_1_and_audits(engine):
    from fastapi.testclient import TestClient
    from sqlalchemy.orm import Session

    from athena.api.app import create_app
    from athena.api.auth import SESSION_COOKIE, hash_token
    from athena.db.models import Asset, Session_, User

    suffix = uuid.uuid4().hex[:8]
    with Session(engine) as s:
        tokens = {}
        users = []
        for role in ("operator", "viewer"):
            user = User(
                email=f"csaf-{role}-{suffix}@example.test",
                password_hash=secrets.token_hex(16),
                role=role,
            )
            s.add(user)
            s.flush()
            token = secrets.token_urlsafe(32)
            s.add(
                Session_(
                    user_id=user.id,
                    token_hash=hash_token(token),
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                )
            )
            tokens[role] = token
            users.append(user.id)
        asset = Asset(kind="host", identity_key=f"csaf-{suffix}", display_name="csaf-host")
        component = Component(ecosystem="pypi", name=f"csaf-{suffix}", version="1.0")
        vid = f"CVE-2098-{uuid.uuid4().int % 10**6:06d}"
        s.add_all([asset, component, Vulnerability(id=vid, content_hash=f"h{vid}")])
        s.flush()
        s.add(
            Finding(
                group_key=vid,
                vulnerability_id=vid,
                asset_id=asset.id,
                component_id=component.id,
                state="discovered",
                match_method="purl_exact_range",
                match_confidence=0.9,
                advisory_revision=1,
            )
        )
        s.commit()
        operator_id, asset_id, component_id = users[0], asset.id, component.id

    try:
        app = create_app()
        operator = TestClient(app, cookies={SESSION_COOKIE: tokens["operator"]})
        viewer = TestClient(app, cookies={SESSION_COOKIE: tokens["viewer"]})
        url = f"/api/v1/export/csaf-vex?asset_id={asset_id}"
        assert viewer.get(url).status_code == 403
        default = operator.get(url)
        assert default.status_code == 200, default.text
        assert default.json()["document"]["csaf_version"] == "2.0"
        assert "csaf-2.0-vex" in default.headers["content-disposition"]
        opted = operator.get(url + "&csaf_version=2.1")
        assert opted.status_code == 200, opted.text
        assert opted.json()["document"]["csaf_version"] == "2.1"
        assert validation_errors(opted.json(), "2.1") == []
        assert operator.get(url + "&csaf_version=2.2").status_code == 422
        assert operator.get(f"/api/v1/export/csaf-vex?asset_id={uuid.uuid4()}").status_code == 404
        with Session(engine) as s:
            formats = (
                s.execute(
                    select(AuditEvent.detail["format"].astext)
                    .where(AuditEvent.actor == f"user:{operator_id}")
                    .where(AuditEvent.action == "VEX_EXPORTED")
                )
                .scalars()
                .all()
            )
            assert sorted(formats) == ["csaf-2.0-vex", "csaf-2.1-vex"]
            assert (
                s.execute(
                    select(func.count()).select_from(Finding).where(Finding.asset_id == asset_id)
                ).scalar_one()
                == 1
            )
    finally:
        with Session(engine) as s:
            s.execute(delete(Asset).where(Asset.id == asset_id))
            s.execute(delete(Component).where(Component.id == component_id))
            s.execute(delete(Vulnerability).where(Vulnerability.id == vid))
            s.execute(delete(User).where(User.id.in_(users)))
            s.commit()
