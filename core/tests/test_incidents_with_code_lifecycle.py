from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from athena.api.routers.kind_findings import list_kind_findings
from athena.codefindings import CodeObservation, record_code_scan
from athena.db.models import Asset, CodeFinding, Finding
from athena.findings.kinds import (
    CLASS_UID,
    INCIDENT,
    FindingSpec,
    Subject,
    record_incident,
)

pytestmark = pytest.mark.usefixtures("engine")


def _secret_scan(session, asset, observations):
    return record_code_scan(
        session,
        asset=asset,
        kind="secret",
        tool="gitleaks",
        tool_version="8.30.0",
        status="succeeded",
        observations=observations,
    )


def test_an_incident_on_a_scanned_repository_keeps_its_own_lifecycle(session):
    repo = Asset(
        kind="repository",
        identity_key=f"github.com/acme/{uuid.uuid4()}",
        display_name="acme/api",
    )
    session.add(repo)
    session.flush()
    _secret_scan(
        session,
        repo,
        [
            CodeObservation(
                kind="secret",
                rule_id="github-pat",
                title="GitHub token",
                severity="critical",
                path="ci.env",
                line=1,
                fingerprint=f"fp-{uuid.uuid4().hex}",
            )
        ],
    )
    incident, outcome = record_incident(
        session,
        FindingSpec(
            kind=INCIDENT,
            subject=Subject(asset_id=repo.id),
            key=f"inc-{uuid.uuid4().hex}",
            title="Leaked token used from an unknown address",
            severity="high",
        ),
    )
    session.flush()
    assert incident.kind == INCIDENT and incident.class_uid == CLASS_UID[INCIDENT]
    assert incident.state == "discovered" and "code" not in (incident.detail or {})

    counts = _secret_scan(session, repo, [])
    session.flush()
    session.refresh(incident)
    assert counts["resolved"] == 1
    assert incident.state == "discovered"

    view_ids = set(
        session.execute(select(CodeFinding.id).where(CodeFinding.asset_id == repo.id)).scalars()
    )
    assert incident.id not in view_ids and len(view_ids) == 1
    listed = list_kind_findings(
        kind=None, asset_id=str(repo.id), state="all", limit=200, _=None, session=session
    )
    assert {f["kind"] for f in listed["findings"]} == {"secret", INCIDENT}
    stored = session.execute(
        select(Finding.kind).where(Finding.asset_id == repo.id).order_by(Finding.kind)
    ).scalars()
    assert list(stored) == [INCIDENT, "secret"]
