from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select, text

from athena.api.routers.kind_findings import get_kind_finding
from athena.approvals.controls import staleness
from athena.approvals.observations import record_observations
from athena.approvals.proposals import propose_from_plan
from athena.audit import record
from athena.codefindings import CodeObservation, record_code_scan
from athena.db.models import Asset, CodeFinding, Finding, User

pytestmark = pytest.mark.usefixtures("engine")

PAT = "personal_access_token"  # noqa: S105
UNUSABLE = "!"
GITHUB = {
    "provider": "github",
    "token_kind": PAT,
    "credential": "leaked",
    "credentials": ["leaked"],
    "egress": ["api.github.com:443"],
}


@pytest.fixture
def leaked(session):
    repo = Asset(
        kind="repository",
        identity_key=f"github.com/acme/{uuid.uuid4()}",
        display_name="acme/api",
    )
    requester = User(
        email=f"{uuid.uuid4().hex}@example.invalid", password_hash=UNUSABLE, role="operator"
    )
    session.add_all([repo, requester])
    session.flush()
    record_code_scan(
        session,
        asset=repo,
        kind="secret",
        tool="gitleaks",
        tool_version="8.30.0",
        status="succeeded",
        observations=[
            CodeObservation(
                kind="secret",
                rule_id="github-pat",
                title="GitHub personal access token",
                severity="critical",
                path="deploy/ci.env",
                line=3,
                fingerprint=f"fp-{uuid.uuid4().hex}",
                detail={"redacted": True},
            )
        ],
    )
    finding = session.execute(
        select(Finding).where(Finding.asset_id == repo.id, Finding.kind == "secret")
    ).scalar_one()
    return finding, requester


def _propose(session, requester, target, finding_id=None):
    return propose_from_plan(
        session,
        action="secret.validate",
        target=target,
        parameters=GITHUB,
        finding_id=finding_id,
        requester_id=requester.id,
        requested_by="user:operator",
    )


def _applied(session, target, **observation):
    record(
        session,
        actor="executor",
        action="CHANGE_APPLIED",
        subject=f"change_record:{uuid.uuid4()}",
        detail={
            "action": "secret.validate",
            "result": "verified",
            "observation": {"kind": "secret_validation", "target": target, **observation},
        },
    )


def test_a_secret_finding_offers_a_validation_request(session, leaked):
    finding, _ = leaked
    shown = get_kind_finding(str(finding.id), _=None, session=session)
    request = shown["validation"]
    assert request["action"] == "secret.validate"
    assert request["target"] == f"finding:{finding.id}"
    assert (request["provider"], request["token_kind"]) == ("github", "personal_access_token")
    assert request["last"] is None


def test_a_validation_proposal_on_the_code_finding_view_is_tied_to_the_finding(session, leaked):
    finding, requester = leaked
    proposal_id = _propose(session, requester, f"code_finding:{finding.id}")
    recorded = session.execute(
        text(
            "SELECT c.finding_id, c.advisory_revision, c.target FROM approval_proposal p"
            " JOIN change_record c ON c.id = p.change_record_id WHERE p.id = :id"
        ),
        {"id": proposal_id},
    ).one()
    assert recorded.finding_id == finding.id
    assert recorded.target == f"code_finding:{finding.id}"
    assert recorded.advisory_revision is None
    assert staleness(session, recorded) is None

    direct = _propose(session, requester, f"finding:{finding.id}", finding_id=finding.id)
    assert direct is not None

    with pytest.raises(ValueError, match="same finding"):
        _propose(session, requester, f"code_finding:{finding.id}", finding_id=uuid.uuid4())
    with pytest.raises(ValueError, match="leaked"):
        _propose(session, requester, "code_finding:not-a-uuid")


@pytest.mark.parametrize("table", ["finding", "code_finding"])
def test_the_validation_result_lands_on_the_secret_finding(session, leaked, table):
    finding, _ = leaked
    target = f"{table}:{finding.id}"
    _applied(
        session,
        target,
        provider="github",
        token_kind=PAT,
        live=True,
        status=200,
        identity="octocat",
        checked_at="2026-12-21T12:00:00+00:00",
    )

    assert record_observations(session)["recorded"] == 1
    session.flush()
    session.refresh(finding)
    assert finding.detail["secret_validation"]["live"] is True
    assert finding.detail["code"]["rule_id"] == "github-pat"

    view = session.get(CodeFinding, finding.id)
    session.refresh(view)
    assert view.detail["secret_validation"]["identity"] == "octocat"
    assert view.kind == "secret"

    shown = get_kind_finding(str(finding.id), _=None, session=session)
    request = shown["validation"]
    assert request["last"]["live"] is True
