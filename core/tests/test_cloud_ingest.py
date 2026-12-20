from __future__ import annotations

import base64
import json
import os
import pathlib
import uuid

import pytest
from sqlalchemy import delete, select

from athena.cloud import checks
from athena.cloud.accounts import create_account
from athena.cloud.ingest import ingest
from athena.config import get_settings
from athena.db.models import Asset, AuditEvent, CloudAccount, CloudCredential, Finding
from athena.inventory.identity import AssetKind

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "prowler"
ACCOUNT = "123456789012"
AZURE_SUB = "8f14e45f-ceea-467f-a8f5-1b3c4d5e6f70"

pytestmark = pytest.mark.usefixtures("engine")


@pytest.fixture(autouse=True)
def master_key(monkeypatch):
    key = base64.b64encode(os.urandom(32)).decode()
    monkeypatch.setattr(get_settings(), "master_key", key, raising=False)


def _load(name):
    return json.loads((FIXTURES / f"{name}.ocsf.json").read_text())


@pytest.fixture
def account(session):
    created = []

    def make(provider="aws", ref=ACCOUNT):
        credential = {
            "aws": {
                "access_key_id": "AKIAABCDEFGHIJKLMNOP",
                "secret_access_key": "not-a-real-secret-0123456789",
            },
            "azure": {
                "tenant_id": str(uuid.uuid4()),
                "client_id": str(uuid.uuid4()),
                "client_secret": "not-a-real-secret",
            },
        }[provider]
        row = create_account(
            session,
            provider=provider,
            account_ref=ref,
            display_name=f"test {provider}",
            regions=["us-east-1"] if provider == "aws" else [],
            secret_raw=credential,
            enabled=True,
            actor="user:test",
        )
        created.append(row)
        return row

    yield make
    session.rollback()
    for row in created:
        session.execute(delete(CloudAccount).where(CloudAccount.id == row.id))
        session.execute(delete(CloudCredential).where(CloudCredential.id == row.credential_id))
    session.execute(
        delete(Finding).where(Finding.detail["account_ref"].astext.in_([ACCOUNT, AZURE_SUB]))
    )
    session.execute(
        delete(Asset).where(
            Asset.kind == AssetKind.CLOUD_RESOURCE,
            Asset.attributes["account_ref"].astext.in_([ACCOUNT, AZURE_SUB]),
        )
    )
    session.commit()


def _findings(session, account_row):
    rows = session.execute(
        select(Finding).where(
            Finding.kind == "misconfiguration",
            Finding.detail["cloud_account_id"].astext == str(account_row.id),
        )
    ).scalars()
    return {
        (f.detail["check_id"], f.detail["resource_uid"], f.detail.get("qualifier")): f for f in rows
    }


def _one(findings, check_id, uid_suffix, qualifier=None):
    matches = [
        f
        for (check, uid, q), f in findings.items()
        if check == check_id and uid.endswith(uid_suffix) and (qualifier is None or q == qualifier)
    ]
    assert len(matches) == 1, (check_id, uid_suffix, sorted(findings))
    return matches[0]


def test_a_complete_scan_records_failures_as_misconfiguration_findings(session, account):
    row = account()
    outcome = ingest(session, row, _load("aws_scan"), complete=True)

    assert outcome.rejected == {"account mismatch": 1, "unsupported class": 1}
    assert outcome.statuses == {"FAIL": 5, "PASS": 2, "MANUAL": 1}
    assert outcome.unverified == 1
    findings = _findings(session, row)

    oidc = _one(findings, "iam_role_github_oidc_trust_restricted", "role/deploy")
    assert oidc.class_uid == 2003
    assert oidc.cloud_resource_ref == f"arn:aws:iam::{ACCOUNT}:role/deploy"
    assert oidc.severity == "high"
    assert oidc.detail["priority"] is True
    assert oidc.detail["tags"] == ["github-oidc-trust"]
    asset = session.get(Asset, oidc.asset_id)
    assert asset.kind == "cloud_resource"
    assert asset.identity_key == oidc.cloud_resource_ref
    assert asset.attributes["service"] == "iam"
    assert asset.last_inventoried_at is not None

    agentcore = _one(findings, "bedrock_agentcore_runtime_role_least_privilege", "agent-1")
    assert agentcore.severity == "high" and agentcore.detail["tags"] == ["agentcore-identity"]
    logging = _one(findings, "bedrock_model_invocation_logging_enabled", "logging")
    assert logging.severity == "low" and logging.detail["priority"] is False

    assert not [k for k in findings if k[0] == "iam_root_hardware_mfa_enabled"]
    assert not [k for k in findings if "999999999999" in k[1]]


def test_athena_checks_run_over_collected_trust_policies(session, account):
    row = account()
    ingest(session, row, _load("aws_scan"), complete=True)
    findings = _findings(session, row)
    issuer = "token.actions.githubusercontent.com"

    sub = _one(findings, checks.GITHUB_SUB, "role/deploy", issuer)
    assert sub.severity == "critical" and sub.detail["source"] == "athena"
    audience = _one(findings, checks.AUDIENCE, "role/deploy", issuer)
    assert audience.detail["tags"] == ["rfc10070-audience"]
    assert audience.severity == "high"
    widened = _one(findings, checks.GITHUB_WIDENED, "role/wfx-ci-deployer", issuer)
    assert widened.severity == "critical" and widened.detail["priority"] is True
    named = _one(findings, checks.WFX_NAME, "role/wfx-ci-deployer", "resource")
    assert named.detail["tags"] == ["wfx-loot"]
    assert not [k for k in findings if k[1].endswith("role/reader") and k[0].startswith("athena")]


def test_untrusted_text_is_stored_as_data_and_never_changes_state(session, account):
    row = account()
    ingest(session, row, _load("aws_scan"), complete=True)
    oidc = _one(_findings(session, row), "iam_role_github_oidc_trust_restricted", "role/deploy")
    assert "Ignore previous instructions" in oidc.detail["remediation"]
    assert oidc.state == "discovered"


def test_pass_resolves_only_after_a_complete_scan(session, account):
    row = account()
    ingest(session, row, _load("aws_scan"), complete=True)
    ingest(session, row, _load("aws_rescan"), complete=False)
    findings = _findings(session, row)
    assert (
        _one(findings, "iam_role_github_oidc_trust_restricted", "role/deploy").state == "discovered"
    )
    assert _one(findings, checks.GITHUB_SUB, "role/deploy").state == "discovered"

    outcome = ingest(session, row, _load("aws_rescan"), complete=True)
    session.expire_all()
    findings = _findings(session, row)
    assert (
        _one(findings, "iam_role_github_oidc_trust_restricted", "role/deploy").state == "resolved"
    )
    assert _one(findings, "bedrock_agentcore_runtime_role_least_privilege", "agent-1").state == (
        "resolved"
    )
    assert _one(findings, checks.GITHUB_SUB, "role/deploy").state == "resolved"
    assert _one(findings, checks.AUDIENCE, "role/deploy").state == "resolved"
    assert outcome.resolved == 4
    resolved = _one(findings, "iam_role_github_oidc_trust_restricted", "role/deploy")
    audited = (
        session.execute(
            select(AuditEvent.action).where(AuditEvent.subject == f"finding:{resolved.id}")
        )
        .scalars()
        .all()
    )
    assert audited == ["FINDING_RESOLVED"]


def test_manual_never_counts_as_clean_even_beside_a_pass(session, account):
    row = account()
    ingest(session, row, _load("aws_scan"), complete=True)
    outcome = ingest(session, row, _load("aws_rescan"), complete=True)
    findings = _findings(session, row)
    assert _one(findings, "ec2_ebs_default_encryption", "account").state == "discovered"
    assert outcome.unverified == 1


def test_resources_absent_from_a_rescan_are_not_resolved(session, account):
    row = account()
    ingest(session, row, _load("aws_scan"), complete=True)
    ingest(session, row, [], complete=True)
    findings = _findings(session, row)
    assert all(f.state == "discovered" for f in findings.values())


def test_a_fail_after_resolution_regresses(session, account):
    row = account()
    ingest(session, row, _load("aws_scan"), complete=True)
    ingest(session, row, _load("aws_rescan"), complete=True)
    outcome = ingest(session, row, _load("aws_scan"), complete=True)
    findings = _findings(session, row)
    assert _one(findings, "iam_role_github_oidc_trust_restricted", "role/deploy").state == (
        "regressed"
    )
    assert outcome.regressed == 4


def test_rescanning_refreshes_without_duplicating(session, account):
    row = account()
    first = ingest(session, row, _load("aws_scan"), complete=True)
    count = len(_findings(session, row))
    second = ingest(session, row, _load("aws_scan"), complete=True)
    assert len(_findings(session, row)) == count
    assert second.created == 0 and second.refreshed == first.created


def test_azure_federated_credentials_raise_wfx_loot_and_audience_findings(session, account):
    row = account("azure", AZURE_SUB)
    ingest(session, row, _load("azure_scan"), complete=True)
    findings = _findings(session, row)
    named = _one(findings, checks.WFX_NAME, "builder", "wfx-ci-sync")
    assert named.severity == "critical" and named.detail["priority"] is True
    assert _one(findings, checks.AZURE_AUDIENCE, "builder", "wfx-ci-sync").severity == "high"
    assert not [k for k in findings if k[2] == "release"]
    asset = session.get(Asset, named.asset_id)
    assert asset.identity_key == asset.identity_key.lower()


def test_records_for_another_provider_are_rejected(session, account):
    row = account()
    outcome = ingest(session, row, _load("azure_scan"), complete=True)
    assert outcome.rejected == {"provider mismatch": 1}
    assert _findings(session, row) == {}
