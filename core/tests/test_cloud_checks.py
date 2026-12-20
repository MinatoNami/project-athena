from __future__ import annotations

import json
from urllib.parse import quote

import pytest

from athena.cloud import checks, priority
from athena.cloud.ocsf import FAIL, PASS, CloudResource, RecordRejected, parse_record

GH = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
GOOGLE = "accounts.google.com"


def _policy(conditions, federated=GH, action="sts:AssumeRoleWithWebIdentity"):
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Federated": federated},
                "Action": action,
                "Condition": conditions,
            }
        ],
    }


def _role(policy, name="deploy"):
    return CloudResource(
        uid=f"arn:aws:iam::123456789012:role/{name}",
        name=name,
        region="us-east-1",
        service="iam",
        type="AwsIamRole",
        metadata={"assume_role_policy": policy},
    )


def _by_check(results):
    return {(r.check_id, r.qualifier): r for r in results}


PINNED = {
    "StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:acme/api:ref:refs/heads/main",
    }
}


def test_a_pinned_github_trust_passes_every_athena_check():
    results = _by_check(checks.evaluate("aws", _role(_policy(PINNED))))
    issuer = "token.actions.githubusercontent.com"
    assert results[(checks.AUDIENCE, issuer)].status == PASS
    assert results[(checks.GITHUB_SUB, issuer)].status == PASS
    assert results[(checks.GITHUB_WIDENED, issuer)].status == PASS
    assert results[(checks.WFX_NAME, "resource")].status == PASS


def test_github_trust_without_a_sub_condition_is_a_critical_priority_failure():
    policy = _policy(
        {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}
    )
    result = _by_check(checks.evaluate("aws", _role(policy)))[
        (checks.GITHUB_SUB, "token.actions.githubusercontent.com")
    ]
    assert result.status == FAIL
    assert result.severity == "critical"
    assert priority.GITHUB_OIDC in result.tags


@pytest.mark.parametrize(
    ("sub", "severity"),
    [
        ("repo:*/*", "critical"),
        ("repo:*", "critical"),
        ("*", "critical"),
        ("repo:acme*/api:*", "critical"),
        ("repo:acme/*", "high"),
        ("repo:acme/*:ref:refs/heads/main", "high"),
    ],
)
def test_a_wildcard_sub_is_the_wfx_loot_widened_trust_indicator(sub, severity):
    policy = _policy(
        {
            "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
            "StringLike": {"token.actions.githubusercontent.com:sub": sub},
        }
    )
    result = _by_check(checks.evaluate("aws", _role(policy)))[
        (checks.GITHUB_WIDENED, "token.actions.githubusercontent.com")
    ]
    assert result.status == FAIL
    assert result.severity == severity
    assert set(result.tags) == {priority.GITHUB_OIDC, priority.WFX_LOOT}
    assert result.detail["indicator"] == "wfx-loot.widened-github-trust"


def test_a_branch_wildcard_within_one_repository_is_not_widened():
    policy = _policy(
        {
            "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
            "StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/api:*"},
        }
    )
    result = _by_check(checks.evaluate("aws", _role(policy)))[
        (checks.GITHUB_WIDENED, "token.actions.githubusercontent.com")
    ]
    assert result.status == PASS


@pytest.mark.parametrize(
    ("conditions", "severity", "reason"),
    [
        ({}, "medium", "no audience condition"),
        (
            {"StringLike": {"token.actions.githubusercontent.com:aud": "sts.*"}},
            "high",
            "not an exact",
        ),
        ({"StringEquals": {"token.actions.githubusercontent.com:aud": "*"}}, "high", "wildcard"),
        (
            {
                "ForAllValues:StringEquals": {
                    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com"
                }
            },
            "high",
            "no audience at all",
        ),
        (
            {
                "StringEquals": {
                    "token.actions.githubusercontent.com:aud": ["sts.amazonaws.com", "other"]
                }
            },
            "medium",
            "2 audiences",
        ),
    ],
)
def test_rfc10070_audience_must_name_exactly_one_recipient(conditions, severity, reason):
    result = _by_check(checks.evaluate("aws", _role(_policy(conditions))))[
        (checks.AUDIENCE, "token.actions.githubusercontent.com")
    ]
    assert result.status == FAIL
    assert result.severity == severity
    assert reason in result.detail["reason"]
    assert result.tags == (priority.RFC_10070,)


def test_rfc10070_applies_to_every_federated_issuer_not_only_github():
    pinned = _policy(
        {"StringEquals": {"accounts.google.com:aud": "123.apps.googleusercontent.com"}}, GOOGLE
    )
    loose = _policy({"StringLike": {"accounts.google.com:aud": "*"}}, GOOGLE)
    assert (
        _by_check(checks.evaluate("aws", _role(pinned)))[(checks.AUDIENCE, GOOGLE)].status == PASS
    )
    results = _by_check(checks.evaluate("aws", _role(loose)))
    assert results[(checks.AUDIENCE, GOOGLE)].status == FAIL
    assert (checks.GITHUB_SUB, GOOGLE) not in results


def test_url_encoded_and_string_policies_are_decoded():
    policy = json.dumps(_policy({}))
    for encoded in (policy, quote(policy)):
        resource = CloudResource(
            "arn:aws:iam::1:role/x", "x", None, "iam", None, {"AssumeRolePolicyDocument": encoded}
        )
        assert checks.trust_policy(resource.metadata)["Statement"]
        result = _by_check(checks.evaluate("aws", resource))
        assert result[(checks.GITHUB_SUB, "token.actions.githubusercontent.com")].status == FAIL


def test_statements_that_are_not_web_identity_trust_are_ignored():
    service = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            },
            {
                "Effect": "Deny",
                "Principal": {"Federated": GH},
                "Action": "sts:AssumeRoleWithWebIdentity",
            },
        ]
    }
    results = checks.evaluate("aws", _role(service))
    assert {r.check_id for r in results} == {checks.WFX_NAME}


def test_a_resource_without_metadata_gets_only_the_name_indicator():
    resource = CloudResource("arn:aws:ec2:us-east-1:1:instance/i-1", "i-1", None, "ec2", None, {})
    assert [r.check_id for r in checks.evaluate("aws", resource)] == [checks.WFX_NAME]


def test_a_wfx_ci_named_identity_is_flagged():
    result = _by_check(checks.evaluate("aws", _role(_policy(PINNED), name="wfx-ci-deployer")))
    flagged = result[(checks.WFX_NAME, "resource")]
    assert flagged.status == FAIL
    assert flagged.detail["indicator"] == "wfx-loot.resource-name-prefix"


def test_azure_federated_credentials_are_checked_for_audience_and_wfx_names():
    resource = CloudResource(
        uid="/subscriptions/s/resourcegroups/ci/providers/microsoft.managedidentity/userassignedidentities/builder",
        name="builder",
        region="westeurope",
        service="entra",
        type="UserAssignedIdentity",
        metadata={
            "federated_identity_credentials": [
                {"name": "wfx-ci-sync", "audiences": ["api://AzureADTokenExchange", "x"]},
                {"name": "release", "audiences": ["api://AzureADTokenExchange"]},
            ]
        },
    )
    results = _by_check(checks.evaluate("azure", resource))
    assert results[(checks.AZURE_AUDIENCE, "wfx-ci-sync")].status == FAIL
    assert results[(checks.AZURE_AUDIENCE, "release")].status == PASS
    named = results[(checks.WFX_NAME, "wfx-ci-sync")]
    assert named.status == FAIL and named.severity == "critical"
    assert named.detail["indicator"] == "wfx-loot.federated-credential-prefix"
    assert results[(checks.WFX_NAME, "release")].status == PASS


def test_an_oidc_provider_must_declare_its_audiences():
    def provider(clients):
        return CloudResource(GH, "gh", None, "iam", None, {"client_id_list": clients})

    assert (
        _by_check(checks.evaluate("aws", provider(["sts.amazonaws.com"])))[
            (checks.PROVIDER_AUDIENCE, "provider")
        ].status
        == PASS
    )
    for clients in ([], ["*"]):
        assert (
            _by_check(checks.evaluate("aws", provider(clients)))[
                (checks.PROVIDER_AUDIENCE, "provider")
            ].status
            == FAIL
        )


@pytest.mark.parametrize(
    ("check_id", "tags"),
    [
        ("iam_role_github_oidc_trust_restricted", {priority.GITHUB_OIDC}),
        ("iam_oidc_github_sub_condition", {priority.GITHUB_OIDC}),
        ("bedrock_agentcore_runtime_role_least_privilege", {priority.AGENTCORE_IDENTITY}),
        ("bedrock_agent_core_identity_provider_restricted", {priority.AGENTCORE_IDENTITY}),
        ("bedrock_model_invocation_role_least_privilege", {priority.BEDROCK_IDENTITY}),
        ("bedrock_model_invocation_logging_enabled", set()),
        ("ec2_ebs_default_encryption", set()),
    ],
)
def test_priority_checks_are_tagged_by_check_id(check_id, tags):
    found = priority.tags_for(check_id, provider="aws", uid="arn:aws:iam::1:role/x", name="x")
    assert set(found) == tags


def test_priority_raises_severity_to_the_floor_and_never_lowers_it():
    assert priority.raise_severity("low") == "high"
    assert priority.raise_severity("medium") == "high"
    assert priority.raise_severity("critical") == "critical"


def test_every_indicator_names_its_source_in_the_plan_or_research():
    for indicator in priority.WFX_LOOT_INDICATORS:
        assert "docs/" in indicator.source
        assert indicator.severity in ("high", "critical")


def _record(**overrides):
    record = {
        "class_uid": 2004,
        "metadata": {"event_code": "iam_role_x"},
        "status_code": "FAIL",
        "severity_id": 4,
        "resources": [{"uid": "arn:aws:iam::1:role/x", "name": "x"}],
        "cloud": {"provider": "aws", "account": {"uid": "1"}},
    }
    record.update(overrides)
    return record


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"class_uid": 1001}, "unsupported class"),
        ({"metadata": {}}, "no usable check id"),
        ({"metadata": {"event_code": "Bad Check!"}}, "no usable check id"),
        ({"resources": []}, "no resource"),
        ({"resources": [{"name": "x"}]}, "resource has no uid"),
    ],
)
def test_malformed_ocsf_records_are_rejected(overrides, reason):
    with pytest.raises(RecordRejected, match=reason):
        parse_record(_record(**overrides))


@pytest.mark.parametrize(
    ("overrides", "status", "severity"),
    [
        ({"status_code": "pass"}, "PASS", "high"),
        ({"status_code": "MANUAL"}, "MANUAL", "high"),
        ({"status_code": "MUTED"}, "UNKNOWN", "high"),
        ({"status_code": None, "severity_id": 9, "severity": "Critical"}, "UNKNOWN", "critical"),
        ({"severity_id": None, "severity": None}, "FAIL", "medium"),
    ],
)
def test_status_and_severity_are_normalised_conservatively(overrides, status, severity):
    parsed = parse_record(_record(**overrides))
    assert parsed.status == status
    assert parsed.severity == severity
