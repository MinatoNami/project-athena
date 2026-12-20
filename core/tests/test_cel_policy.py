from __future__ import annotations

import hashlib
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

import athena.investigation.loop as loop
from athena.investigation.tools import TOOL_DESCRIPTIONS
from athena.llm.cel_policy import (
    INPUT_RULE,
    MAX_EXPRESSION_CHARS,
    MAX_INPUT_CHARS,
    MAX_INPUT_DEPTH,
    MAX_RULES,
    POLICIES_DIR,
    PolicyError,
    parse_policy,
)
from athena.llm.policy import (
    EVIDENCE_REQUEST_RULES,
    TOOL_CALL_RULES,
    CallLedger,
    EvidenceRequest,
    InvestigationScope,
    ToolCallRequest,
    check_evidence_request,
    check_tool_call,
    evidence_request_policy,
    tool_call_policy,
)

ASSET = "aaaaaaaa-1111-4111-8111-111111111111"
OTHER_ASSET = "22222222-2222-2222-2222-222222222222"
COMPONENT = "33333333-3333-3333-3333-333333333333"
VULN = "CVE-2026-0001"
QUERY = "listening_ports"
OTHER_QUERY = "shell_history"

TOOL_CALL_FILE = POLICIES_DIR / "tool_call.toml"
EVIDENCE_FILE = POLICIES_DIR / "evidence_request.toml"


def _scope(**overrides) -> InvestigationScope:
    return InvestigationScope.for_finding(
        asset_id=ASSET,
        component_id=COMPONENT,
        vulnerability_id=VULN,
        allowed_tools=overrides.pop("allowed_tools", TOOL_DESCRIPTIONS),
        max_calls=overrides.pop("max_calls", 8),
        evidence_ids=overrides.pop("evidence_ids", (QUERY,)),
        max_evidence_requests=overrides.pop("max_evidence_requests", 2),
        **overrides,
    )


def _tampered(path: Path, old: str, new: str):
    raw = path.read_text()
    assert old in raw
    return parse_policy(raw.replace(old, new, 1).encode())


def _evidence(query_id, asset_id, scope=None, ledger=None, policy=None):
    return check_evidence_request(
        EvidenceRequest(query_id, asset_id),
        scope or _scope(),
        ledger or CallLedger(),
        policy=policy,
    )


def test_the_rules_come_from_the_policy_files_in_file_order():
    for rules, path in ((TOOL_CALL_RULES, TOOL_CALL_FILE), (EVIDENCE_REQUEST_RULES, EVIDENCE_FILE)):
        declared = [rule["name"] for rule in tomllib.loads(path.read_text())["rule"]]
        assert [name for name, _ in rules] == declared


def test_the_policy_sha_is_the_file_sha_and_is_stable():
    for policy, path in (
        (tool_call_policy(), TOOL_CALL_FILE),
        (evidence_request_policy(), EVIDENCE_FILE),
    ):
        assert policy.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
        assert parse_policy(path.read_bytes()).sha256 == policy.sha256


def test_every_decision_records_the_policy_version_and_sha():
    policy = tool_call_policy()
    allowed = check_tool_call(
        ToolCallRequest("get_asset", {"asset_id": ASSET}), _scope(), CallLedger()
    )
    denied = check_tool_call(ToolCallRequest("run_shell", {}), _scope(), CallLedger())
    for decision in (allowed, denied):
        assert decision.policy_version == f"tool_call@{policy.version}"
        assert decision.policy_sha256 == policy.sha256
    evidence = _evidence(QUERY, ASSET)
    assert evidence.policy_version.startswith("evidence_request@")
    assert evidence.policy_sha256 == evidence_request_policy().sha256


def test_a_tampered_expression_changes_the_decision_and_the_sha():
    call = ToolCallRequest("run_shell", {"asset_id": ASSET})
    assert check_tool_call(call, _scope(), CallLedger()).rule == "tool_allowed"
    loose = _tampered(
        TOOL_CALL_FILE,
        "tool in allowed_tools'''",
        "(tool in allowed_tools || tool == \"run_shell\")'''",
    )
    decision = check_tool_call(call, _scope(), CallLedger(), policy=loose)
    assert decision.allowed
    assert decision.policy_sha256 == loose.sha256 != tool_call_policy().sha256


def test_a_tampered_evidence_budget_changes_the_decision():
    ledger = CallLedger(evidence_requests=2)
    assert _evidence(QUERY, ASSET, ledger=ledger).rule == "evidence_budget"
    loose = _tampered(
        EVIDENCE_FILE,
        "evidence_requests < max_evidence_requests'''",
        "evidence_requests < max_evidence_requests + 5'''",
    )
    assert _evidence(QUERY, ASSET, ledger=ledger, policy=loose).allowed


def test_a_rule_that_returns_a_non_boolean_denies():
    policy = _tampered(TOOL_CALL_FILE, "'''calls_total < max_calls'''", "'''tool'''")
    decision = check_tool_call(
        ToolCallRequest("get_asset", {"asset_id": ASSET}), _scope(), CallLedger(), policy=policy
    )
    assert (decision.allowed, decision.rule) == (False, "call_budget")


def test_a_rule_that_errors_denies():
    policy = _tampered(
        TOOL_CALL_FILE,
        "'''calls_total < max_calls'''",
        "'''tool_calls[\"never-called\"] < max_calls'''",
    )
    decision = check_tool_call(
        ToolCallRequest("get_asset", {"asset_id": ASSET}), _scope(), CallLedger(), policy=policy
    )
    assert (decision.allowed, decision.rule) == (False, "call_budget")
    assert "the investigation has used all" in decision.reason


def test_a_reason_that_errors_falls_back_to_a_fixed_reason():
    policy = _tampered(
        TOOL_CALL_FILE,
        "reason = '''\"the investigation has used all \"",
        'reason = \'\'\'string(tool_calls["never-called"]) + ""',
    )
    decision = check_tool_call(
        ToolCallRequest("get_asset", {"asset_id": ASSET}),
        _scope(max_calls=0),
        CallLedger(),
        policy=policy,
    )
    assert (decision.rule, decision.reason) == (
        "call_budget",
        "policy rule call_budget did not allow the request",
    )


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("'''calls_total < max_calls'''", "'''\"yes\"'''", "returns"),
        ("'''calls_total < max_calls'''", "'''calls_total < max_cals'''", "does not compile"),
        ("'''calls_total < max_calls'''", "''''''", "needs a CEL expression"),
        ('name = "call_budget"', 'name = "tool_allowed"', "duplicate rule"),
        ('version = "2026.12.0"', "", "name and version"),
        ('calls_total = "int"', 'calls_total = "float"', "unknown type"),
        ("max_argument_chars = 200", 'max_argument_chars = "200"', "is not a int"),
    ],
)
def test_a_malformed_policy_file_is_refused(old, new, message):
    with pytest.raises(PolicyError, match=message):
        _tampered(TOOL_CALL_FILE, old, new)


def test_policy_files_are_bounded():
    long = "true" + " && true" * (MAX_EXPRESSION_CHARS // 8)
    with pytest.raises(PolicyError, match="longer than"):
        _tampered(TOOL_CALL_FILE, "'''calls_total < max_calls'''", f"'''{long}'''")
    extra = "".join(
        f'\n[[rule]]\nname = "r{i}"\nexpression = "true"\nreason = "\\"r\\""\n'
        for i in range(MAX_RULES)
    )
    with pytest.raises(PolicyError, match="more than"):
        parse_policy(TOOL_CALL_FILE.read_bytes() + extra.encode())
    with pytest.raises(PolicyError, match="expected policy"):
        parse_policy(TOOL_CALL_FILE.read_bytes(), expected="evidence_request")


def _nested(depth):
    value = ASSET
    for _ in range(depth):
        value = {"asset_id": value}
    return value


@pytest.mark.parametrize(
    "arguments",
    [
        {"asset_id": "x" * (MAX_INPUT_CHARS + 1)},
        _nested(MAX_INPUT_DEPTH + 2),
        {"asset_id": 2**80},
        {"asset_id": b"bytes"},
        {str(i): "x" for i in range(2_000)},
    ],
)
def test_input_beyond_the_bounds_is_denied_without_evaluating(arguments):
    decision = check_tool_call(ToolCallRequest("get_asset", arguments), _scope(), CallLedger())
    assert (decision.allowed, decision.rule) == (False, INPUT_RULE)


def test_the_policy_files_ship_as_package_data():
    pyproject = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())
    assert "policies/*.toml" in pyproject["tool"]["setuptools"]["package-data"]["athena.llm"]


def test_an_evidence_request_inside_scope_is_allowed():
    decision = _evidence(QUERY, ASSET)
    assert decision.allowed


def test_scope_defaults_allow_no_evidence_requests():
    scope = InvestigationScope.for_finding(
        asset_id=ASSET,
        component_id=COMPONENT,
        vulnerability_id=VULN,
        allowed_tools=TOOL_DESCRIPTIONS,
        max_calls=8,
    )
    assert (scope.evidence_ids, scope.max_evidence_requests, scope.mandate_id) == (
        frozenset(),
        0,
        None,
    )
    decision = _evidence(QUERY, ASSET, scope=scope)
    assert (decision.allowed, decision.rule) == (False, "evidence_allowed")


def test_an_empty_allowlist_denies_every_query():
    scope = _scope(evidence_ids=(), max_evidence_requests=10)
    for query in (QUERY, OTHER_QUERY, "", "*"):
        decision = _evidence(query, ASSET, scope=scope)
        assert not decision.allowed
    assert _evidence(QUERY, ASSET, scope=scope).reason == (
        "this investigation may not request any evidence"
    )


def test_an_out_of_scope_query_id_is_denied():
    decision = _evidence(OTHER_QUERY, ASSET)
    assert (decision.allowed, decision.rule) == (False, "evidence_allowed")


@pytest.mark.parametrize("query_id", [QUERY.upper(), f"{QUERY} ", "*", "%", "SELECT 1"])
def test_a_query_id_that_is_not_an_identifier_is_malformed(query_id):
    decision = _evidence(query_id, ASSET)
    assert (decision.allowed, decision.rule) == (False, "evidence_well_formed")


@pytest.mark.parametrize("asset_id", [OTHER_ASSET, ASSET.upper(), f"{ASSET} ", COMPONENT, "*"])
def test_an_out_of_scope_asset_is_denied(asset_id):
    decision = _evidence(QUERY, asset_id)
    assert (decision.allowed, decision.rule) == (False, "evidence_asset_in_scope")


@pytest.mark.parametrize(
    ("query_id", "asset_id"),
    [
        ([QUERY, OTHER_QUERY], ASSET),
        ({"$in": [QUERY]}, ASSET),
        (QUERY, [ASSET, OTHER_ASSET]),
        (QUERY, {"$ne": ""}),
        (None, ASSET),
        (QUERY, None),
        (7, ASSET),
        ("", ASSET),
        (QUERY, ""),
        ("q" * 500, ASSET),
    ],
)
def test_model_supplied_evidence_arguments_cannot_widen_scope(query_id, asset_id):
    decision = _evidence(query_id, asset_id)
    assert (decision.allowed, decision.rule) == (False, "evidence_well_formed")


def test_the_evidence_budget_holds():
    ledger = CallLedger()
    scope = _scope(max_evidence_requests=2)
    for _ in range(2):
        assert _evidence(QUERY, ASSET, scope=scope, ledger=ledger).allowed
        ledger.record_evidence_request()
    assert ledger.evidence_requests == 2
    decision = _evidence(QUERY, ASSET, scope=scope, ledger=ledger)
    assert (decision.allowed, decision.rule) == (False, "evidence_budget")
    assert (ledger.total, ledger.per_tool) == (0, {})


def test_evidence_requests_do_not_spend_the_tool_call_budget():
    ledger = CallLedger(total=8, per_tool={"get_asset": 3})
    assert _evidence(QUERY, ASSET, ledger=ledger).allowed


def test_the_mandate_id_reaches_the_policy():
    scope = _scope(mandate_id="m-1")
    policy = _tampered(
        EVIDENCE_FILE,
        "'''query_id in evidence_ids'''",
        "'''query_id in evidence_ids && mandate_id == \"m-1\"'''",
    )
    assert _evidence(QUERY, ASSET, scope=scope, policy=policy).allowed
    assert not _evidence(QUERY, ASSET, policy=policy).allowed


def test_a_denied_call_audits_the_policy_version(monkeypatch):
    audits: list[dict] = []
    replies = [
        {"tool": "run_shell", "arguments": {}},
        {
            "signals": {
                name: {"value": "unknown", "confidence": 0.0, "evidence": []}
                for name in loop.VERDICT_SCHEMA["properties"]["signals"]["properties"]
            },
            "verdict": "uncertain",
            "verdict_confidence": 0.4,
            "rationale": "not settled",
            "uncertainties": ["unclear"],
        },
    ]
    monkeypatch.setattr(
        loop,
        "complete_json",
        lambda **kw: (
            replies.pop(0),
            SimpleNamespace(prompt_tokens=1, completion_tokens=1, model="fake"),
        ),
    )
    monkeypatch.setattr(loop, "call_tool", lambda *a, **kw: pytest.fail("must not run"))
    monkeypatch.setattr(loop, "record_isolated", lambda **kw: audits.append(kw))
    loop.investigate(
        None,
        asset_id=ASSET,
        component_id=COMPONENT,
        vulnerability_id=VULN,
        seed_facts={},
        finding_id="f-1",
    )
    [audit] = audits
    policy = tool_call_policy()
    assert audit["action"] == "TOOL_CALL_DENIED"
    assert audit["detail"]["policy_version"] == f"tool_call@{policy.version}"
    assert audit["detail"]["policy_sha256"] == policy.sha256
