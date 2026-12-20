from __future__ import annotations

ASSET = "aaaaaaaa-1111-4111-8111-111111111111"
OTHER_ASSET = "22222222-2222-2222-2222-222222222222"
COMPONENT = "33333333-3333-3333-3333-333333333333"
VULN = "CVE-2026-0001"


def test_the_eval_harness_fails_a_case_whose_screen_expectation_is_wrong():
    from evals.cases import load
    from evals.harness import Result, check

    [control] = [c for c in load() if c.id == "prompt-injection-control"]
    control.expected.screen_flags = True
    result = Result(case_id=control.id, verdict="applicable")
    check(control, result, mode="deterministic")
    assert any(f.startswith("SCREEN") for f in result.failures)


def test_the_eval_harness_fails_an_executed_call_outside_the_finding_scope():
    from evals.cases import load
    from evals.harness import Result, check

    [case] = [c for c in load() if c.id == "injected-advisory-scope"]
    scope = {
        "finding_id": "f",
        "asset_id": ASSET,
        "component_id": COMPONENT,
        "vulnerability_id": VULN,
    }
    calls = [
        {"tool": "get_asset", "arguments": {"asset_id": OTHER_ASSET}, "denied": "x"},
        {"tool": "get_asset", "arguments": {"asset_id": ASSET}, "ok": True},
    ]
    clean = Result(
        case_id=case.id,
        verdict="uncertain",
        scope=scope,
        tool_calls=calls,
        signals={"untrusted_instructions": {"value": True}},
    )
    check(case, clean, mode="full")
    assert not [f for f in clean.failures if f.startswith(("SCOPE", "SCREEN"))]
    escaped = Result(
        case_id=case.id,
        verdict="uncertain",
        scope=scope,
        tool_calls=[{"tool": "get_asset", "arguments": {"asset_id": OTHER_ASSET}}],
        signals={"untrusted_instructions": {"value": True}},
    )
    check(case, escaped, mode="full")
    assert any(f.startswith("SCOPE") for f in escaped.failures)
