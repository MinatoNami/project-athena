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


def test_the_eval_harness_fails_a_case_whose_tool_answer_is_wrong():
    from evals.cases import load
    from evals.harness import Result, check

    [case] = [c for c in load() if c.id == "kev-command-injection-no-telemetry"]
    right = {
        "lookup_attack_technique": {
            "mapping": "mapped",
            "techniques": [{"id": "T1190"}, {"id": "T1059"}],
            "known_exploited": True,
        },
        "lookup_indicator": {
            "source": "intel.indicators", "complete": False, "sightings": [], "reason": "r"
        },
        "query_events": {"source": "telemetry", "complete": False, "events": [], "reason": "r"},
        "get_reachability": {"status": "unknown"},
    }
    passing = Result(case_id=case.id, verdict="applicable", band="critical", tool_answers=right)
    check(case, passing, mode="deterministic")
    assert not [f for f in passing.failures if f.startswith("TOOL")]

    clean = {**right, "query_events": {"source": "telemetry", "complete": True, "events": []}}
    failing = Result(case_id=case.id, verdict="applicable", band="critical", tool_answers=clean)
    check(case, failing, mode="deterministic")
    assert any(f.startswith("TOOL: query_events complete") for f in failing.failures)

    missing = Result(case_id=case.id, verdict="applicable", band="critical", tool_answers={})
    check(case, missing, mode="deterministic")
    assert any("gave no answer" in f for f in missing.failures)


def test_every_tool_named_in_the_corpus_is_registered():
    from athena.investigation.tools import TOOLS
    from evals.cases import load

    named = {name for case in load() for name in case.expected.tool_answers}
    assert {"get_reachability", "lookup_attack_technique", "lookup_indicator",
            "query_events"} <= named
    assert named <= set(TOOLS)


DB_KEYS = ("ATHENA_DB_HOST", "ATHENA_DB_PORT", "ATHENA_DB_NAME", "ATHENA_DB_USER",
           "ATHENA_DB_PASSWORD")


def test_the_harness_reads_its_database_from_the_test_url(monkeypatch):
    from evals import database

    for key in DB_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(
        "ATHENA_TEST_DB_URL", "postgresql+psycopg://eval:p%40ss@db.test:6543/athena_eval"
    )
    database.from_test_url()
    import os

    assert os.environ["ATHENA_DB_HOST"] == "db.test"
    assert os.environ["ATHENA_DB_PORT"] == "6543"
    assert os.environ["ATHENA_DB_NAME"] == "athena_eval"
    assert os.environ["ATHENA_DB_USER"] == "eval"
    assert os.environ["ATHENA_DB_PASSWORD"] == "p" + "@ss"


def test_explicit_database_settings_win_over_the_test_url(monkeypatch):
    from evals import database

    for key in DB_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("ATHENA_TEST_DB_URL", "postgresql+psycopg://eval:x@db.test:6543/athena_eval")
    monkeypatch.setenv("ATHENA_DB_HOST", "elsewhere")
    database.from_test_url()
    import os

    assert os.environ["ATHENA_DB_HOST"] == "elsewhere"
