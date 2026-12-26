from __future__ import annotations

import pathlib

import pytest

from athena.config import Settings, get_settings
from athena.scanners import yarax
from athena.scanners.sandbox import NO_NETWORK, SandboxResult

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "yarax"
CHECKOUT = "checkout-0123456789ab"
OLD_ENGINE = "zgrep/yara-x:1.24.0@sha256:" + "1" * 64
NEW_ENGINE = "zgrep/yara-x:1.25.0@sha256:" + "2" * 64


@pytest.fixture
def work(tmp_path, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "work_dir", str(tmp_path), raising=False)
    monkeypatch.setattr(settings, "yarax_image", OLD_ENGINE, raising=False)
    return tmp_path


@pytest.fixture
def sandbox(work, monkeypatch):
    calls: list = []
    outcome = {"exit_code": 0, "stdout": "", "stderr": "", "compile_exit": 0}

    def fake(spec):
        calls.append(spec)
        if spec.command[1] == "compile":
            if outcome["compile_exit"]:
                return SandboxResult(
                    exit_code=outcome["compile_exit"], stdout="", stderr="error: syntax error"
                )
            output = next(a for a in spec.command if a.startswith("--output="))
            local = work / output.removeprefix("--output=").removeprefix(f"{yarax.ROOT}/")
            local.write_bytes(f"compiled by {spec.image}".encode())
            return SandboxResult(exit_code=0, stdout="", stderr="")
        return SandboxResult(
            exit_code=outcome["exit_code"], stdout=outcome["stdout"], stderr=outcome["stderr"]
        )

    monkeypatch.setattr(yarax, "run_sandboxed", fake)
    return calls, outcome


def _compiles(calls) -> int:
    return sum(1 for spec in calls if spec.command[1] == "compile")


def test_the_yarax_image_is_a_pinned_setting():
    default = Settings.model_fields["yarax_image"].default
    assert yarax.engine_version(default) == "1.25.0"
    assert "@sha256:" in default


def test_rules_ship_as_source():
    names = [path.name for path in yarax.rule_files()]
    assert names and all(name.endswith(".yar") for name in names)
    for path in yarax.rule_files():
        text = path.read_text()
        assert "rule " in text and "severity" in text


def test_rules_compile_once_and_are_then_served_from_the_cache(sandbox):
    calls, _ = sandbox
    first = yarax.compiled_rules()
    second = yarax.compiled_rules()
    assert first.compiled_now and not second.compiled_now
    assert first.path_in_volume == second.path_in_volume
    assert _compiles(calls) == 1
    [compile_spec] = calls
    assert compile_spec.image == OLD_ENGINE
    assert compile_spec.network == NO_NETWORK and compile_spec.egress is None
    assert [m.read_only for m in compile_spec.mounts] == [False]
    assert compile_spec.command[:2] == [yarax.BINARY, "compile"]
    assert sum(1 for a in compile_spec.command if a.endswith(".yar")) == len(yarax.rule_files())


def test_an_engine_version_change_forces_a_recompile(sandbox, work, monkeypatch):
    calls, _ = sandbox
    old = yarax.compiled_rules()
    monkeypatch.setattr(get_settings(), "yarax_image", NEW_ENGINE, raising=False)
    new = yarax.compiled_rules()
    assert new.compiled_now
    assert new.engine_version == "1.25.0" and old.engine_version == "1.24.0"
    assert new.path_in_volume != old.path_in_volume
    assert _compiles(calls) == 2
    assert calls[-1].image == NEW_ENGINE
    cached = sorted(p.name for p in (work / yarax.CACHE).glob("*.yarc"))
    assert cached == [pathlib.Path(new.path_in_volume).name]
    assert (work / new.path_in_volume).read_bytes() == f"compiled by {NEW_ENGINE}".encode()


def test_the_same_version_from_a_different_digest_also_recompiles(sandbox, monkeypatch):
    calls, _ = sandbox
    yarax.compiled_rules()
    monkeypatch.setattr(
        get_settings(), "yarax_image", OLD_ENGINE.replace("1" * 64, "3" * 64), raising=False
    )
    assert yarax.compiled_rules().compiled_now
    assert _compiles(calls) == 2


def test_a_rules_change_forces_a_recompile(sandbox, tmp_path):
    calls, _ = sandbox
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "a.yar").write_text("rule a { condition: true }")
    first = yarax.compiled_rules(rules)
    (rules / "a.yar").write_text('rule a { strings: $x = "x" condition: $x }')
    second = yarax.compiled_rules(rules)
    assert second.compiled_now and first.rules_sha256 != second.rules_sha256
    assert _compiles(calls) == 2


def test_a_failed_compile_caches_nothing(sandbox, work):
    _, outcome = sandbox
    outcome["compile_exit"] = 1
    with pytest.raises(yarax.CompileFailed):
        yarax.compiled_rules()
    assert list((work / yarax.CACHE).iterdir()) == []


def test_the_scan_is_offline_read_only_and_asks_for_ndjson(sandbox):
    calls, _ = sandbox
    rules = yarax.compiled_rules()
    yarax.scan(CHECKOUT, rules=rules)
    spec = calls[-1]
    assert spec.image == OLD_ENGINE
    assert spec.network == NO_NETWORK and spec.egress is None
    assert [m.read_only for m in spec.mounts] == [True]
    assert spec.command[:2] == [yarax.BINARY, "scan"]
    for flag in (
        "--output-format=ndjson",
        "--recursive",
        "--print-meta",
        "--print-namespace",
        "--compiled-rules",
    ):
        assert flag in spec.command
    assert not any(a.startswith("--compiled-rules=") for a in spec.command)
    assert any(a.startswith("--skip-larger=") for a in spec.command)
    assert spec.command[-2:] == [
        f"{yarax.ROOT}/{rules.path_in_volume}",
        f"{yarax.ROOT}/{CHECKOUT}",
    ]


def test_a_scan_that_cannot_load_the_rules_discards_the_cache(sandbox, work):
    _, outcome = sandbox
    rules = yarax.compiled_rules()
    outcome["exit_code"] = 1
    yarax.scan(CHECKOUT, rules=rules)
    assert not (work / rules.path_in_volume).exists()
    assert yarax.compiled_rules().compiled_now


def _rules() -> yarax.CompiledRules:
    return yarax.CompiledRules("yarax-cache/x.yarc", "1.25.0", "ab" * 32, compiled_now=False)


def test_ndjson_matches_become_malicious_package_observations():
    stdout = (FIXTURES / "scan.ndjson").read_text()
    found = yarax.parse(stdout, "", target=CHECKOUT, rules=_rules())
    assert found.files_matched == 2
    assert found.error_count == 1 and "locked.bin" in found.errors[0]
    by_rule = {o.rule_id: o for o in found.observations}
    assert set(by_rule) == {
        "pth_hook_runs_encoded_payload",
        "ci.workflow_dumps_runner_secrets",
        "no_meta_rule",
    }
    pth = by_rule["pth_hook_runs_encoded_payload"]
    assert pth.kind == "malicious_package"
    assert pth.path == "site-packages/agent_framework.pth"
    assert pth.severity == "critical" and pth.line is None
    assert pth.title.startswith("A .pth-style start-up line")
    assert pth.detail["engine_version"] == "1.25.0"
    assert pth.detail["rules_sha256"] == "ab" * 32
    ci = by_rule["ci.workflow_dumps_runner_secrets"]
    assert ci.severity == "high"
    assert ci.detail["meta"]["score"] == 90 and ci.detail["tags"] == ["wfx"]
    bare = by_rule["no_meta_rule"]
    assert bare.title == "YARA rule no_meta_rule matched" and bare.severity == "high"


def test_identity_is_rule_and_path_so_a_rescan_matches_the_same_finding():
    stdout = (FIXTURES / "scan.ndjson").read_text()
    first = yarax.parse(stdout, "", target=CHECKOUT, rules=_rules())
    second = yarax.parse(stdout, "", target=CHECKOUT, rules=_rules())
    assert [o.fingerprint for o in first.observations] == [
        o.fingerprint for o in second.observations
    ]
    assert len({o.fingerprint for o in first.observations}) == 3


def test_unreadable_lines_and_stderr_errors_are_counted_not_dropped():
    found = yarax.parse(
        '{"path": 3}\n{not json\nprogress 50%\n',
        'error: scanning "/work/x": boom\n',
        target=CHECKOUT,
        rules=_rules(),
    )
    assert found.unreadable_lines == 2
    assert found.error_count == 1
    assert found.observations == []


def test_an_empty_output_is_a_clean_parse():
    found = yarax.parse("", "", target=CHECKOUT, rules=_rules())
    assert found.observations == [] and found.error_count == 0 and found.unreadable_lines == 0


def test_exit_124_is_a_timeout():
    assert yarax.timed_out(SandboxResult(exit_code=124, stdout="", stderr=""))
    assert not yarax.timed_out(SandboxResult(exit_code=0, stdout="", stderr=""))
