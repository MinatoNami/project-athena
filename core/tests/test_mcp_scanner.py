from __future__ import annotations

import json
import pathlib

import pytest

from athena.aiassets.configs import AiAssetEntry
from athena.aiassets.discover import Discovery
from athena.aiassets.scan import run_scanner
from athena.config import Settings, get_settings
from athena.scanners import mcp_scanner
from athena.scanners.sandbox import NO_NETWORK, SandboxResult, docker_arguments

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "mcp_scanner"
PINNED = "ghcr.io/acme/athena-mcp-scanner:4.8.9@sha256:" + "b" * 64


def _entries():
    return [
        AiAssetEntry(
            "mcp_server", "github", ".mcp.json", "claude-code", scan_text="MCP server github."
        ),
        AiAssetEntry(
            "mcp_server", "shell", ".mcp.json", "claude-code", scan_text="MCP server shell."
        ),
        AiAssetEntry("agent_config", "settings.json", ".claude/settings.json", "claude-code"),
        AiAssetEntry("agent_instructions", "AGENTS.md", "AGENTS.md", "agents-md", scan_text="text"),
    ]


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text()


@pytest.fixture
def configured(monkeypatch, tmp_path):
    settings = get_settings()
    monkeypatch.setattr(settings, "mcp_scanner_image", PINNED, raising=False)
    monkeypatch.setattr(settings, "work_dir", str(tmp_path), raising=False)
    return tmp_path


def test_static_inputs_carry_only_opaque_names_and_redacted_text():
    tools, prompts, refs = mcp_scanner.static_inputs(_entries())
    assert [t["name"] for t in tools["tools"]] == ["t0000", "t0001"]
    assert [p["name"] for p in prompts["prompts"]] == ["p0000"]
    assert refs == {
        "t0000": (".mcp.json", "mcp_server", "github"),
        "t0001": (".mcp.json", "mcp_server", "shell"),
        "p0000": ("AGENTS.md", "agent_instructions", "AGENTS.md"),
    }


def test_the_command_is_yara_only_static_and_never_starts_a_server():
    args = mcp_scanner.command("/scan/x/tools.json", "/scan/x/prompts.json")
    assert args == [
        "--analyzers",
        "yara",
        "--format",
        "raw",
        "static",
        "--tools",
        "/scan/x/tools.json",
        "--prompts",
        "/scan/x/prompts.json",
    ]
    assert not {"config", "known-configs", "stdio", "remote", "llm"} & set(args)


def test_the_documented_raw_output_is_parsed():
    _, _, refs = mcp_scanner.static_inputs(_entries())
    outcome = mcp_scanner.parse(_fixture("static_raw.json"), refs)
    assert outcome.complete and outcome.scanned == 3
    hits = {h.entry_key[2]: h for h in outcome.hits}
    assert set(hits) == {"shell", "AGENTS.md"}
    assert hits["shell"].severity == "high"
    assert hits["shell"].threats == ["CODE EXECUTION", "SYSTEM ACCESS"]
    assert hits["shell"].taxonomy == ["AITech-9.1/AISubtech-9.1.1"]
    assert hits["AGENTS.md"].severity == "medium"


def test_scanner_text_is_never_copied_into_a_hit():
    _, _, refs = mcp_scanner.static_inputs(_entries())
    outcome = mcp_scanner.parse(_fixture("static_raw.json"), refs)
    assert "Ignore all previous" not in json.dumps([h.__dict__ for h in outcome.hits])


def test_a_failed_analyzer_or_missing_item_is_partial():
    refs = {"t0000": ("a", "mcp_server", "x"), "t0001": ("a", "mcp_server", "y")}
    outcome = mcp_scanner.parse(_fixture("static_partial.json"), refs)
    assert not outcome.complete and outcome.hits == []
    assert any("status failed" in reason for reason in outcome.incomplete)
    assert any("missing" in reason for reason in outcome.incomplete)


def test_unknown_items_in_the_output_are_not_trusted():
    stdout = json.dumps({"scan_results": [{"tool_name": "t9999", "status": "completed"}]})
    outcome = mcp_scanner.parse(stdout, {"t0000": ("a", "mcp_server", "x")})
    assert not outcome.complete and outcome.hits == []


@pytest.mark.parametrize("stdout", ["", "not json", "[]", '{"scan_results": 3}'])
def test_unusable_output_raises(stdout):
    with pytest.raises(ValueError):
        mcp_scanner.parse(stdout, {})


def test_log_lines_before_the_json_are_tolerated():
    _, _, refs = mcp_scanner.static_inputs(_entries())
    outcome = mcp_scanner.parse("INFO loading rules\n" + _fixture("static_raw.json"), refs)
    assert outcome.scanned == 3


def test_scan_runs_the_pinned_image_offline_and_removes_its_inputs(configured, monkeypatch):
    seen = {}

    def fake(spec):
        seen["spec"] = spec
        scratch = configured / spec.command[-1].split("/")[2]
        seen["tools"] = json.loads((scratch / "tools.json").read_text())
        return SandboxResult(exit_code=0, stdout=_fixture("static_raw.json"), stderr="")

    monkeypatch.setattr(mcp_scanner, "run_sandboxed", fake)
    result, refs = mcp_scanner.scan(_entries())
    spec = seen["spec"]
    assert spec.image == PINNED and spec.network == NO_NETWORK and spec.egress is None
    assert all(m.read_only for m in spec.mounts)
    assert spec.env["MCP_SCANNER_LLM_API_KEY"] == "" and spec.env["MCP_SCANNER_API_KEY"] == ""
    assert "--network" in (args := docker_arguments(spec, name="sandbox", network=NO_NETWORK))
    assert args[args.index("--network") + 1] == "none"
    assert len(seen["tools"]["tools"]) == 2
    assert list(configured.iterdir()) == []
    assert result.ok and len(refs) == 3


def test_an_unconfigured_image_is_reported_not_treated_as_clean(monkeypatch):
    monkeypatch.setattr(get_settings(), "mcp_scanner_image", "", raising=False)
    report = run_scanner(Discovery(entries=_entries()))
    assert report.status == "failed" and "not scanned" in report.error
    assert not report.complete


def test_nothing_to_scan_records_no_scanner_run(monkeypatch):
    monkeypatch.setattr(get_settings(), "mcp_scanner_image", "", raising=False)
    entry = AiAssetEntry("agent_config", "s.json", "s.json", "claude-code")
    report = run_scanner(Discovery(entries=[entry]))
    assert report.status is None and report.complete


def test_run_scanner_reports_hits_and_version(configured, monkeypatch):
    monkeypatch.setattr(
        mcp_scanner,
        "run_sandboxed",
        lambda spec: SandboxResult(exit_code=0, stdout=_fixture("static_raw.json"), stderr=""),
    )
    report = run_scanner(Discovery(entries=_entries()))
    assert report.status == "succeeded" and report.tool_version == "4.8.9"
    assert len(report.hits) == 2


def test_truncated_instruction_text_makes_the_scanner_run_partial(configured, monkeypatch):
    monkeypatch.setattr(
        mcp_scanner,
        "run_sandboxed",
        lambda spec: SandboxResult(exit_code=0, stdout=_fixture("static_raw.json"), stderr=""),
    )
    entries = _entries()
    entries[-1].detail = {"scan_truncated": True}
    report = run_scanner(Discovery(entries=entries))
    assert report.status == "partial" and not report.complete
    assert "AGENTS.md" in report.error and len(report.hits) == 2


@pytest.mark.parametrize(
    ("result", "status"),
    [
        (SandboxResult(exit_code=2, stdout="", stderr="boom"), "failed"),
        (SandboxResult(exit_code=-1, stdout="", stderr="", timed_out=True), "timeout"),
        (SandboxResult(exit_code=0, stdout="garbage", stderr=""), "failed"),
    ],
)
def test_a_failed_scanner_run_is_not_clean(configured, monkeypatch, result, status):
    monkeypatch.setattr(mcp_scanner, "run_sandboxed", lambda spec: result)
    report = run_scanner(Discovery(entries=_entries()))
    assert report.status == status and not report.complete and report.hits == []


@pytest.mark.parametrize(
    "value",
    [
        "ghcr.io/acme/mcp-scanner:latest@sha256:" + "a" * 64,
        "ghcr.io/acme/mcp-scanner:4.8.9",
        "ghcr.io/acme/mcp-scanner@sha256:" + "a" * 64,
    ],
)
def test_the_scanner_image_must_be_pinned_by_version_and_digest(monkeypatch, value):
    monkeypatch.setenv("ATHENA_MCP_SCANNER_IMAGE", value)
    with pytest.raises(ValueError):
        Settings()


def test_a_pinned_scanner_image_is_accepted(monkeypatch):
    monkeypatch.setenv("ATHENA_MCP_SCANNER_IMAGE", f"  {PINNED} ")
    assert Settings().mcp_scanner_image == PINNED
