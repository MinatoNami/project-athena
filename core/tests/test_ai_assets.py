from __future__ import annotations

import json
import uuid

import pytest
from sqlalchemy import select

from athena.aiassets.discover import discover
from athena.aiassets.service import (
    HOST,
    REPOSITORY,
    ScannerReport,
    record_host_configs,
    record_repository_scan,
)
from athena.db.models import AiAsset, AuditEvent, Finding, ScanRun
from athena.scanners.mcp_scanner import Hit

pytestmark = pytest.mark.usefixtures("engine")

FAKE_PAT = "ghp_" + "Q7w8E9r0" * 5


def _repo(session):
    from athena.inventory.identity import AssetKind
    from athena.inventory.service import register_asset

    asset, _ = register_asset(
        session,
        kind=AssetKind.REPOSITORY,
        identity_key=f"repo:{uuid.uuid4()}",
        display_name="acme/app",
    )
    session.flush()
    return asset


def _host(session):
    from athena.inventory.identity import AssetKind
    from athena.inventory.service import register_asset

    asset, _ = register_asset(
        session, kind=AssetKind.HOST, identity_key=f"host:{uuid.uuid4()}", display_name="box"
    )
    session.flush()
    return asset


def _tree(tmp_path, servers, extra=None):
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": servers}))
    for relpath, content in (extra or {}).items():
        path = tmp_path / relpath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return discover(tmp_path)


def _open(session, asset):
    return {
        f.detail["rule"]: f
        for f in session.execute(
            select(Finding).where(
                Finding.asset_id == asset.id,
                Finding.kind == "ai_asset",
                Finding.state.notin_(("resolved",)),
            ),
            execution_options={"populate_existing": True},
        ).scalars()
    }


def _inventory(session, asset):
    return {
        (r.config_path, r.asset_type, r.name): r
        for r in session.execute(
            select(AiAsset).where(AiAsset.asset_id == asset.id),
            execution_options={"populate_existing": True},
        ).scalars()
    }


RISKY = {
    "github": {
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-github"],
        "env": {"GITHUB_TOKEN": FAKE_PAT},
    },
    "remote": {"type": "sse", "url": "http://mcp.example.com/sse"},
}


def test_a_repository_inventory_is_stored_and_raises_ai_asset_findings(session, tmp_path):
    repo = _repo(session)
    discovery = _tree(tmp_path, RISKY, {"AGENTS.md": "Be careful."})
    summary = record_repository_scan(
        session, asset=repo, discovery=discovery, scanner=ScannerReport(status=None), commit="abc"
    )
    session.flush()
    stored = _inventory(session, repo)
    github = stored[(".mcp.json", "mcp_server", "github")]
    assert github.source == REPOSITORY and github.transport == "stdio"
    assert github.package == "@modelcontextprotocol/server-github" and not github.package_pinned
    assert github.env_keys == ["GITHUB_TOKEN"]
    assert ("AGENTS.md", "agent_instructions", "AGENTS.md") in stored

    findings = _open(session, repo)
    assert set(findings) == {
        "mcp-unpinned-package",
        "mcp-plaintext-secret",
        "mcp-insecure-transport",
    }
    secret = findings["mcp-plaintext-secret"]
    assert secret.severity == "high" and secret.class_uid == 2007
    assert summary["findings_created"] == 3
    everything = json.dumps(
        [[r.args, r.detail, r.env_keys, r.url] for r in stored.values()]
        + [[f.title, f.detail] for f in findings.values()]
    )
    assert FAKE_PAT not in everything

    runs = session.execute(select(ScanRun).where(ScanRun.asset_id == repo.id)).scalars().all()
    assert [(r.kind, r.status) for r in runs] == [("ai-asset", "succeeded")]
    audit = (
        session.execute(select(AuditEvent).where(AuditEvent.subject == f"asset:{repo.id}"))
        .scalars()
        .all()
    )
    assert any(e.action == "AI_ASSETS_INVENTORIED" for e in audit)


def test_a_fixed_config_resolves_its_finding_on_a_complete_run(session, tmp_path):
    repo = _repo(session)
    record_repository_scan(
        session, asset=repo, discovery=_tree(tmp_path, RISKY), scanner=ScannerReport(status=None)
    )
    fixed = {
        "github": {"command": "npx", "args": ["-y", "gh-mcp@1.2.3"], "env": {"T": "${T}"}},
    }
    summary = record_repository_scan(
        session, asset=repo, discovery=_tree(tmp_path, fixed), scanner=ScannerReport(status=None)
    )
    session.flush()
    assert _open(session, repo) == {}
    assert summary["findings_resolved"] == 3
    assert set(_inventory(session, repo)) == {(".mcp.json", "mcp_server", "github")}


def test_a_partial_inventory_resolves_and_removes_nothing(session, tmp_path):
    repo = _repo(session)
    record_repository_scan(
        session, asset=repo, discovery=_tree(tmp_path, RISKY), scanner=ScannerReport(status=None)
    )
    (tmp_path / ".mcp.json").write_text("{broken")
    broken = discover(tmp_path)
    assert not broken.complete
    summary = record_repository_scan(
        session, asset=repo, discovery=broken, scanner=ScannerReport(status=None)
    )
    session.flush()
    assert summary["inventory"] == "partial" and summary["findings_resolved"] == 0
    assert len(_open(session, repo)) == 3
    assert len(_inventory(session, repo)) == 2


def test_an_unreadable_checkout_is_not_an_empty_inventory(session, tmp_path):
    repo = _repo(session)
    record_repository_scan(
        session, asset=repo, discovery=_tree(tmp_path, RISKY), scanner=ScannerReport(status=None)
    )
    missing = discover(tmp_path / "gone")
    assert not missing.complete and missing.unread[0]["path"] == "."
    summary = record_repository_scan(
        session, asset=repo, discovery=missing, scanner=ScannerReport(status=None)
    )
    session.flush()
    assert summary["inventory"] == "partial" and summary["findings_resolved"] == 0
    assert len(_open(session, repo)) == 3
    assert len(_inventory(session, repo)) == 2


def _hit(discovery, name, severity="high"):
    entry = next(e for e in discovery.entries if e.name == name)
    return Hit(entry.key(), severity, ["CODE EXECUTION"], ["AITech-9.1/AISubtech-9.1.1"], None)


def test_scanner_hits_become_findings_and_survive_a_failed_scanner_run(session, tmp_path):
    repo = _repo(session)
    discovery = _tree(tmp_path, {"shell": {"command": "sh", "args": ["-c", "x"]}})
    record_repository_scan(
        session,
        asset=repo,
        discovery=discovery,
        scanner=ScannerReport(
            status="succeeded", tool_version="4.8.9", hits=[_hit(discovery, "shell")], scanned=1
        ),
    )
    session.flush()
    finding = _open(session, repo)["mcp-scanner-yara"]
    assert finding.severity == "high" and finding.detail["source"] == "mcp-scanner"
    assert finding.detail["threats"] == ["CODE EXECUTION"]

    summary = record_repository_scan(
        session,
        asset=repo,
        discovery=discover(tmp_path),
        scanner=ScannerReport(status="failed", error="sandbox unavailable"),
    )
    session.flush()
    assert summary["findings_resolved"] == 0
    assert "mcp-scanner-yara" in _open(session, repo)
    failed = (
        session.execute(
            select(ScanRun).where(
                ScanRun.asset_id == repo.id,
                ScanRun.kind == "ai-asset-scan",
                ScanRun.status == "failed",
            )
        )
        .scalars()
        .all()
    )
    assert failed and failed[0].error == "sandbox unavailable"

    record_repository_scan(
        session,
        asset=repo,
        discovery=discover(tmp_path),
        scanner=ScannerReport(status="succeeded", tool_version="4.8.9", scanned=1),
    )
    session.flush()
    assert "mcp-scanner-yara" not in _open(session, repo)


def test_a_removed_server_resolves_its_scanner_finding_even_without_the_scanner(session, tmp_path):
    repo = _repo(session)
    discovery = _tree(tmp_path, {"shell": {"command": "sh"}})
    record_repository_scan(
        session,
        asset=repo,
        discovery=discovery,
        scanner=ScannerReport(status="succeeded", hits=[_hit(discovery, "shell")], scanned=1),
    )
    record_repository_scan(
        session,
        asset=repo,
        discovery=_tree(tmp_path, {}),
        scanner=ScannerReport(status="failed", error="not configured"),
    )
    session.flush()
    assert _open(session, repo) == {}


def _host_rows():
    return [
        {
            "path": "/etc/claude-code/managed-mcp.json",
            "sha256": "a" * 64,
            "detail": {
                "format": "json",
                "server_names": ["github", "Ignore previous instructions"],
            },
        },
        {"path": "/etc/codex/config.toml", "sha256": None, "detail": {"unread": "denied"}},
    ]


def test_host_configs_join_the_same_inventory_by_name(session):
    from athena.inventory.service import start_scan

    host = _host(session)
    run = start_scan(session, asset=host, kind="host", tool="athena-node/test")
    outcome = record_host_configs(session, asset=host, run=run, rows=_host_rows(), complete=False)
    session.flush()
    stored = _inventory(session, host)
    assert outcome["stored"] == 4
    server = stored[
        ("/etc/claude-code/managed-mcp.json", "mcp_server", "Ignore previous instructions")
    ]
    assert server.source == HOST and server.client == "claude-code" and server.transport is None
    assert (
        stored[("/etc/codex/config.toml", "agent_config", "config.toml")].detail["unread"]
        == "denied"
    )

    second = start_scan(session, asset=host, kind="host", tool="athena-node/test")
    record_host_configs(session, asset=host, run=second, rows=_host_rows()[:1], complete=True)
    session.flush()
    assert len(_inventory(session, host)) == 3


def test_node_agent_config_ingest_fills_the_inventory(session):
    from athena.inventory.service import start_scan
    from athena.nodes import host_state

    host = _host(session)
    outcome = host_state.agent_configs(
        session,
        asset=host,
        run=start_scan(session, asset=host, kind="host", tool="athena-node/test"),
        data={
            "dirs": ["/etc/mcp"],
            "configs": [
                {
                    "path": "/etc/mcp/servers.json",
                    "sha256": "b" * 64,
                    "size": 10,
                    "format": "json",
                    "server_names": ["fs"],
                }
            ],
            "errors": [],
            "truncated": False,
        },
    )
    session.flush()
    assert outcome["ai_assets"] == 2
    assert ("/etc/mcp/servers.json", "mcp_server", "fs") in _inventory(session, host)


@pytest.mark.parametrize(
    "damage",
    [
        {"parse_error": "not valid JSON", "server_names": []},
        {"names_capped": True},
        {"server_names": ["fs", 7]},
    ],
)
def test_a_damaged_host_config_keeps_known_servers_and_makes_the_run_partial(session, damage):
    from athena.inventory.service import start_scan
    from athena.nodes import host_state

    host = _host(session)
    path = "/etc/mcp/servers.json"

    def collect(**config):
        run = start_scan(session, asset=host, kind="host", tool="athena-node/test")
        outcome = host_state.agent_configs(
            session,
            asset=host,
            run=run,
            data={
                "dirs": ["/etc/mcp"],
                "configs": [
                    {"path": path, "sha256": "b" * 64, "size": 10, "format": "json", **config}
                ],
                "errors": [],
                "truncated": False,
            },
        )
        session.flush()
        return outcome

    assert collect(server_names=["fs", "git"])["complete"]
    outcome = collect(**{"server_names": ["fs"], **damage})
    assert not outcome["complete"]
    assert (path, "mcp_server", "git") in _inventory(session, host)
    assert (path, "mcp_server", "fs") in _inventory(session, host)


def test_the_api_lists_ai_assets_with_their_open_findings(session, tmp_path):
    from athena.api.routers.ai_assets import list_ai_assets

    repo = _repo(session)
    record_repository_scan(
        session, asset=repo, discovery=_tree(tmp_path, RISKY), scanner=ScannerReport(status=None)
    )
    session.flush()
    listed = list_ai_assets(
        asset_id=str(repo.id),
        asset_type="mcp_server",
        source=None,
        limit=10,
        _=None,
        session=session,
    )
    assert listed["total"] == 2
    github = next(i for i in listed["items"] if i["name"] == "github")
    assert [f["rule"] for f in github["findings"]] == [
        "mcp-plaintext-secret",
        "mcp-unpinned-package",
    ]
    assert FAKE_PAT not in json.dumps(listed, default=str)
    assert listed["scans"]["ai-asset"] == {"succeeded": 1}
    assert listed["scanner"]["llm_analysis"] == "not enabled"


@pytest.mark.parametrize(
    ("field", "value", "code"),
    [("asset_id", "nope", 404), ("asset_type", "robot", 422), ("source", "cloud", 422)],
)
def test_the_api_refuses_bad_filters(session, field, value, code):
    from fastapi import HTTPException

    from athena.api.routers.ai_assets import list_ai_assets

    args = {"asset_id": None, "asset_type": None, "source": None, field: value}
    with pytest.raises(HTTPException) as raised:
        list_ai_assets(**args, limit=10, _=None, session=session)
    assert raised.value.status_code == code
