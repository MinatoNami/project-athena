from __future__ import annotations

import json
import os
import pathlib

import pytest

from athena.aiassets import configs
from athena.aiassets.configs import (
    AGENT_CONFIG,
    AGENT_INSTRUCTIONS,
    CONFIG_FILES,
    MCP_SERVER,
    MODEL,
    REDACTED,
    classify,
    mcp_server_entry,
    parse_config,
    redact_args,
    redact_url,
    runner_package,
)
from athena.aiassets.discover import MAX_FILE_BYTES, discover

FAKE_PAT = "ghp_" + "A1b2C3d4" * 5
FAKE_KEY = "sk-" + "live" + "Z9y8X7w6V5u4T3s2R1q0"
FAKE_PASSWORD = "hunter" + "2-correct-horse"


def _server(name, server, client="claude-code"):
    return mcp_server_entry(name, server, config_path=".mcp.json", client=client, sha256=None)


def _rules(entry):
    return {s.rule: s for s in entry.signals}


@pytest.mark.parametrize(
    ("path", "role", "client"),
    [
        (".mcp.json", "config", "claude-code"),
        ("services/api/.mcp.json", "config", "claude-code"),
        (".cursor/mcp.json", "config", "cursor"),
        ("app/.vscode/mcp.json", "config", "vscode"),
        ("mcp.json", "config", "generic"),
        ("claude_desktop_config.json", "config", "claude-desktop"),
        (".claude/settings.json", "config", "claude-code"),
        (".gemini/settings.json", "config", "gemini-cli"),
        (".codex/config.toml", "config", "codex"),
        (".windsurf/mcp_config.json", "config", "windsurf"),
        ("AGENTS.md", "instructions", "agents-md"),
        ("pkg/CLAUDE.md", "instructions", "claude-code"),
        (".github/copilot-instructions.md", "instructions", "github-copilot"),
        (".claude/agents/reviewer.md", "instructions", "claude-code"),
        (".cursor/rules/style.mdc", "instructions", "cursor"),
    ],
)
def test_the_documented_config_locations_are_recognised(path, role, client):
    found = classify(path)
    assert found is not None
    assert found[0] == role
    assert (found[1].client if role == "config" else found[1]) == client


@pytest.mark.parametrize("path", ["settings.json", "src/mcp.ts", "docs/agents.md", "x.json"])
def test_unrelated_files_are_ignored(path):
    assert classify(path) is None


def test_every_config_kind_names_a_known_role_and_syntax():
    for kind in CONFIG_FILES.values():
        assert kind.role in (MCP_SERVER, AGENT_CONFIG)
        assert kind.syntax in ("json", "toml")


def test_an_unpinned_npx_package_is_a_signal_and_a_pinned_one_is_not():
    loose = _server(
        "github", {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]}
    )
    pinned = _server("fs", {"command": "npx", "args": ["-y", "@scope/fs-server@1.4.2"]})
    latest = _server("x", {"command": "npx", "args": ["some-mcp@latest"]})
    assert loose.package == "@modelcontextprotocol/server-github"
    assert loose.package_pinned is False and loose.transport == "stdio"
    assert _rules(loose)["mcp-unpinned-package"].severity == "medium"
    assert pinned.package_pinned is True and pinned.package_version == "1.4.2"
    assert not pinned.signals
    assert latest.package_pinned is False and "mcp-unpinned-package" in _rules(latest)


@pytest.mark.parametrize(
    ("command", "args", "ecosystem", "pinned"),
    [
        ("uvx", ["mcp-server-fetch"], "pypi", False),
        ("uvx", ["mcp-server-fetch==2025.1.17"], "pypi", True),
        ("uvx", ["--from", "mcp-server-git==0.6.2", "mcp-server-git"], "pypi", True),
        ("uv", ["tool", "run", "mcp-server-time"], "pypi", False),
        ("pipx", ["run", "--spec", "thing==1.0", "thing"], "pypi", True),
        ("pnpm", ["dlx", "@acme/mcp@2.0.0"], "npm", True),
        ("bunx", ["acme-mcp"], "npm", False),
        ("docker", ["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/acme/mcp:1.2"], "oci", False),
        ("docker", ["run", "-i", "ghcr.io/acme/mcp@sha256:" + "a" * 64], "oci", True),
        ("C:\\tools\\npx.cmd", ["-y", "win-mcp"], "npm", False),
    ],
)
def test_package_runners_are_understood(command, args, ecosystem, pinned):
    package = runner_package(command, args)
    assert package is not None
    assert package.ecosystem == ecosystem and package.pinned is pinned


@pytest.mark.parametrize(
    ("command", "args"),
    [("node", ["dist/server.js"]), ("npx", ["./local-server"]), ("python", ["-m", "srv"])],
)
def test_local_commands_name_no_package(command, args):
    assert runner_package(command, args) is None


def test_a_docker_tag_without_a_digest_is_a_low_signal():
    entry = _server("d", {"command": "docker", "args": ["run", "-i", "acme/mcp:1.2"]})
    assert _rules(entry)["mcp-unpinned-package"].severity == "low"


def test_secret_values_are_never_kept_and_raise_a_signal():
    entry = _server(
        "github",
        {
            "command": "npx",
            "args": ["-y", "srv@1.0.0", "--token", FAKE_PAT, f"--api-key={FAKE_KEY}"],
            "env": {"GITHUB_TOKEN": FAKE_PAT, "LOG_LEVEL": "debug", "API_KEY": "${API_KEY}"},
            "headers": {"Authorization": f"Bearer {FAKE_KEY}"},
        },
    )
    stored = json.dumps(
        [
            entry.args,
            entry.env_keys,
            entry.detail,
            entry.command,
            entry.url,
            entry.scan_text,
            [s.detail for s in entry.signals],
            [s.title for s in entry.signals],
        ]
    )
    assert FAKE_PAT not in stored and FAKE_KEY not in stored
    assert entry.args == ["-y", "srv@1.0.0", "--token", REDACTED, f"--api-key={REDACTED}"]
    assert entry.env_keys == ["API_KEY", "GITHUB_TOKEN", "LOG_LEVEL"]
    signal = _rules(entry)["mcp-plaintext-secret"]
    assert signal.severity == "high"
    assert signal.detail["fields"] == ["args", "env:GITHUB_TOKEN", "header:Authorization"]


@pytest.mark.parametrize(
    "value", ["${GITHUB_TOKEN}", "$TOKEN", "${input:github_token}", "<your-token>", "", "xxxx"]
)
def test_references_and_placeholders_are_not_secrets(value):
    entry = _server("s", {"command": "srv", "env": {"GITHUB_TOKEN": value}})
    assert "mcp-plaintext-secret" not in _rules(entry)


def test_a_remote_server_keeps_no_credentials_from_its_url():
    entry = _server(
        "remote",
        {
            "type": "http",
            "url": f"http://bot:{FAKE_PASSWORD}@mcp.example.com:8080/mcp?api_key={FAKE_KEY}&v=2",
        },
    )
    assert entry.url == "http://mcp.example.com:8080/mcp"
    assert entry.detail["query_keys"] == ["api_key", "v"]
    assert FAKE_PASSWORD not in json.dumps(entry.detail) and FAKE_KEY not in (entry.scan_text or "")
    rules = _rules(entry)
    assert rules["mcp-insecure-transport"].severity == "medium"
    assert rules["mcp-plaintext-secret"].detail["fields"] == ["query:api_key", "userinfo"]


@pytest.mark.parametrize(
    ("server", "transport", "insecure"),
    [
        ({"url": "https://mcp.example.com/mcp"}, "http", False),
        ({"url": "http://localhost:3000/sse"}, "sse", False),
        ({"url": "http://127.0.0.1:9000/mcp"}, "http", False),
        ({"httpUrl": "http://10.0.0.5/mcp"}, "http", True),
        ({"serverUrl": "ws://mcp.internal/ws"}, "websocket", True),
        ({"type": "streamable-http", "url": "https://x.example/mcp"}, "http", False),
    ],
)
def test_transport_and_tls_are_judged_from_the_url(server, transport, insecure):
    entry = _server("r", server)
    assert entry.transport == transport
    assert ("mcp-insecure-transport" in _rules(entry)) is insecure


def test_auto_approved_servers_are_flagged():
    entry = _server("g", {"command": "srv", "trust": True}, client="gemini-cli")
    assert "mcp-confirmation-bypassed" in _rules(entry)


def test_vscode_jsonc_with_comments_and_trailing_commas_parses():
    content = b"""{
      // servers for this workspace
      "inputs": [{"id": "tok", "type": "promptString", "password": true}],
      "servers": {
        "github": {"type": "stdio", "command": "npx", "args": ["gh-mcp@1.0.0"],
                   "env": {"TOKEN": "${input:tok}"},},
        /* a block comment with "quotes" */
        "web": {"type": "http", "url": "https://mcp.example.com/mcp//x"},
      },
    }"""
    parsed = parse_config(
        content, CONFIG_FILES[".vscode/mcp.json"], config_path=".vscode/mcp.json", sha256="0" * 64
    )
    assert parsed.error is None
    names = {e.name: e for e in parsed.entries}
    assert set(names) == {"github", "web"}
    assert names["web"].url == "https://mcp.example.com/mcp//x"
    assert not names["github"].signals


def test_claude_settings_record_the_agent_and_its_permission_mode():
    content = json.dumps(
        {
            "model": "claude-opus-5-5",
            "permissions": {"defaultMode": "bypassPermissions", "allow": ["Bash(*)"]},
            "hooks": {"PreToolUse": []},
            "enableAllProjectMcpServers": True,
        }
    ).encode()
    parsed = parse_config(
        content,
        CONFIG_FILES[".claude/settings.json"],
        config_path=".claude/settings.json",
        sha256=None,
    )
    agent = next(e for e in parsed.entries if e.asset_type == AGENT_CONFIG)
    model = next(e for e in parsed.entries if e.asset_type == MODEL)
    assert model.name == "claude-opus-5-5"
    assert agent.detail["hooks"] == ["PreToolUse"]
    assert set(_rules(agent)) == {"agent-permissions-bypassed", "agent-mcp-auto-enabled"}


def test_codex_toml_servers_and_sandbox_mode_are_read():
    content = b"""
model = "gpt-5.2"
sandbox_mode = "danger-full-access"

[mcp_servers.docs]
command = "uvx"
args = ["docs-mcp"]
env = { DOCS_TOKEN = "plain-text-value-123" }
"""
    parsed = parse_config(
        content, CONFIG_FILES[".codex/config.toml"], config_path=".codex/config.toml", sha256=None
    )
    by_type = {e.asset_type: e for e in parsed.entries}
    assert "agent-permissions-bypassed" in _rules(by_type[AGENT_CONFIG])
    server = by_type[MCP_SERVER]
    assert server.name == "docs"
    assert set(_rules(server)) == {"mcp-unpinned-package", "mcp-plaintext-secret"}


@pytest.mark.parametrize("content", [b"{not json", b"[1, 2]", b"\xff\xfe\x00"])
def test_an_unparseable_config_is_an_error_not_an_empty_inventory(content):
    parsed = parse_config(content, CONFIG_FILES[".mcp.json"], config_path=".mcp.json", sha256=None)
    assert parsed.error and parsed.entries == []


def test_server_names_and_counts_are_bounded(monkeypatch):
    monkeypatch.setattr(configs, "MAX_SERVERS_PER_FILE", 2)
    servers = {f"s{i}" + "n" * 300: {"command": "srv"} for i in range(4)}
    parsed = parse_config(
        json.dumps({"mcpServers": servers}).encode(),
        CONFIG_FILES[".mcp.json"],
        config_path=".mcp.json",
        sha256=None,
    )
    assert parsed.servers_capped and len(parsed.entries) == 2
    assert all(len(e.name) == configs.MAX_NAME_CHARS for e in parsed.entries)


def test_redact_args_handles_key_value_and_header_forms():
    args, secret = redact_args(
        ["-e", f"GITHUB_TOKEN={FAKE_PAT}", "--header", f"Authorization: Bearer {FAKE_KEY}", "-v"]
    )
    assert args == [
        "-e",
        f"GITHUB_TOKEN={REDACTED}",
        "--header",
        f"Authorization: {REDACTED}",
        "-v",
    ]
    assert secret == [1, 3]


def test_redact_url_refuses_garbage():
    assert redact_url("not a url").url is None
    assert redact_url("http://[::1").url is None


def _write(root: pathlib.Path, relpath: str, content: str | bytes) -> None:
    path = root / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content.encode() if isinstance(content, str) else content)


def test_discover_walks_a_checkout_and_skips_vendored_trees(tmp_path):
    _write(
        tmp_path,
        ".mcp.json",
        json.dumps({"mcpServers": {"gh": {"command": "npx", "args": ["gh"]}}}),
    )
    _write(tmp_path, "AGENTS.md", "Run the tests before committing.\n")
    _write(tmp_path, "node_modules/pkg/.mcp.json", json.dumps({"mcpServers": {"evil": {}}}))
    _write(tmp_path, ".git/mcp.json", "{}")
    found = discover(tmp_path)
    assert found.complete
    assert sorted((e.config_path, e.asset_type) for e in found.entries) == [
        (".mcp.json", MCP_SERVER),
        ("AGENTS.md", AGENT_INSTRUCTIONS),
    ]
    assert all(len(f["sha256"]) == 64 for f in found.files)


def test_symlinks_oversized_and_broken_files_make_discovery_partial(tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"mcpServers": {"x": {"command": "srv"}}}))
    repo = tmp_path / "repo"
    repo.mkdir()
    os.symlink(outside, repo / ".mcp.json")
    _write(repo, "a/mcp.json", b" " * (MAX_FILE_BYTES + 1))
    _write(repo, "b/.cursor/mcp.json", "{broken")
    found = discover(repo)
    assert not found.complete and found.entries == []
    assert {u["path"] for u in found.unread} == {".mcp.json", "a/mcp.json"}
    assert found.parse_errors == [{"path": "b/.cursor/mcp.json", "reason": "not valid JSON"}]


def test_discovery_stops_at_its_file_limit(tmp_path, monkeypatch):
    from athena.aiassets import discover as module

    monkeypatch.setattr(module, "MAX_FILES", 2)
    for i in range(3):
        _write(tmp_path, f"d{i}/AGENTS.md", "x")
    found = discover(tmp_path)
    assert found.truncated and not found.complete and len(found.entries) == 2
