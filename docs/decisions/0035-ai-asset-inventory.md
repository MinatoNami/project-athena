# 0035 — AI asset inventory and offline MCP scanning

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item 2.6 · invariants 4, 8 and 9

---

## Context

MCP servers and coding agents are configured by files that sit in repositories (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/settings.json`, …) and in system-wide directories on hosts. Those files name packages that run with the user's rights at agent start-up, remote endpoints, and often credentials. Item 2.6 asks Athena to inventory them, scan them with Cisco MCP Scanner, and export them as AI-BOM components.

Cisco MCP Scanner (Apache-2.0, 4.8.9 at the time of writing) has several modes. Its `config` and `known-configs` modes read a client config and then start each stdio server or connect to each remote one to list its tools. Its `static` mode reads pre-generated `tools/list` and `prompts/list` JSON and contacts nothing. Its LLM and API analyzers send content to a third party.

## Decision

1. **Where Athena looks.** Repository checkouts are searched for the locations listed in `core/athena/aiassets/configs.py` (`CONFIG_FILES`, `INSTRUCTION_FILES`, `INSTRUCTION_DIRS`): MCP configs for Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Roo Code, Amazon Q, Kiro, Gemini CLI, Codex and Zed; Claude Code and Codex agent settings; LangGraph `langgraph.json`; and agent instruction files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, Copilot instructions, `.claude/agents`, `.claude/commands`, `.cursor/rules`, `.github/agents`, `.github/prompts`). `node_modules`, `.git` and virtualenvs are skipped, symlinks are never followed, and files over 1 MiB are reported unread. Hosts report what the 2.3 node collector already reads: config path, hash and server names.
2. **What is stored.** One `ai_asset` row per MCP server, agent config, instruction file or declared model: transport, command, args with secret-looking values replaced by `[REDACTED]`, URL without userinfo, query or fragment, the runner package and whether it is pinned, and env and header **names** only. Secret values are never stored, logged or exported.
3. **Risk signals become `ai_asset` findings** through `record_finding`: a credential written into the config (high), an unpinned `npx`/`uvx`/`dlx`/`pipx` package (medium) or container tag without digest (low), plain HTTP or WS to a non-loopback host (medium), auto-approved tools or a permission-bypass mode (medium), and project MCP servers auto-enabled (low). Findings resolve only after a complete inventory (`resolve_absent`, partial never counts as clean); scanner findings stay open while the scanner itself has not completed.
4. **The scanner runs in `static` mode only, YARA only.** Athena writes a `tools.json` (one entry per MCP server, its redacted command and URL as the description, under an opaque name) and a `prompts.json` (instruction file text, capped at 64 KiB) to a scratch directory, and runs `mcp-scanner --analyzers yara --format raw static --tools … --prompts …` in the no-network sandbox with the work volume mounted read-only. `config` and `known-configs` are never used, because they would execute or contact the servers being assessed.
5. **LLM analysis is not enabled.** If it is added, it must run through Athena's model gateway (local-only by default, secrets blocked) and not through the scanner's own LLM client. That is out of scope here.
6. **The image is built by the operator.** Upstream publishes only a PyPI package, no container image. `deploy/scanners/mcp-scanner/Dockerfile` builds one from a digest-pinned base and `cisco-ai-mcp-scanner==4.8.9`. `ATHENA_MCP_SCANNER_IMAGE` is empty by default and refused unless it is `name:version@sha256:digest`. While it is unset, configs are inventoried, the scanner run is recorded as failed with the reason, and nothing is reported clean.
7. **Export.** The CycloneDX export moves to 1.7. MCP servers are `services` (with `endpoints` for remote ones), their runner packages are `application` or `container` components linked by `dependencies`, config and instruction files are `file` components with SHA-256, and declared models are `machine-learning-model` components. MCP details are `athena:mcp:*` properties.

## Consequences

- Until a release pipeline builds and pins the scanner image, the scanner half of 2.6 is inert, visibly.
- The scanner image's Python dependencies are pinned by the package's own constraints, not hash-locked; a lock file with `--require-hashes` is open work.
- Host configs are inventoried by name only. Reading commands, URLs and packages from host configs needs the node collector to report them (with values redacted on the node), which is open work.
- Scanning what a server's tools actually say requires its `tools/list`, which Athena does not fetch, because fetching it means running the server.
