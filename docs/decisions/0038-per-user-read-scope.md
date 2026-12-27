# 0038 — Per-user agent configs: an opt-in read scope recorded on enrolment

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item 2.3 · [Node agent](../../deploy/node/README.md) · [ADR 0031](0031-file-integrity-baseline.md)

---

## Context

Most AI agent and MCP configs live in home directories (`~/.claude.json`, `~/.cursor/mcp.json`, `~/.codex/config.toml`). The node unit sets `ProtectHome=true`, and core and the agent refuse paths under `/home`, `/root` and `/run/user`, so `list_agent_configs` sees only system-wide configs. The plan allows an operator to opt a host in to listed per-user paths, provided the wider read scope is recorded on the node's enrolment before the collectors use it.

## Decision

**Exact files, not directories.** A per-user path is a canonical `.json` or `.toml` file under `/home/<user>/` or `/root/`, made of letters, digits, `.`, `_` and `-`, at most 64 per host. The same rule is enforced by the installer, the agent (`ValidUserPath`) and core (`validate_user_path`); a test keeps the three patterns identical. The character set also keeps the paths safe inside a systemd `BindReadOnlyPaths=` line (no whitespace, `:`, `%` or quotes).

**The host grants it; the kernel enforces it.** `install-node.sh --user-path …` writes `/etc/athena-node/user-paths` and renders `user-paths.conf.template` into a drop-in with `ProtectHome=tmpfs` and `BindReadOnlyPaths=-<path> …`. Home directories become empty tmpfs mounts with only the listed files bound in, read-only. The agent gains no capability, so each file must also be readable by `athena-node`.

**Core records it at enrolment.** The agent sends its local list in the enrolment request. Core validates it, stores it as `node.user_paths` (migration 0059) and writes `NODE_READ_SCOPE_WIDENED` with the list and the enrolment token used. Widening therefore always needs a fresh token minted by an administrator with step-up. The installer refuses to change the list on an enrolled host without one. An administrator with step-up can narrow the record to nothing (`DELETE /api/v1/nodes/{id}/user-paths`, audited `NODE_READ_SCOPE_NARROWED`); there is no API to widen it.

**Three checks before anything is collected or stored.**

1. Core puts only the recorded paths in the signed `list_agent_configs` task.
2. The agent reads a path only if core asked for it and it is in the host's local list. A path core asks for that the host did not opt in is reported as an error, which makes the run partial. A broken local list fails a per-user collection, but never a system-wide one.
3. At ingest, core accepts a config path only if it is a system path or one of the node's recorded per-user paths. Anything else is dropped and makes the run partial.

Per-user configs are stored with `scope: "user"` in their detail. As with system configs, only the path, SHA-256, size and MCP server names leave the host.

## Consequences

- The default is unchanged: with no opt-in, nothing under a home directory is readable, requested or stored.
- A host and core that disagree produce partial runs rather than silent gaps or silent extra reads.
- A user can replace a listed file with a symlink. systemd resolves the bind as root at service start, so the agent may then read another file, but only with its own permissions, and only a hash and server names leave the host.
- Changing a host's list means re-enrolling, which creates a new node identity. A dedicated widen-in-place flow, signed by the existing node key and approved in core, is left for later.
