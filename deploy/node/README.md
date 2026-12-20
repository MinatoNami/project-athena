# Athena node agent

`install-node.sh` installs `athena-node` as a systemd service running as the unprivileged `athena-node` account. The unit (`athena-node.service`) keeps the filesystem read-only (`ProtectSystem=strict`), hides home directories (`ProtectHome=true`) and grants no capabilities. The agent runs only named, read-only collectors with fixed arguments; it has no shell and no generic exec path.

## Collectors

| Capability | What it reads | Notes |
|---|---|---|
| `get_system_info` | `/etc/os-release`, `uname -r` | |
| `list_packages` | `dpkg-query`, `rpm` or `apk` | |
| `list_processes` | `ps -eo pid=,user=,comm=` | Stored per host and replaced by each complete run. |
| `list_services` | `systemctl list-units --type=service` | Stored per host and replaced by each complete run. |
| `list_ports` | `ss` or `netstat` | |
| `inspect_docker` | the Docker API through the read-only proxy | |
| `check_file_integrity` | paths sent by core (`ATHENA_NODE_INTEGRITY_PATHS`) | SHA-256, mode, owner and mtime. Symlinks are recorded, never followed. Directories are walked up to 8 levels and 4,096 entries. |
| `list_pth_files` | `.pth` files in system site-packages (`/usr/lib/python3*/…`, `/usr/local/lib/python3*/…`, `/opt/*/lib/python3*/site-packages`) | Content up to 16 KiB per file is sent so core classifies start-up hooks with the same rules as code scans. |
| `list_agent_configs` | `*.json` and `*.toml` in `/etc/claude-code`, `/etc/codex`, `/etc/gemini-cli`, `/etc/mcp`, `/etc/cursor`, `/etc/opt/claude-code` | Only path, SHA-256, size and MCP server names leave the host. Commands, URLs, environment variables and every other value stay on the host. |
| `list_binaries` | ELF build IDs of package-owned binaries (dpkg file lists, the apk database or `rpm -qa`) and of running processes (`/proc/*/exe`) | Read with Go's `debug/elf`; nothing is executed. |
| `list_auth_events` | `journalctl --output=json` for the `auth` and `authpriv` facilities, last 2,000 entries | Needs journal access; see below. |

A run that hits a limit, cannot read a directory, or cannot read a file it should classify is recorded as **partial**. A partial or failed run never removes previously stored state and never resolves a finding.

### Configuring integrity paths

Core sends the list in each task. Set it on core, not on the host:

```
ATHENA_NODE_INTEGRITY_PATHS='["/etc/passwd","/etc/ssh/sshd_config","/etc/sudoers.d"]'
```

Paths must be absolute and canonical. `/proc`, `/sys`, `/dev`, `/home`, `/root` and `/run/user` are refused by both core and the agent. An empty list disables the collector. Files the agent cannot read, such as `/etc/shadow`, are still recorded with their metadata and a `hash_error`.

### Integrity findings

Each watched path has an accepted baseline: its first complete observation, or the state an operator last accepted. Only complete runs are compared with it. A changed hash, mode, owner or type, a watched path that appears or disappears, or a file added to or removed from a watched directory raises a `misconfiguration` finding on the host keyed on the path, audited as `FILE_INTEGRITY_CHANGED`. Changing `ATHENA_NODE_INTEGRITY_PATHS` itself raises nothing. A finding stays open even if the file is changed back; an operator reviews it on the node's **Files** tab and accepts the change as the new baseline (operator role, step-up and a reason, audited as `FILE_INTEGRITY_BASELINE_ACCEPTED`). See [ADR 0031](../../docs/decisions/0031-file-integrity-baseline.md).

### Enabling authentication events

`list_auth_events` runs `journalctl --output=json SYSLOG_FACILITY=4 SYSLOG_FACILITY=10` as the agent account, and refuses to run unless that account is root or in a journal-reader group, rather than report an empty, misleading result. The agent account is in none by default.

To opt a host in, pass `--auth-journal` to `install-node.sh`. It installs [`athena-node.service.d/auth-journal.conf`](athena-node.service.d/auth-journal.conf), which adds exactly one setting:

```
[Service]
SupplementaryGroups=systemd-journal
```

`systemd-journal` is the narrowest group that can read the system journal; the unit keeps every other restriction (`ProtectSystem=strict` already leaves `/var/log/journal` and `/run/log/journal` readable, and nothing becomes writable). The group lets the agent read the whole journal, although it only ever asks for the `auth` and `authpriv` facilities and sends core the cursor, timestamp, identifier, pid and message of at most 2,000 entries. `adm` would also work but grants all of `/var/log`, so it is not used.

To do it by hand, copy the file to `/etc/systemd/system/athena-node.service.d/auth-journal.conf` and run `systemctl daemon-reload && systemctl restart athena-node`. To opt out, run the installer with `--no-auth-journal` or delete that file and restart. Running the installer with neither flag leaves the current choice alone.

## Per-user paths (opt-in, not yet implemented)

`ProtectHome=true` hides `/home`, `/root` and `/run/user`, so per-user agent configs (for example `~/.claude.json` or `~/.cursor/mcp.json`) are invisible, and the agent and core both refuse paths there. This is the default and should stay the default.

The planned opt-in is a systemd drop-in that exposes exactly the listed files, read-only, and nothing else in the home directories:

```
# /etc/systemd/system/athena-node.service.d/user-paths.conf
[Service]
ProtectHome=tmpfs
BindReadOnlyPaths=-/home/alice/.claude.json -/home/alice/.cursor/mcp.json
```

`ProtectHome=tmpfs` mounts an empty tmpfs over the home directories and `BindReadOnlyPaths=` binds in only the named files (a leading `-` ignores a path that does not exist). Because this widens what the agent can read, the opt-in must be recorded on the node's enrolment in core before the collectors use it. Neither the recording nor per-user collection is implemented yet: today the agent collects system-wide paths only, and this drop-in alone changes nothing it reports.
