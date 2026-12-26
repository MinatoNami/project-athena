# Athena node agent

`install-node.sh` installs `athena-node` as a systemd service running as the unprivileged `athena-node` account. The unit (`athena-node.service`) keeps the filesystem read-only (`ProtectSystem=strict`), hides home directories (`ProtectHome=true`) and grants no capabilities. The agent runs only named, read-only collectors with fixed arguments; it has no shell and no generic exec path.

The installer records how the binary was verified in `/etc/athena-node/binary-provenance`, which only root can write. Installs before this change kept it in `/var/lib/athena-node`, which the agent owns; re-running the installer moves the record and removes the old one.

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

## Per-user paths (opt-in)

`ProtectHome=true` hides `/home`, `/root` and `/run/user`, so per-user agent configs (for example `~/.claude.json` or `~/.cursor/mcp.json`) are invisible by default, and the agent and core both refuse system paths there. That stays the default.

An operator can opt a host in to an exact list of per-user files:

```
install-node.sh --core URL --token TOKEN \
    --user-path /home/alice/.claude.json --user-path /home/alice/.cursor/mcp.json
```

Each path must be a canonical `.json` or `.toml` file under `/home/<user>/` or `/root/`, using only letters, digits, `.`, `_` and `-` (at most 64). The installer:

1. writes the list to `/etc/athena-node/user-paths` (root-owned, one path per line);
2. renders [`athena-node.service.d/user-paths.conf.template`](athena-node.service.d/user-paths.conf.template) to `/etc/systemd/system/athena-node.service.d/user-paths.conf`:

   ```
   [Service]
   ProtectHome=tmpfs
   BindReadOnlyPaths=-/home/alice/.claude.json -/home/alice/.cursor/mcp.json
   ```

   `ProtectHome=tmpfs` mounts empty directories over the homes and `BindReadOnlyPaths=` binds in only the listed files, read-only (a leading `-` ignores a file that does not exist). Nothing else in any home directory becomes visible;
3. enrols, and the agent reports the list. Core validates it, records it on the node (`user_paths`) and audits `NODE_READ_SCOPE_WIDENED` with the enrolment token used.

Collection is checked three times. Core sends only the paths recorded for the node in the `list_agent_configs` task. The agent reads a path only if core asked for it **and** it is in `/etc/athena-node/user-paths`; a path core asks for that the host did not opt in is reported as an error and makes the run partial. Core stores only system paths and recorded per-user paths, and any other path makes the run partial and is dropped. As with system-wide configs, only the path, SHA-256, size and MCP server names leave the host.

Changing the list on an enrolled host widens what the agent reads, so the installer refuses unless a fresh `--token` is given to re-enrol. `--no-user-paths` removes the list and the drop-in; then narrow the record in core too (`DELETE /api/v1/nodes/{node_id}/user-paths`, admin with step-up, audited as `NODE_READ_SCOPE_NARROWED`), or each collection will report the paths as not opted in.

The agent has no capabilities, so each listed file must itself be readable by `athena-node`, for example `setfacl -m u:athena-node:r /home/alice/.claude.json`; an unreadable file is reported as unread and the run is partial. The bind is set up by systemd as root when the service starts, so a user who replaces a listed file with a symlink can point it at another file; the agent still reads it with its own permissions and sends only a hash and MCP server names. See [ADR 0038](../../docs/decisions/0038-per-user-read-scope.md).

