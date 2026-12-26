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

### Enabling authentication events

The agent account cannot read the system journal by default, and `list_auth_events` fails rather than report an empty, misleading result. To opt a host in, add a drop-in:

```
# /etc/systemd/system/athena-node.service.d/journal.conf
[Service]
SupplementaryGroups=systemd-journal
```

then `systemctl daemon-reload && systemctl restart athena-node`. This lets the agent read the whole journal, although it only ever asks for the `auth` and `authpriv` facilities.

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
