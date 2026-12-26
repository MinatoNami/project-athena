# Athena node agent

`install-node.sh` installs `athena-node` as a systemd service running as the unprivileged `athena-node` account. The unit (`athena-node.service`) keeps the filesystem read-only (`ProtectSystem=strict`), hides home directories (`ProtectHome=true`) and grants no capabilities. The agent runs only named, read-only collectors with fixed arguments; it has no shell and no generic exec path.

The installer records how the binary was verified in `/etc/athena-node/binary-provenance`, which only root can write. Installs before this change kept it in `/var/lib/athena-node`, which the agent owns; re-running the installer moves the record and removes the old one.

An install or upgrade counts as done only once the new agent, and the helper with `--with-helper`, have kept the same process for 15 seconds. They are enabled at boot only after that. Before it replaces anything, the installer copies the earlier binaries, units, drop-ins, provenance record, grant key and helper configuration to a directory that only root can read. If anything fails or is interrupted before the end:

- all of them are restored together, systemd is reloaded, and each service is put back as it was: running or stopped, enabled or not. Failing to add or upgrade the helper therefore also restores the earlier agent.
- a first install is removed, except for the `athena-node` account and an identity that was already enrolled: run the installer again without `--token`.
- if the restore itself fails, the installer says so and keeps the copies in `/etc/athena-node/previous-install.*`, where `original-paths` lists where each belongs. Delete that directory once the host is repaired.

A power loss or `kill -9` cannot be handled this way. It leaves the same directory behind to restore from by hand.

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

## Privileged helper (opt-in)

The agent never changes the host. Host actions run in a separate binary, `athena-helper`, installed only when you pass `--with-helper`:

```
sudo ./install-node.sh --core https://athena.example --token <token> \
    --with-helper --helper-binary ./athena-helper-linux-amd64 \
    --grant-public-key ./grant.pub \
    --helper-actions host.firewall_block,indicator.block,host.service_stop
```

- Each release publishes `athena-helper-linux-amd64` and `athena-helper-linux-arm64` with their `.sigstore.json` bundles, signed by the same release identity as the agent. Keep the bundle next to the binary, or pass `--helper-bundle`.
- The installer stages and checks both binaries, the grant key and the helper configuration before it changes the host. On a first enrolment, the check that the grant key differs from the node-task key runs once core has returned that key, and still before any helper file is installed.
- `--grant-public-key` is the **signer's grant public key** (raw 32 bytes or base64). The helper refuses to start if it equals the node-task key core signs tasks with.
- `--helper-actions` limits which actions the helper accepts; without it every action below is enabled. The list is written to `/etc/athena-helper/helper.json`, which every successful run with `--with-helper` replaces: add `protected_hosts` and other settings of your own again afterwards.
- The helper has its own unit (`athena-helper.service`), runs as root with a reduced capability bounding set, and listens only on `/run/athena-helper/helper.sock` (mode 0660, group `athena-node`). It has no shell and runs only allowlisted absolute binaries with fixed arguments.

| Action | What the helper does | Refuses | Inverse |
|---|---|---|---|
| `host.firewall_block`, `indicator.block` | adds a `drop` rule to its own nftables table `inet athena_helper` (`input`, `output` or both) | Athena's core host (from the agent's core URL, resolved at apply time; fail closed), extra `protected_hosts`, loopback, networks wider than /8 or /16 | deletes the rule by handle |
| `host.service_stop` | `systemctl stop` and optionally `disable` | sshd/ssh, the agent, the helper, docker, containerd, dbus, polkit, networking, `systemd-*`, `getty@*`, extra `protected_units`, and any alias of these | `enable` and `start` back to the snapshot |
| `host.container_isolate` | disconnects the container from every network via the Docker API socket | containers named `athena*`, compose project `athena`, `org.athena.*` labels, host-network containers, extra `protected_containers` | reconnects each network with its aliases and IPAM config |
| `host.package_pin` | `apt-get install pkg=ver` and `apt-mark hold`, or `dnf -y install pkg-ver` | packages that are not installed | unhold, and reinstall the previous version only if the grant says `reinstall_previous` |
| `sensor.policy_apply`, `sensor.policy_remove` | writes the grant's Tetragon TracingPolicy, after checking its SHA-256 content hash, to `/etc/tetragon/tetragon.tp.d/athena-<name>.yaml` (mode 0600) and loads it with `tetra tracingpolicy add <file>`; remove runs `tetra tracingpolicy delete <name>` and deletes the file | a hash that does not match the document, namespaced policies, enforcing actions in `observe` mode, uprobe `Override` always, actions Athena does not support, a loaded policy of the same name that Athena did not write, (apply) a file on disk whose hash is not the one the grant's `replaces` names, or any file when `replaces` is null, and (remove) a file on disk that is not the named version | restores the snapshot: the previous file and loaded state |

Every grant is verified by the helper itself: signature against the pinned key, `key_id`, `target` equal to `node:<this node>`, a 15-minute maximum lifetime, expiry, a nonce cache persisted in `/var/lib/athena-helper/state.json`, and the revocation list the agent fetches from core just before each delivery. The helper snapshots before applying, verifies afterwards, and rolls back with the inverse when verification fails; its journal lets the executor ask for a verify or rollback later, even after the grant has expired. A sensor policy rollback is refused once a later grant has changed the same policy on the node, so an old rollback cannot remove its replacement, and the older grant no longer verifies, even if the later one put the same document back. A grant that is delivered again is never applied twice: the helper reports its journaled and observed state, and the agent resends a result that core has not accepted yet. If the agent cannot reach the helper or fetch the revocation list, it reports nothing and core offers the grant again until it expires. Results travel back signed by the node's enrolment key.
