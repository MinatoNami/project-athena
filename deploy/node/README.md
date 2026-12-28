# Athena node agent

`install-node.sh` installs `athena-node` as a systemd service running as the unprivileged `athena-node` account. The unit (`athena-node.service`) keeps the filesystem read-only (`ProtectSystem=strict`), hides home directories (`ProtectHome=true`) and grants no capabilities. The agent runs only named, read-only collectors with fixed arguments; it has no shell and no generic exec path.

The installer records how the binary was verified in `/etc/athena-node/binary-provenance`, which only root can write. Installs before this change kept it in `/var/lib/athena-node`, which the agent owns; re-running the installer moves the record and removes the old one.

An install or upgrade counts as done only once the new agent, and the helper with `--with-helper`, have kept the same process for 15 seconds. They are enabled at boot only after that. Before it replaces anything, the installer copies the earlier binaries, units, drop-ins (the authentication journal and per-user path opt-ins included), per-user path list, provenance record, grant key and helper configuration to a directory that only root can read. If anything fails or is interrupted before the end:

- all of them are restored together, systemd is reloaded, and each service is put back as it was: running or stopped, enabled or not. Failing to add or upgrade the helper therefore also restores the earlier agent.
- a first install is removed, except for the `athena-node` account and an identity that was already enrolled: run the installer again without `--token`. Opting in to other per-user paths still needs a fresh token, because core records them on enrolment.
- if the restore itself fails, the installer says so and keeps the copies in `/etc/athena-node/previous-install.*`, where `original-paths` lists where each belongs. Delete that directory once the host is repaired.

A power loss or `kill -9` cannot be handled this way. It leaves the same directory behind to restore from by hand.

## Reaching core

The agent only dials out. It needs HTTPS (or HTTP over a private overlay) to core's
five agent endpoints under `/api/v1/nodes/`, and nothing reaches the host from core.
Pass the address as `--core` when installing:

| Where core is | `--core` |
|---|---|
| Same host or network, API port reachable | `http://<core-host>:8000` (set `ATHENA_API_BIND` so the port is not only on `127.0.0.1`) |
| WireGuard or Tailscale overlay (recommended for other networks) | `http://<core overlay address>:8000`, with `ATHENA_API_BIND` set to that address and the overlay ACL limited to agent hosts |
| Through the gateway in [`deploy/gateway/`](../gateway/) | `https://athena.example.com`, the gateway's root |

Give the URL with **no path**. The agent appends `/api/v1/nodes/...` and signs that
exact path, so a gateway that serves core under a prefix, or strips one, breaks
every request with `401 Signature verification failed`. Enrolment uses the same
URL. A refused enrolment (`429 Too many enrolment attempts`) leaves the token
unused, so retry with the same token after the `Retry-After` delay. See
[Agents on other networks](../../README.md#agents-on-other-networks).

To move an enrolled host to a new address, for example from the overlay to a
gateway, edit `core_url` in `/var/lib/athena-node/node.json` and run
`systemctl restart athena-node`. The node keeps its identity and key, and the
signatures do not depend on the hostname. If `athena-helper` is installed, restart
it too (`systemctl restart athena-helper`). It reads the same URL at start-up to
decide which host it must never block, which is the gateway once agents use one.

On a Mac, edit `core_url` in `/Library/Application Support/athena-node/node.json` instead. Only
root can read that file, and it holds the node's private key, so do not copy it elsewhere. Then
restart the launch daemon, `com.athena.node`:

```bash
sudo nano "/Library/Application Support/athena-node/node.json"
sudo launchctl kickstart -k system/com.athena.node
sudo tail -n 5 /Library/Logs/athena-node.log
```

The newest `agent started` line in the log names the address in use, and a `poll failed` line
after it says why the agent cannot use core there. The Mac keeps its identity and needs no new
token. Re-running `install-node-macos.sh` with another `--core` does not change the address of a
Mac that is already enrolled.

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

## macOS

On a Mac the agent reads `sw_vers` and the IOPlatformUUID, Homebrew formulae and casks from
the Cellar and Caskroom, Python distributions and global npm packages, listening ports from
`lsof`, launchd services, and authentication events from the unified log. Python and npm
packages are matched against OSV; Homebrew has no OSV ecosystem, so those components are
inventoried but not matched. There is no privileged helper on macOS.

Each release publishes `athena-node-darwin-arm64` and `athena-node-darwin-amd64` with their
`.sigstore.json` bundles. Install one as a launch daemon from an Athena checkout, with an
enrolment token minted on the core (`athena node-token`):

```bash
sudo deploy/node/install-node-macos.sh --core https://athena.example --token <token> \
    --binary ./athena-node-darwin-arm64 --release-tag v1.2.3
```

The installer stages the binary and checks it against the same release identity as the Linux
installer before it installs or runs it, so a rejected binary leaves an existing install as it
was. It needs a `cosign` that only root can change; see [Installing cosign](#installing-cosign).
Keep the bundle next to the binary, or pass `--bundle`. For a build of your own, skip the check with a reason, which is logged:

```bash
(cd node && go build -o athena-node ./cmd/athena-node)
sudo deploy/node/install-node-macos.sh --core https://athena.example --token <token> \
    --binary node/athena-node --skip-verify "local build"
```

The agent is installed in `/Library/Athena/bin`, and how it was verified is recorded in
`/Library/Athena/binary-provenance`. Every directory on that path, and on the way to
`/Library/LaunchDaemons`, must be a real directory that only root can change; otherwise the
installer refuses. Earlier versions used `/usr/local/bin`, which a Homebrew user may own:
re-running the installer moves the daemon, keeps the identity and deletes the old copy without
running it.

The running daemon is stopped before any of its files is replaced or removed. If it does not stop
within 30 seconds, an upgrade or uninstall ends with an error and leaves those files as they were.

An upgrade counts as done only once the new daemon has kept the same process for 15 seconds. If
anything fails or is interrupted before that, the earlier binary, provenance record and plist are
restored together, and the earlier daemon is started again if that is safe.

The earlier daemon is started again only if nobody but root could control what it does. The installer
checks these in the daemon's own launch daemon file:

- its executable is a regular file, in directories, that only root can change;
- its `PATH`, if set, lists nothing but `/usr/bin`, `/bin`, `/usr/sbin` and `/sbin`. Any other entry
  is refused, even a directory only root can change, because it can hold a link to a user's `docker`;
- it sets no environment variable except `PATH`, `ATHENA_NODE_STATE` and `DOCKER_HOST`, passes the agent nothing but
  `run`, and does not set `RootDirectory`, `EnableGlobbing` or `BundleProgram`;
- its identity directory and log files are in directories that only root can change.

Otherwise the installer leaves the daemon stopped, says why, and keeps its launch daemon file out of
`/Library/LaunchDaemons`, because launchd would start it at the next restart. **This is always so
after a failed upgrade from a version that used `/usr/local/bin`**, whose `PATH` also listed
Homebrew's directories. To repair it, run the installer again with a signed binary. The Mac stays
enrolled, so no `--token` is needed. The old launch daemon file is kept in
`/Library/Athena/previous-install.*` for reference only; do not put it back.

A first install that fails is removed,
except for an identity that was already enrolled: run the installer again without `--token`. If the
restore itself fails, the installer says so and keeps the earlier files in
`/Library/Athena/previous-install.*`. `--uninstall` deletes them.

The daemon runs as root so `lsof` and `launchctl` see every process and port. Its identity
lives in `/Library/Application Support/athena-node` and its log in
`/Library/Logs/athena-node.log`. Its `PATH` holds only system directories, because anything it
ran from Homebrew's would run as root. It therefore does not use a `docker` or `osqueryi` in
`/usr/local/bin` or `/opt/homebrew/bin`. osquery evidence is reported as unavailable on a Mac, and
images and containers are read from the Docker API, never by running a command.

The agent uses `/var/run/docker.sock` by itself, because only root can put a socket or a link there;
Docker Desktop does so when "Allow the default Docker socket to be used" is on. It never uses a
socket it merely finds in a home folder: any user could answer there with an empty list, and the
Mac would look as if it ran no containers. For OrbStack, Colima or another socket, name the one to
trust when installing, and again at each upgrade:

```bash
sudo deploy/node/install-node-macos.sh ... --docker-host unix:///Users/me/.orbstack/run/docker.sock
```

To remove it:

```bash
sudo deploy/node/install-node-macos.sh --uninstall
```

`--purge` also deletes the identity, so the Mac must be enrolled again.

Running the core on the same Mac under Docker Desktop works with `deploy/compose.yaml`;
`gen-secrets.sh` sets the Docker socket group to 0, which is what containers see there.
Clone destinations must be public HTTPS hosts: the egress proxy refuses private addresses.

## Installing cosign

Both installers, and `deploy/deploy.sh --release` when it runs as root, run `cosign` as root to
check signatures. They refuse one that another account could replace: the file, every directory
above it, and every symbolic link on the way to it must be owned by root and not writable by group
or others. `deploy.sh` checks `gh` in the same way. Run as an ordinary user, `deploy.sh` uses
whichever `cosign` and `gh` are on your `PATH`.

Homebrew's `cosign` belongs to the account that installed Homebrew, so on a Mac install a separate
copy from the [cosign releases](https://github.com/sigstore/cosign/releases). The macOS installer
looks in `/Library/Athena/tools`:

```bash
sudo -i
set -e
version=v3.1.7
arch="$(uname -m)"; [ "$arch" = arm64 ] || arch=amd64
work="$(mktemp -d /var/root/cosign.XXXXXX)"
cd "$work"
curl -fLO "https://github.com/sigstore/cosign/releases/download/$version/cosign-darwin-$arch"
curl -fLO "https://github.com/sigstore/cosign/releases/download/$version/cosign_checksums.txt"
grep " cosign-darwin-$arch\$" cosign_checksums.txt | shasum -a 256 -c -
install -d -m 0755 -o root -g wheel /Library/Athena /Library/Athena/tools
install -m 0755 -o root -g wheel "cosign-darwin-$arch" /Library/Athena/tools/cosign
```

The checksum file comes from the same place as the binary, so it catches a damaged download, not a
tampered release. Uninstalling the agent leaves `/Library/Athena/tools` in place.

On Linux, a distribution package or a root-owned `/usr/local/bin/cosign` is accepted. On systems
where `/usr/local/bin` is writable by the `staff` group, use another directory on root's `PATH` or
remove that permission.

As root, `cosign` also runs with root's home directory and without `SIGSTORE_*`, `TUF_*` and
`COSIGN_*` variables, so that a user's own trust settings are not used. Registry credentials for
`deploy.sh` must then be root's own.
