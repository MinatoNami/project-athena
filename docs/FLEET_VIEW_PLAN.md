# Fleet view plan

**Status:** Draft · **Date:** 21 December 2026 · **Base:** `phase/integration` (b6d4af6)

One Athena core already controls many hosts: each runs `athena-node`, which dials out to
core, polls for signed tasks and returns results (TECHNICAL_DESIGN §2, §11). This plan makes
that fleet observable from one place: whether every host is reporting, whether its data is
complete, and what needs attention, without opening each node.

Out of scope: the macOS agent (`phase/macos-node`), federating several cores, and the mTLS or
WebSocket transport. Nothing here precludes them.

## 1. Where it stands on `phase/integration`

| Exists | Where |
|---|---|
| Node list: name, platform, agent version, last seen, reporting/offline/revoked | `web/pages/nodes/index.vue`, `GET /nodes` |
| Per-node host state: processes, services, files, binaries, sign-in events, baseline acceptance | `web/pages/nodes/[id].vue`, `GET /nodes/{id}/host-state` and tabs |
| Enrol token, collect now, revoke, narrow read scope | API only: `POST /nodes/enrol-token`, `POST /nodes/{id}/collect`, `DELETE /nodes/{id}`, `DELETE /nodes/{id}/user-paths` |
| Six-hourly collection and a 60 s node sweep | `nodes/dispatch.py` (`COLLECTION_INTERVAL`, `nodes_due`), `workers/scheduler.py` (`_sweep_nodes`) |
| Node activity in the audit log | `NODE_*` actions, shown in `activity.vue` |

| Missing | Effect |
|---|---|
| A fleet summary | No count of how many hosts are reporting out of how many. Coverage has no denominator, which breaks principle 4 of TECHNICAL_DESIGN §1. |
| Collection health per node | A node can check in every 15 s while half its collectors fail. The list shows it as "reporting". |
| Live updates for nodes | The list listens only to the `assets` topic. A node going offline appears only after a reload. |
| Offline as a visible degradation | WEB_UI principle 6 calls for a persistent banner for an offline node. There is none. |
| Enrolment, collect now and revoke in the UI | Each needs a hand-made API call with a session. |
| Alerts | TECHNICAL_DESIGN §17 lists "node unseen > 24h". Nothing sends it. |
| Operational metrics | §17 lists `athena_node_last_seen_seconds`. No Prometheus exporter exists. |
| Hard-coded threshold | `offline` is a literal 5 minutes in `list_nodes`. |
| A guide to reaching core from other networks | README says to route only the web port, but remote agents need the node endpoints. |
| Activity label mismatch | `activity.vue` labels `NODE_REMOVED`, but the router records `NODE_REVOKED`. |

## 2. Slices

Each slice is reviewable on its own. F1 and F2 come first because everything else reads them.

### F1. Fleet health model and API

- **Pure status function** `nodes/health.py::node_status(node, now, settings)` returns one of
  `reporting`, `late`, `offline`, `never_reported` or `revoked`. Defaults:
  - late after 2 minutes, which is 8 missed polls;
  - offline after 15 minutes;
  - both configurable as `ATHENA_NODE_LATE_AFTER_SECONDS` and `ATHENA_NODE_OFFLINE_AFTER_SECONDS`, with `ATHENA_NODE_COLLECTOR_STALE_AFTER_HOURS` (default 12) for collectors.
  - `list_nodes` drops its literal 5 minutes.
- **Pure collection-health function** over the latest completed task per capability. Each
  capability is `fresh`, `stale`, `failed`, `partial` or `not_observed`, reusing `scan_run`
  status for partial runs. The node gets the ratio "n of m collectors fresh" plus the names of
  failing collectors. A collector the core never asks for, such as `check_file_integrity` with
  no paths configured, is `not_requested` and excluded from the denominator. An uploaded
  result counts only once it is ingested: while its job is queued the previous outcome stands
  (`not_observed` if there is none), and a result whose ingestion failed or gave up is `failed`.
- **Extend `GET /nodes`**:
  - per node: `status`, `collection` (as above), `tier`, open findings by severity on the
    node's asset, and `agent_version_behind` (compared with the newest version any enrolled
    node reports, since there is no release channel yet);
    - a re-enrolled host has several nodes on one asset. The asset's own findings count for
      each active node on it, or for the last one enrolled when all are revoked; a finding
      tied to a node stays with that node. Do not add these counts up across nodes;
  - a `summary` block: counts per status with the total as denominator, and agent versions in
    use;
  - filters `?status=`, `?platform=`, `?q=`.
- **Query cost:** a single `DISTINCT ON (node_id, capability)` over `node_task`. Migration
  `0094_node_task_latest_idx` adds `(node_id, capability, completed_at DESC)`, chained from
  0093 on `phase/integration`.
- **Fix** the `NODE_REMOVED` label in `activity.vue` to `NODE_REVOKED`, and add labels for the
  other `NODE_*` actions.

### F2. Status transitions and the `nodes` event topic

- Store the last published status. Migration `0095_node_status` adds `node.status` and
  `node.status_changed_at`.
- Every 60 s the scheduler enqueues a `nodes.status_sweep` job, and the worker computes `node_status` for every node. It runs on the worker because the worker already holds UPDATE on `node`; the scheduler does not, and needs no new grant. Where it differs
  from the stored value, the sweep updates the row, publishes topic `nodes`, and records audit
  action `NODE_STATUS_CHANGED`.
- `authenticated_node` publishes only when a poll moves a node out of `late`, `offline` or
  `never_reported`. This keeps a 15 s heartbeat from flooding the outbox.
- Enrol, revoke, collection requested and each `node_task` result also publish `nodes`.
- Add `nodes` to the allowed topics in `routers/events.py` and to `TOPICS` in
  `web/composables/useEvents.ts`.

### F3. Fleet list page

Rework `web/pages/nodes/index.vue`:

- **Summary strip:** `StatTile`s for reporting, late, offline, never reported and revoked,
  each "of N".
- **Filters** for status and platform, plus search.
- **Columns:** node, tier, platform, agent (with a "behind" chip), last seen
  (`FreshnessIndicator` with the late/offline thresholds), collectors ("9 of 10", with the
  failing names on hover), open findings (`SeverityChip` counts), and status.
- **Row actions:**
  - "Collect now", for operators;
  - "Revoke", for admins only, with step-up and typed confirmation, reusing the step-up flow
    from `nodes/[id].vue`.
- **Live updates:** listen to `nodes` and `assets`.
- **Layout:**
  - add a `DegradationBanner` to `layouts/default.vue` when any non-revoked node is offline:
    "2 nodes offline: their inventory is stale and findings on them are not being
    re-checked." It links to `/nodes?status=offline`.
  - add an offline count to the Nodes nav item.
- Treat every node-reported string as untrusted and render it through `UntrustedText`, as the
  page already does.

### F4. Enrol a node from the dashboard

- An "Add a node" dialog for admins:
  1. step-up;
  2. choose the tier;
  3. mint a token.
- The dialog shows the token and the install command once:
  `install-node.sh --core <url> --token <t>`. The URL is `NUXT_NODE_CORE_URL`
  (`ATHENA_NODE_CORE_URL` in compose), with no fallback: the dashboard's own origin serves
  `/api/*`, not core's `/api/v1/*`, so it is never a working guess. Unset, the dialog shows a
  `<core-url>` placeholder and says what to put there (see F7).
- A 15-minute countdown matches `ENROLMENT_TTL`.
- The token is never stored in client state after the dialog closes. The API already withholds
  it from idempotent replay.
- The dialog waits on the `nodes` event, asks `GET /nodes/enrol-token/{id}` about its own
  token (by the non-secret id returned at minting) and turns into "enrolled: <name>" once that
  token is consumed, so concurrent enrolments do not complete each other's dialogs. If the token expires first, it says so and offers a new one.

### F5. Node detail additions

Add the following to `web/pages/nodes/[id].vue` above the tabs:

- a **Collectors** panel, one row per capability: last completed, outcome, `partial` reason
  or error, and next scheduled run;
- a **Recent tasks** list, the last 20 `node_task` rows. This needs
  `GET /nodes/{id}/tasks?limit=`, which is read-only for `can_read`, and shows no `result`
  payloads, only outcome and error;
- **Collect now** and **Revoke** buttons, the same as on the list;
- the node's read scope: whether user paths are opted in, and the existing "narrow" action.

### F6. Alerts and operational metrics

- **New notification kinds** in `notify/message.py`:
  - `node.offline`, sent when a node has been unseen longer than `ATHENA_NODE_ALERT_AFTER_SECONDS`
    (default 24 h, per §17);
  - `node.back_online`;
  - `node.collection_failing`, sent when the same collector fails 3 times in a row.
- Kinds are sent once per transition and keyed on `(node_id, status_changed_at)`, so a
  restarted scheduler does not resend. Delivery reuses the existing channels and the digest.
- **Prometheus `/metrics`** on the api process only, never proxied by the BFF:
  - `athena_node_last_seen_seconds{node}`
  - `athena_nodes{status}`
  - `athena_node_collector_failures_total{capability}`

  Bind it to the internal network and document that it carries node names.

**Built.** Rules in `core/athena/nodes/alerts.py` (pure), raised by
`core/athena/nodes/alert_sweep.py` from the `nodes.status_sweep` worker job, exporter in
`core/athena/nodes/prometheus.py` behind `core/athena/api/routers/ops_metrics.py`. The setting
is `ATHENA_NODE_ALERT_AFTER_SECONDS` (default 86400; the offline alert fires once the node is
both `offline` and unseen this long); `ATHENA_OPS_METRICS_ENABLED` (default true) turns
`/metrics` off. `node.offline` is urgent, the other two routine. Dedupe uses
`notification.group_key`, so no migration was added. `athena_node_last_seen_seconds` also
carries a `node_id` label because display names need not be unique. `/metrics` refuses
requests carrying the BFF's client-IP header or a cookie. Details in TECHNICAL_DESIGN §17.

### F7. Reaching core from other networks

**Status, 21 December 2026: done** on branch `claude/fleet-gateway-da68de`, except the
`athena doctor` warning, which is deferred (see below).

- **README, "Agents on other networks".** The recommended option is a WireGuard or
  Tailscale overlay. Agents use core's overlay address, `ATHENA_API_BIND` is set to that
  address, and an overlay ACL limits access to agent hosts, so nothing new is public. The
  other option is a gateway. The section states its constraints, which come from
  `nodes/protocol.py`, where requests are signed over method, path, timestamp, nonce and
  body hash:
  - pass bodies byte for byte, without buffering;
  - use no path prefix and no strip, because the agent signs the path of its configured
    URL;
  - overwrite `X-Athena-Client-IP` and drop the client's `X-Forwarded-For`;
  - list the gateway in `ATHENA_TRUSTED_PROXIES`.
- **`deploy/gateway/`.** It holds a `Caddyfile`, an `nginx.conf` with
  `athena-core-headers.inc`, and `compose.gateway.yaml`. The compose file runs Caddy on
  its own `edge` network with only `web` and `api`, trusts forwarded addresses from that
  subnet, and has no default bind address. The gateway exposes the dashboard and these
  paths, each with its one method:
  - `POST /api/v1/nodes/enrol`
  - `GET /api/v1/nodes/tasks`
  - `POST /api/v1/nodes/results`
  - `POST /api/v1/nodes/grant-results`
  - `GET /api/v1/nodes/grant-revocations`

  Every other `/api/v1` path gets 404. Each agent route forwards its literal path, so an
  encoded or dot-segment variant that the proxy normalises into a match never reaches
  core in its raw form.
- **Tests.**
  - `test_gateway_allowlist.py` parses both configs and replays nginx's location
    selection and Caddy's handle ordering. It checks that agent paths reach core and
    that `/api/v1/findings`, `/api/v1/nodes`, `/api/v1/nodes/enrol-token`, auth routes,
    and traversal and encoding variants do not.
  - `test_gateway_containers.py` is opt-in with `ATHENA_TEST_GATEWAY_CONTAINERS=1`. It
    runs real nginx 1.27 and Caddy 2 against stub upstreams and checks four things:
    - a signed agent request still verifies against what core receives;
    - a 12 MiB body arrives byte for byte;
    - spoofed client addresses are replaced;
    - nothing else reaches core.
- **Enrolment rate limit.** `POST /nodes/enrol` goes through the IP limiter
  (`api/ratelimit.py`) as a route dependency, so a refusal happens before the body is
  read and never consumes the token. Its budget is separate from sign-in:
  `ATHENA_NODE_ENROL_RATE_LIMIT_ATTEMPTS` (30) per `..._WINDOW_SECONDS` (300). A trip is
  audited once as `NODE_ENROL_RATE_LIMITED`. `NODE_ENROLMENT_REJECTED` now records the
  client address resolved through `ATHENA_TRUSTED_PROXIES`, not the gateway's.
- **Deferred: the `athena doctor` warning** about nodes reached from outside the expected
  network. Core does not record the address of a node's requests, and there is no notion
  of an "expected network" to compare against. It needs a column and a setting, so it is
  not a doctor check alone.

## 3. Order and sizing

| Slice | Depends on | Rough size |
|---|---|---|
| F1 health model and API | — | M |
| F2 transitions and events | F1 | S |
| F3 fleet list | F1, F2 | M |
| F4 enrol from UI | F2 | S |
| F5 detail additions | F1 | S |
| F6 alerts and metrics | F2 | M |
| F7 networking guide | — | S, can start any time |

Branch `fleet/view` from `phase/integration`, with one PR against it once F1 to F6 are done.
F7 can go in the same PR or ship first on its own. ADR `0070-fleet-health-model` records the
thresholds and the decision to publish on transitions rather than on heartbeats. Postgres
test ports use the 560xx block.

## 4. Tests and acceptance

- **Unit:** `node_status` and collection health over clock edges, a never-reporting node, a
  revoked node, `not_requested` collectors, and partial runs that must not count as fresh.
- **API:**
  - `GET /nodes` summary counts and filters;
  - only transitions publish (a test polls 20 times and expects one event);
  - role checks on the new task-history route;
  - the route-introspection test still passes.
- **Web:** `*.test.ts` for status formatting and the banner condition, following
  `web/server/utils/*.test.ts`.
- **Acceptance on the fixture estate:**
  1. Stop `athena-node` on one fixture host. Without a reload, the list shows it late, then
     offline, and the banner appears.
  2. With `ATHENA_NODE_ALERT_AFTER_SECONDS` lowered, exactly one `node.offline` notification is sent.
  3. Restart the agent. It returns to reporting, `node.back_online` is sent once, and the
     banner clears.
  4. Break one collector, for example by removing journal access. The node still shows
     reporting, but "9 of 10 collectors", naming `list_auth_events`. After three runs,
     `node.collection_failing` is sent.
  5. Enrol a new host from the dashboard dialog. The dialog turns into "enrolled" through the
     event, and the audit log records mint, enrol and every status change.
  6. Through the F7 gateway example, the agent works and `/api/v1/findings` is refused.
