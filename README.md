# Athena

Autonomous security investigation, human-controlled remediation.

Athena continuously patrols codebases, hosts, containers, and networks; investigates
whether a vulnerability actually applies *here*; and prepares evidence-backed
remediation while keeping a human in control of every change.

## Documentation

| | |
|---|---|
| [Product Requirements](Athena%20—%20Product%20Requirements%20Document.md) | What Athena does, for whom, and why |
| [Technical Design](docs/TECHNICAL_DESIGN.md) | How it is built |
| [Web UI](docs/WEB_UI.md) | The Nuxt dashboard |
| [Milestones](docs/MILESTONES.md) | What gets built when, and how each stage is proven |
| [Security agent plan](docs/SECURITY_AGENT_PLAN.md) | How Athena grows to identify, mitigate and resolve threats |
| [Research, Nov 2026](docs/RESEARCH_2026-11.md) | Security tooling released 27 Oct to 27 Nov 2026 that the plan builds on |

## Status

**About M3 complete, with slices of M4, M6 and M7.** Inventory, intel, correlation,
risk scoring and grounded investigation are built, with suppression, exports and
repository secret and misconfiguration scans; remediation (M4) is only a plan per
finding class, and the approval loop (M5) is absent, so Athena cannot yet change
anything. See [MILESTONES.md](docs/MILESTONES.md) and the
[security agent plan](docs/SECURITY_AGENT_PLAN.md).

## Layout

```text
core/       FastAPI app, workers, scheduler, queue, audit chain, crypto
executor/   the privileged executor — separate image, separate DB role, no LLM client
web/        Nuxt 4 dashboard with a Nitro BFF
deploy/     compose stack and the SSH deployment script
evals/      ground-truth corpus and the vulnerable fixture estate
docs/       PRD, technical design, UI spec, milestones
```

## Run it locally

```bash
cd deploy
mkdir -p secrets && bash scripts/gen-secrets.sh
docker compose up -d --build
docker compose exec api athena bootstrap    # prints a single-use admin token
```

Then open <http://127.0.0.1:8080> and create the admin account with that token.
There are no default credentials.

## Ports

Every published port binds to `127.0.0.1` by default. Nothing is reachable off the
box unless you put something in front of it deliberately.

| Default | Service | Purpose | Override |
|---|---|---|---|
| `8080` | `web` | Nuxt dashboard. **The only one a gateway should route**, apart from the agent paths in [Agents on other networks](#agents-on-other-networks). | `ATHENA_WEB_PORT` / `ATHENA_WEB_BIND` |
| `8000` | `api` | FastAPI core. Published for diagnostics, not for browsers. | `ATHENA_API_PORT` / `ATHENA_API_BIND` |
| `2375` | `docker-proxy` | Read-only Docker socket proxy, for image scanning. | `ATHENA_DOCKER_PROXY_PORT` / `ATHENA_DOCKER_PROXY_BIND` |

Not published at all, and reachable only on the internal compose network: `db`
(Postgres 5432), `worker`, `scheduler`, `executor`, and `egress-proxy` (3128, on
the sandbox network).

### Putting a gateway in front

Route the **web** port only. The dashboard is a backend-for-frontend: it proxies
`/api/*` to core over the internal network, and core is never meant to be
browser-reachable. Exposing the API port through a gateway bypasses that boundary
rather than adding to it. The one exception is the five agent paths that
`athena-node` calls, for agents on other networks. See
[Agents on other networks](#agents-on-other-networks).

Two things the proxy must get right:

- **Do not buffer `/api/events`.** The dashboard receives live updates over
  Server-Sent Events. A buffering proxy holds them until the buffer fills, so the
  page silently stops updating rather than visibly breaking.
- **Raise the read timeout** above the gap between events. nginx's 60-second
  default drops the connection during a quiet period; a value in the tens of
  minutes is appropriate.

Serving the dashboard under a **path prefix** rather than its own hostname needs
more than a proxy rule: Nuxt writes asset URLs into the client bundle at build
time, so the base path has to be baked in when the image is built. Give it a
subdomain unless you are prepared to rebuild for the path.

### Agents on other networks

`athena-node` dials out to core's agent endpoints, which the dashboard does not
proxy. Agents on the same host or network reach core directly. For agents
elsewhere, there are two options. Use the first one if you can.

**Recommended: a private overlay.** Put core and the agent hosts on WireGuard or
Tailscale and point agents at core's overlay address. Nothing new is public. Bind
the published API port to the overlay address only (`ATHENA_API_BIND=100.64.0.10`,
for example) and restrict it with the overlay's ACLs so only agent hosts can reach
port 8000. Then enrol with `--core http://100.64.0.10:8000`. The overlay encrypts
and authenticates the link. Core's other routes are reachable on that port too,
though they all require a session, so keep the ACL tight. To keep the five-path
allowlist below on the overlay as well, bind the gateway to the overlay address
instead of the API port.

**Otherwise: a gateway that serves the dashboard and five agent paths.**
[`deploy/gateway/`](deploy/gateway/) has working [Caddy](deploy/gateway/Caddyfile)
and [nginx](deploy/gateway/nginx.conf) configs, plus a compose overlay that runs
Caddy next to the stack. The gateway routes these paths to core, each with its
one method, and nothing else under `/api/v1/`:

| Method | Path | Authentication |
|---|---|---|
| `POST` | `/api/v1/nodes/enrol` | single-use enrolment token, rate-limited per address |
| `GET` | `/api/v1/nodes/tasks` | request signature |
| `POST` | `/api/v1/nodes/results` | request signature |
| `POST` | `/api/v1/nodes/grant-results` | request signature |
| `GET` | `/api/v1/nodes/grant-revocations` | request signature |

All other `/api/v1/*` paths, including `/api/v1/nodes` (the human listing),
`/api/v1/nodes/enrol-token` and `/api/v1/findings`, get a 404 at the gateway.
Everything outside `/api/v1/` goes to the dashboard as before.

```
ATHENA_GATEWAY_SITE=athena.example.com ATHENA_GATEWAY_BIND=0.0.0.0 \
  docker compose -f deploy/compose.yaml -f deploy/gateway/compose.gateway.yaml up -d
```

Agents sign every request over the method, the path, a timestamp, a nonce and the
SHA-256 of the body. Core checks the signature against the path *it* receives (see
`core/athena/nodes/protocol.py`). A gateway in your own setup therefore must:

- **Pass request bodies byte for byte, unbuffered.** Do not use request buffering,
  compression, body rewriting or re-encoding of JSON on these paths. Raise nginx's
  `client_max_body_size` to `32m`, since result uploads go up to core's 32 MiB limit.
- **Forward the path unchanged.** Do not serve core under a path prefix and do not
  strip or add one. The agent signs the path of its configured core URL plus
  `/api/v1/nodes/...`, so a prefix the agent sees but core does not (or the reverse)
  fails every signature. Point agents at the gateway's root (`https://athena.example.com`,
  no path). The examples go further and forward each agent route as its literal
  path. That way an encoded or dot-segment variant that a proxy normalises into a
  match never reaches core in its raw form.
- **Overwrite the client address.** Set `X-Athena-Client-IP` to the connecting
  address and drop any `X-Forwarded-For` the client sent. Then add the gateway's
  address to `ATHENA_TRUSTED_PROXIES` (and `ATHENA_WEB_TRUSTED_PROXIES` for the
  dashboard), or enrolment rate limiting counts every agent as the gateway. The
  compose overlay does this for its own subnet.
- **Not touch the `X-Athena-*` request headers.** The query string is not signed and
  the agent paths take none.

Enrolment is limited per client address (`ATHENA_NODE_ENROL_RATE_LIMIT_ATTEMPTS`,
default 30 per `ATHENA_NODE_ENROL_RATE_LIMIT_WINDOW_SECONDS`=300), separately from
sign-in. A refused attempt gets 429 with `Retry-After`, is audited once as
`NODE_ENROL_RATE_LIMITED`, and never consumes the token. When enrolling a large
fleet from behind one NAT, raise the limit for the duration. How to point an agent
at the gateway or overlay is in [deploy/node/README.md](deploy/node/README.md#reaching-core).

Set `ATHENA_NODE_CORE_URL` in `deploy/.env` to the address agents use: the overlay
address (`http://100.64.0.10:8000`) or the gateway's root (`https://athena.example.com`).
The dashboard's "Add a node" dialog puts it in the install command it shows. Unset, the
dialog shows a `<core-url>` placeholder rather than guess, since the dashboard's own
address only works for agents when one of these gateways is in front of it.

## Scanner sandbox egress

Scanners run in throwaway containers with no network. The two that need one, the
git clone and the Syft image scan, run on the `athena-sandbox` network, which is
`internal: true`: the only way out is `egress-proxy`, which lets each sandbox run
reach only the destinations that run declared, and only while it is running.
Every connection, allowed or refused, is written to `sandbox_connection`, linked to
its `sandbox_run` row (purpose, subject, image, permitted destinations, outcome).

The operator decides which external hosts a sandbox may ever declare:

| Setting | Default | Meaning |
|---|---|---|
| `ATHENA_SANDBOX_EGRESS_ALLOW` | `github.com,gitlab.com,bitbucket.org,registry.npmjs.org,pypi.org,files.pythonhosted.org,proxy.golang.org,sum.golang.org` | Comma-separated hosts a sandbox may reach. `host` means port 443; `host:port` for anything else; `*.example.com` covers subdomains only. A repository on any other host fails to clone with a message naming the host. |
| `ATHENA_FORGE_HOSTS` | `github.com=github,gitlab.com=gitlab` | Forges Athena reads open pull requests from, as `host=github` or `host=gitlab`. GitHub Enterprise and self-managed GitLab hosts are added here. The worker reads open pull requests, and the files and commits it needs to check them, with the read-only token in `deploy/secrets/forge_read_token` (empty means dedupe is recorded as unchecked, and that no pull request change can be verified, because Athena cannot confirm the merge). The executor opens pull requests with the sealed credential `forge.<host>`, submitted with `athena seal-credential --name forge.github.com`. |
| `ATHENA_FORGE_ROLLBACK_WINDOW_SECONDS` | `3600` | How long after a pull request is opened an approver can ask Athena to close it and delete its branch. The pull request counts towards the action's concurrency limit, and verification of the change starts, only once this window has passed. |
| `ATHENA_SANDBOX_NETWORK` | `athena-sandbox` | The internal network networked sandboxes join. |
| `ATHENA_CLOUD_CREDENTIALS_DIR` | `/run/secrets` | Sandbox runner only. Cloud posture scans (Prowler) authenticate with files only the `sandbox-runner` service mounts: `deploy/secrets/cloud_aws_<profile>` (`{"access_key_id", "secret_access_key", "session_token"?}`) and `deploy/secrets/cloud_azure_<profile>` (`{"tenant_id", "client_id", "client_secret"}`), using read-only credentials. `gen-secrets.sh` creates the `default` files empty; a scan with an empty or missing profile fails. A cloud account names its profile (`credential_profile`, default `default`); to add one, add a compose secret to `sandbox-runner` only. GCP profiles are not supported yet. See ADR 0015. |
| `ATHENA_SANDBOX_EGRESS_PROXY` | `egress-proxy:3128` | Where sandboxes find the proxy. |

Set `ATHENA_SANDBOX_EGRESS_ALLOW` in `deploy/.env`, for example
`ATHENA_SANDBOX_EGRESS_ALLOW=github.com,git.example.internal:8443`; keep the package registries in the list, or patch workspaces cannot fetch dependencies. Repositories
are cloned over https only; ssh clone URLs are refused because they cannot go
through the proxy. The image scan reaches only the Docker socket proxy, which is
Athena's own service and needs no allowlist entry. The proxy refuses any
allowlisted name that resolves to a loopback, link-local or private address, so
an internal Git server must be listed by a name that resolves to a routable
address.

Reachability scans are off by default. With `ATHENA_REACHABILITY_SCANS_ENABLED=true`,
each repository scan also runs OSV-Scanner's Go call analysis over the checkout, and
the result becomes `reachability` evidence on matching findings. This scan sends the
repository's dependency names and versions to `api.osv.dev`, and its Go module paths
to `proxy.golang.org`, so add `api.osv.dev,proxy.golang.org,sum.golang.org` to
`ATHENA_SANDBOX_EGRESS_ALLOW` when you turn it on. A failed or partial run records
nothing, and reachability stays unknown. See
[ADR 0047](docs/decisions/0047-osv-scanner-reachability-scan.md).

## Deploy to a remote host

```bash
./deploy/deploy.sh
```

Set the target once — the host is not committed, since it names a specific machine:

```bash
echo my-ssh-host > deploy/.deploy-host    # untracked
```

Or pass `--host`, or export `ATHENA_DEPLOY_HOST`. There is no default: a deploy
script that guesses which machine to touch eventually touches the wrong one.

The script syncs the source, generates secrets **on the remote** (never overwriting
existing ones), builds images there, starts the stack, waits for health, and runs
`athena doctor`.

```bash
./deploy/deploy.sh --dry-run    # show what would happen
./deploy/deploy.sh status
./deploy/deploy.sh logs api
```

> Back up `deploy/secrets/master_key` on the deployment host out of band. Without it
> every stored secret is unrecoverable — including from a database backup.

## Development

```bash
cd core
pip install -e ".[dev]"
pytest tests/test_boundaries.py tests/test_envelope.py    # no database needed
ATHENA_TEST_DB_URL=postgresql+psycopg://... pytest         # full suite
```

### Linting and formatting

```bash
cd core
ruff check athena tests     # the whole lint gate; run it before pushing
```

**`ruff format` is not run on this repository, and CI does not check it.** The code is
hand-wrapped throughout — keyword arguments grouped onto shared lines, query
chains left on one line where they read as one thought — and
the formatter disagrees with that in most of the package. Running it would rewrite
those files without changing what any of them do.

So if your editor formats with Ruff on save, turn that off for this repository.
Otherwise an unrelated change will arrive carrying a rewrite of everything it touched,
and the diff will be unreviewable. Adopting the formatter is a reasonable thing to
decide — it is one command — but it is a decision to make deliberately, with the diff
in front of you, not a side effect of editing one function.

Ruff and pytest are both pinned to exact versions in `core/pyproject.toml`, and CI
installs from there, so the result you get locally is the one CI gets. Both have turned
an unchanged commit red before — ruff by shipping new rules under the selections this
project enables, pytest by changing which warnings are fatal — so upgrading either
means moving the pin and fixing what the new version finds, in the same change.
