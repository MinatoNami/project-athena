# Gateway examples

Configs for exposing the dashboard plus the five `athena-node` endpoints, and
nothing else of core, to agents on other networks. Read
[Agents on other networks](../../README.md#agents-on-other-networks) first: a
private overlay is the better choice where you can use one.

| File | What it is |
|---|---|
| `Caddyfile` | Caddy site with the agent allowlist; the public name comes from `ATHENA_GATEWAY_SITE`. |
| `nginx.conf`, `athena-core-headers.inc` | The same for nginx; put both in `/etc/nginx/conf.d/`. |
| `compose.gateway.yaml` | Runs the Caddyfile next to the stack on an `edge` network with only `web` and `api`. |

Both configs assume the compose service names `web:3000` and `api:8000`. On the
host, use `127.0.0.1:8080` and `127.0.0.1:8000` instead, and add the address core
sees the gateway connect from to `ATHENA_TRUSTED_PROXIES`.

Tests: `core/tests/test_gateway_allowlist.py` parses both configs on every run.
`ATHENA_TEST_GATEWAY_CONTAINERS=1 pytest tests/test_gateway_containers.py` (from
`core/`, needs Docker) runs real nginx and Caddy against stub upstreams. It checks
that the agent paths reach core with a signature that still verifies and that
every other `/api/v1` path never does. Keep both passing when you change a config.
