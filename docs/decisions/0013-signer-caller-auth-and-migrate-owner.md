# 0013 — Signer caller authentication, mandate validation and the migrate owner role

**Status:** Accepted · **Date:** 21 December 2026
**Supersedes:** the network-trust consequence of [0011](0011-signer-service-and-grants.md)
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) items 0.3, 0.4, 1.4 and 3.5; [0010](0010-sandbox-runner-channel.md)

---

## Context

ADR 0011 left the signer's HTTP API trusting network position: any container on the `private` network could ask it for a mandate signature, and the mandate body was signed if it was canonical JSON. Grants and enrolments were safe because they need WebAuthn assertions, but nothing tied a mandate to state the signer could check. Plan item 0.3 also left `athena migrate` connecting as the Postgres bootstrap superuser, which can drop the audit triggers and alter any role.

## Decision

### Signer callers

1. **Per-caller HMAC.** Every signer call except `GET /healthz` carries `X-Athena-Caller` and the sandbox runner's request signature (ADR 0010): HMAC-SHA256 over method, path, timestamp, nonce and body digest, a 60 second window and a nonce cache. The signer reuses `athena.scanners.runner_auth` rather than a second implementation. Each caller has its own secret (`signer_api_secret`, `signer_worker_secret`), so a MAC valid for one caller is invalid for another, and the signer refuses to start with two callers sharing a secret or with none configured.
2. **Routes per caller.** The api caller reaches only `/v1/approvals*`, `/v1/enrolments*` and `/v1/grants/revoke`; the worker only `/v1/mandates/sign`. The table lives in `athena_signer/auth.py`.
3. **Signed answers.** The signer signs every answer to an authenticated caller over the request nonce, status and body; `SignerClient` refuses an unsigned or altered answer with 502. A forged "signed" mandate or grant cannot be injected on the wire.
4. **Auditing.** An authenticated caller reaching a route it may not use is audited as `SIGNER_CALL_REJECTED`. Unauthenticated calls are logged, not audited, as for the sandbox runner, so an unauthenticated caller cannot grow the chain.

### Mandates

5. **Shape.** A mandate is the Phase 3 contract body that `athena/investigation/mandate.py` builds: canonical JSON with exactly `mandate_id`, `finding_id`, `asset_ids`, `component_ids`, `vulnerability_ids`, `allowed_tools`, `evidence_ids` (each a sorted list without duplicates), `max_calls`, `max_calls_per_tool`, `max_evidence_requests`, `issued_at` and `expires_at` (ISO 8601 with a zone), `parent_mandate_id` (null for a root mandate) and `key_id`, plus an optional `investigation_id`. Unknown fields are refused. Core calls `MandateSigner.sign(body) -> (signature, key_id)`, which is unchanged. (Amended in Phase 3: the first draft used nested `asset_scope` and `budget` objects and carried no vulnerability scope, evidence budget, issue time or key id.)
6. **Checks before signing.** The finding exists; `key_id` is the signer's mandate key; a root mandate's asset, component and vulnerability scope equals the finding's own; tools and evidence ids are subsets of the signer's policy (`ATHENA_SIGNER_MANDATE_TOOLS`, defaulting to the investigation registry, and `ATHENA_SIGNER_MANDATE_EVIDENCE_IDS`, defaulting to the evidence query allowlist in `athena/nodes/evidence_queries.py`; an override naming anything outside those is refused at start-up); the budgets are within `ATHENA_SIGNER_MANDATE_MAX_CALLS`, `..._MAX_CALLS_PER_TOOL` and `..._MAX_EVIDENCE_REQUESTS`; `issued_at` is within 60 seconds of the signer clock and the lifetime within `..._MAX_TTL_SECONDS`; the halt switch is off; a `mandate_id` is signed once.
7. **Delegation.** A mandate naming a parent is signed only if the parent is a row in `signed_mandate` (so the signer itself signed it), has not expired, and the child keeps its finding, investigation and key and narrows every set, every budget and the expiry. It is audited as `MANDATE_DELEGATED` with the parent id.
8. **Record.** Signed mandates are kept in the append-only `signed_mandate` table (migration 0033): signer INSERT and SELECT, api and worker SELECT, a trigger refusing UPDATE and DELETE. Refusals are audited as `MANDATE_REFUSED` with the caller as actor.

### Grant revocation

9. `POST /api/v1/grants/{id}/revoke` (approver or admin, with step-up) proxies to the signer, which checks the revoker is an active approver or admin, moves an `issued` grant to `revoked` with the reason in `outcome`, and audits `GRANT_REVOKED`. A grant already `applying`, consumed, expired or revoked is refused. Revocation needs no WebAuthn proof because it can only reduce authority.

### Migrate owner

10. `athena db-bootstrap` is the only step that uses the bootstrap superuser. It creates or updates `athena_migrate` (LOGIN, CREATEROLE, NOINHERIT; no superuser, CREATEDB, replication or RLS bypass), grants it CONNECT, CREATE and TEMPORARY on the database, makes it owner of the `public` schema and of every table, sequence, view, function and type there, and grants it ADMIN OPTION (without INHERIT or SET) on existing service roles. It is idempotent and audited once the audit table exists. Compose runs it as the `db-bootstrap` service before `migrate`, and only `db` and `db-bootstrap` mount `db_password`.
11. `migrate` connects as `athena_migrate`. Postgres 16 limits CREATEROLE to roles the holder administers and forbids it from granting superuser, replication or RLS bypass, so migrations can still create service roles and set their logins. When not a superuser, `enable_login` sets only LOGIN and the password and then refuses a role that still holds a privileged attribute.
12. `athena migrate` warns when it runs as a superuser, and `athena doctor` fails its "migration owner" check while any table in `public` is owned by a superuser. The test suite keeps one superuser DSN; `tests/test_migrate_role.py` exercises the non-superuser path on scratch databases.

## Consequences

- Rotating a caller secret needs the signer and that caller restarted together.
- The executor does not yet claim grants from the database; when it does, it must refuse any grant whose `approval_grant.state` is not `issued`, which is how revocation reaches it.
- `athena_migrate` owns the schema and can still alter or drop the audit triggers. That is the point of an owner role; what changed is that no long-running service and not the migrate container hold the superuser credential.
- A deployment that ran migrate as a superuser after bootstrap leaves superuser-owned tables; doctor reports them and re-running `db-bootstrap` moves them.
