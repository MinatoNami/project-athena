# 0014 — Executor sealed credentials and egress

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) item 0.5 ("Egress", "Secrets"); [0010](0010-sandbox-runner-channel.md); [0011](0011-signer-service-and-grants.md); [0012](0012-executor-claim-and-recovery.md)

---

## Context

Executor actions that touch third-party systems need connector credentials and network access. Core must be able to accept and store those credentials without being able to read them, and the executor, which sits on the internal `private` network, must reach only the hosts its grant names.

## Decision

### Sealed credential store

1. **Keys.** The executor has an X25519 keypair. `deploy/scripts/gen-secrets.sh` writes `executor_private_key` (PKCS#8 PEM) and `executor_public_key` (32 raw bytes). Compose mounts the private key only into `executor` (`ATHENA_EXECUTOR_PRIVATE_KEY_FILE`) and the public key into `api` (`ATHENA_EXECUTOR_PUBLIC_KEY_FILE`).
2. **Format (v1).** `0x01 ‖ key_id(8) ‖ ephemeral_public(32) ‖ ChaCha20-Poly1305(ciphertext ‖ tag)`, where `key_id = SHA-256("athena-sealed-credential/v1/key-id" ‖ recipient_public)[:8]`. The key and nonce (32 + 12 bytes) come from HKDF-SHA256 over the X25519 shared secret with `salt = ephemeral_public ‖ recipient_public` and `info = "athena-sealed-credential/v1/recipient:" ‖ recipient_public`. The AAD is `"athena-sealed-credential/v1" ‖ 0x00 ‖ name`, so a ciphertext moved to another name fails. Each seal uses a fresh ephemeral key, so the fixed derivation never reuses a nonce. Plaintext is 1 to 16384 bytes.
3. **Two implementations.** Core has seal-only code (`core/athena/executor_credentials.py`); the executor has seal and open (`executor/athena_executor/sealed.py`). A core test seals with core and opens with the executor. Boundary tests require that no core or signer module imports `athena_executor`, mentions the executor private key path, or loads a private key or calls `decrypt` alongside X25519 (the only core use of `X25519PrivateKey` is `generate()` for the ephemeral key), and that only the `executor` service mounts the private key.
4. **Storage.** Migration 0034 adds `executor_credential`, append-only by grants: `athena_api` may only `INSERT`, `athena_executor` may only `SELECT`. Rotation is a new row; the executor opens the newest row for a name, or the exact row when the grant pins a revision ([0061](0061-connector-actions.md) §9). `athena_api` may also read `id`, `name` and `revision` (the sealed value's digest), never the sealed value.
5. **Submission.** `GET /api/v1/executor/public-key` (admin) publishes the key and its id. `POST /api/v1/executor/credentials` (admin with step-up) takes `{name, sealed}`, checks the length, version, recipient key id and ephemeral key against the configured public key, stores the row and audits `EXECUTOR_CREDENTIAL_SUBMITTED` with the key id and length only. `athena seal-credential --name N --public-key-file F` seals a secret read from stdin (or `--secret-file`) locally and prints the request body.
6. **Use.** Credentials are opened only through `ApplyContext`, which the runner builds after the plan digest matches and passes on `ActionRequest.context` to `apply`, `verify` and `rollback` (including recovery), never to `plan` or `dry_run`. It closes when the run ends. An action can open only names listed in the signed grant's `parameters.credentials`. A `Credential` hides its value from `repr`, `str` and pickling; the `CHANGE_APPLIED` audit entry lists the names opened, never values.

### Executor egress

7. **Proxy.** The executor-egress service reuses core's `EgressProxy` with a `GrantEgressLedger`, runs as `athena executor-egress` from the core image under its own role `athena_executor_egress`, and listens on 3129. The token is the grant id, sent as the proxy username (`ApplyContext.egress_proxy_url()`).
8. **Allowlist.** The ledger treats a grant as an active run only while `approval_grant.state = 'applying'`, and its destinations are `parameters.egress`: exact `host[:port]` entries, port 443 by default, no wildcards, global addresses only. A malformed or missing list yields an empty allowlist, so every request is refused. The proxy re-reads the grant every two seconds and cuts open connections once it is no longer applying. If no check succeeds for 30 seconds, because the database is failing or not answering, it cuts them too; each successful check renews that lease, so a long apply is not limited. The proxy's database connections have connect, pool, statement and round-trip timeouts, and at most eight grant lookups run at once; a request that cannot be checked in time is refused with 503. The proxy trusts the row rather than re-verifying the signature because only the signer can insert `approval_grant`, no role may update `parameters`, and the executor moves a grant to `applying` only after binding the row to the signed payload (0012 §3).
9. **Logging.** Every attempt, allowed or refused, is written to `executor_egress_connection` (migration 0034) with the grant id when the grant is applying; bytes are recorded at close. The role can read only `approval_grant (id, state, parameters)` and write only that table.
10. **Networks.** A new internal network `executoregress` joins `executor`, `executor-egress` and `db` only; `executor-egress` also joins `egress`. Other services on `private` cannot reach the proxy, so they cannot ride an applying grant's allowlist.

## Consequences

- Grants for actions that need credentials or egress must carry `credentials` and `egress` in their parameters, so the approver sees and signs them. The plan registry (`core/athena/approvals/plans.py`) still knows only `noop`.
- **Browser sealing is open.** WebCrypto offers X25519 and HKDF in current browsers but not ChaCha20-Poly1305, so the web app cannot seal with this format without a pinned JavaScript AEAD (for example `@noble/ciphers`) or a v2 format using AES-256-GCM. Operators use `athena seal-credential` for now.
- Revoking a credential (a tombstone row) and an admin list of credential names and key ids, which needs a column-level `SELECT` for the api role, are not built.
- Changing the executor keypair makes every stored credential unreadable; credentials must be resealed to the new key. The API refuses submissions sealed to any other key.
- The connection log has no API or view yet, like `sandbox_connection`.
