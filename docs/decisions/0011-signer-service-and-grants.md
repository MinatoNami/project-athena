# 0011 — Signer service, approver proofs and grants

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) items 0.4, 0.6, 0.7, 1.4 and 3.5

---

## Context

Plan item 0.4 needs a service that issues signed grants only when an approver proves the approval themselves, because every row the API can write (sessions, `step_up_at`, roles, approval rows) could be forged by a compromised API. The executor already verifies Ed25519 grants over canonical JSON (`executor/athena_executor/grants.py`). Phase 3 (3.5) also needs a mandate key that the worker never holds.

## Decision

1. **Packaging.** The signer is the top-level package `athena_signer`, shipped in the core image and started as its own compose service (`athena-signer serve`) with its own database role (`athena_signer`), on the `private` network only. It reuses core's audit chain, kill-switch reads and database session code. Core never imports `athena_signer` (boundary test), and only the signer service is given `grant_private_key` and `mandate_private_key` (boundary tests over Python sources and `deploy/compose.yaml`).
2. **Proof.** Approvals are WebAuthn assertions over a signer-issued challenge. The challenge is `sha256(nonce || binding_hash)`, where the binding covers the change record id, action, target, parameters, finding id, advisory revision, dry-run digest and approver. The assertion therefore commits to the binding; a challenge row forged by anyone still needs an assertion from an enrolled credential over exactly those bytes.
3. **No new dependency.** WebAuthn verification is implemented with the standard library and `cryptography` (already a core dependency): a minimal CBOR decoder, ES256, EdDSA and RS256, attestation format `none` only. Attestation is not a trust anchor here; enrolment is trusted because an admin assertion (or host access for the first admin) approves the exact credential public key.
4. **Single use.** Submitting an assertion locks the challenge row, verifies everything, signs, inserts the grant, consumes the challenge, advances the credential counter, moves the record from `proposed` to `approved` and writes the audit entry in one transaction. `approval_grant.challenge_id` is unique as a backstop.
5. **Signer-owned checks.** Role (`approver` or `admin`) comes from `approver_credential`; separation of duties compares the credential's user with the record's requester; the dry-run digest is recomputed; the finding's and advisory's revisions must still equal the record's; a disabled user is refused; while `control_state.halted` the signer signs neither grants nor mandates. Refusals are audited in their own transaction.
6. **Table name.** The grants table is `approval_grant`, not `grant`, because `GRANT` is a reserved word.
7. **First admin.** `athena-signer enroll-first-admin --user <id> --registration <file>` runs inside the signer container, works only while `approver_credential` is empty, requires an application admin, and is audited.
8. **Mandates.** The signer holds a distinct Ed25519 mandate key and signs only canonical JSON objects posted to `/v1/mandates/sign`. Core calls it through `athena.signing.client.MandateSigner`, which checks the returned key id and signature against `ATHENA_MANDATE_PUBLIC_KEY_FILE`.

## Consequences

- The private network is the signer's only access control for its HTTP API. That is acceptable for grants and enrolment, which need assertions, but any private-network caller can obtain a mandate signature. Phase 3 should bind mandate requests to state the signer can check itself.
- Grant revocation, level 2 standing approvals and the approvals UI remain Phase 1 work.
