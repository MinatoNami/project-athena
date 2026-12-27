# 0021 — Approval proposals, autonomy levels and change controls

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) items 0.1 and 1.1 · [0011](0011-signer-service-and-grants.md) · [0020](0020-patch-workspace-proposals.md)

---

## Context

Phase 0 gave Athena change records, a signer that issues grants only for a WebAuthn assertion bound to the record, and API routes for the challenge and the submission. Item 1.1 needs what sits in front of that: a proposal an approver can judge, autonomy levels per action class, and the M5 operational controls. Item 0.1 left the self-approval check open until approvals existed.

## Decision

1. **Proposals.** Migration 0042 adds `approval_proposal`, one per change record. It carries a summary, an evidence array, the diff to show, a rollout stage and a state (`ready`, `stale`, `withdrawn`; the last two are final, enforced by a trigger). Its content is immutable once written. Proposals come from two places:
   - the deterministic planners (`POST /api/v1/approvals/proposals`), today only `noop`;
   - a patch workspace in state `proposed` (`POST /api/v1/approvals/proposals/from-workspace/{id}`). Core re-derives the diff hash from the stored diff and the dry-run digest from the repository, branch and diff hash (0020), and the change record's planned digest must equal the workspace's. `forge.open_pull_request` can only be proposed this way; `POST /change-records` refuses it.
2. **Separation of duties is checked twice.** Core refuses a challenge or a submission when the approver requested the change, before calling the signer, and audits the refusal with `checked_by: core`. The signer still makes the same check from its own rows (0011). A test disables the core check and shows the signer refusing. This closes 0.1's self-approval item.
3. **Staleness mirrors `_apply`.** A proposal is stale when its finding no longer exists, or when the finding's `advisory_revision` or the vulnerability's current `revision` differs from the change record's. Listings show it as stale at once. A challenge or submission for it is refused, and the proposal is then marked `stale` in its own transaction with a `PROPOSAL_STALE` audit entry, so it stays stale even if the revision later returns. A patch workspace whose revision differs from its finding's is refused at proposal time.
4. **Autonomy levels.** `action_autonomy` holds a level per action class: 0 (recommend only) or 1 (one-click approval). An unconfigured class is level 0. `noop` is seeded at level 1 so the Phase 0 flow keeps working. `forge.open_pull_request` stays at level 0 until an admin raises it. Level 0 refuses challenges with 403. Approvers are notified (`notify_approvers`) only when a proposal is created at level 1. **Level 2 is refused**, both in the API (422, naming the reason) and by a database CHECK. It waits until the signer can verify a scoped standing approval without trusting rows the API can write.
5. **Operational controls, checked by core before the signer, at challenge and again at submission:**
   - **Freezes:** an active, uncancelled `change_window` of kind `freeze`, global or for the action class, refuses with 423.
   - **Maintenance windows:** when the class has `requires_window`, an active maintenance window (global or for the class) is required, otherwise 423.
   - **Concurrency:** when the class has `max_concurrent`, change records of that action in `approved` or `applying` count against it (approved ones are about to apply), and the limit refuses with 409. The submission route takes a transaction-scoped advisory lock per action class around the check and the signer call, so concurrent submissions serialise.
   - **Canary before fleet:** a proposal is `single`, or `canary`/`fleet` within a `rollout_group`. A `fleet` proposal is refused until its group has at least one canary and every non-withdrawn canary's change record is `verified`. Real multi-target actions come later; this is the data model and the gate.
6. **Order of checks:** existence, self-approval, withdrawn or stale, level, freeze, window, concurrency, canary. Every refusal after the existence check is audited in its own transaction with a stable `code`.
7. **Web.** `web/pages/approvals.vue` lists proposals and shows evidence, the dry-run output and the diff, with all untrusted strings rendered through `UntrustedText`. It approves with `navigator.credentials.get` over the signer challenge, sending the assertion through the BFF. Admins enrol an approver's key with `navigator.credentials.create` (attestation `none`) and confirm it with their own admin key.

## Consequences

- Freezes, windows, levels and concurrency limits are rows the API can write. They protect against operational mistakes, not against a compromised API. The signer's guarantees (0011) are unchanged. Moving these checks into the signer would need signer-owned configuration.
- The executor does not yet enforce the concurrency limit or the canary order when it applies a grant. Today a grant can only be applied once, and only after this gate.
- Grant revocation, the executor's startup reconciliation of `applying` records (1.4), and an admin UI for autonomy and windows (the API exists) remain open.
