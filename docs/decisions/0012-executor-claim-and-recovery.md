# 0012 — Executor claiming, finalization and restart recovery

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) items 0.5, 0.7 and 1.4; [0011](0011-signer-service-and-grants.md)

---

## Context

Item 0.5 replaces the executor's idle loop with grant execution, 0.7 requires the executor to check the global halt before applying, and 1.4 fixes the claim, finalization and recovery contract. The executor may not import `athena`, holds only column-level `UPDATE` on `change_record (state, claimed_by_grant)` and `approval_grant (state, outcome)`, and appends to the audit chain through its own writer.

## Decision

1. **Polling.** `athena_executor.service.Executor.run_once` picks the oldest `issued` grant with `FOR UPDATE SKIP LOCKED`, so several executors never pick the same grant.
2. **Halt.** The halt is read in the same transaction as the pick. While `control_state.halted` (or if its row is missing) the grant stays `issued` and one `GRANT_REFUSED_HALTED` entry is written per grant per halt episode; the executor remembers refused grants in memory only to avoid re-auditing them every poll. Recovery of an interrupted apply still runs while halted, because it only verifies and compensates.
3. **Nonce.** Single use is enforced by the grant row, not by memory: only `issued` grants are picked and the claim moves the grant out of `issued` in the same transaction. `GrantVerifier.admit(..., remember_nonce=False)` checks signature, key, lifetime and expiry; the in-memory nonce cache remains the default for other callers. The executor also requires the signed payload's `grant_id`, `change_record_id`, action, target, parameters, nonce, key id and dry-run hash to match both the grant row and the change record.
4. **Rejections.** An expired grant moves to `expired` (`GRANT_EXPIRED`); any other verification failure moves it to `consumed` with outcome `rejected: <reason>` (`GRANT_REJECTED`). Neither claims the record.
5. **Claim.** The conditional `UPDATE change_record ... WHERE state='approved' AND claimed_by_grant IS NULL` either touches one row, after which the grant moves to `applying` and `GRANT_CLAIMED` is written, or none, after which the grant is `consumed` with outcome `lost_claim` and `GRANT_LOST_CLAIM` is written. The claim commits before `plan` runs.
6. **Liveness lock.** Before the claim commits, the executor takes a session-level advisory lock keyed by the grant id and holds it until finalization. Recovery uses `pg_try_advisory_lock` and skips grants whose lock is held, so a restarting executor never recovers a grant another live executor is still applying. A crashed executor's connection drops, releasing the lock.
7. **Run and finalize.** `plan` is recomputed and compared with the grant's dry-run hash; a mismatch or plan error finalizes the record as `failed`. `apply` errors and failed verifies run `rollback` at once for reversible actions (`rolled_back`, or `needs_human` if rollback fails); irreversible actions (`Action.reversible = False`) go straight to `needs_human`. Finalization updates the record (conditional on `claimed_by_grant` and `applying`), moves the grant `applying → consumed` with the run status as outcome, and writes `CHANGE_APPLIED`, in one transaction.
8. **Recovery.** At startup, before any claim, every `applying` grant is recovered: the grant is re-authenticated (signature, key and binding, not expiry), the approved plan is taken from `change_record.dry_run_output` and checked against the grant's hash, then `verify` runs; if it passes the record is `verified` and the event carries the action's observation, as `CHANGE_APPLIED` does, otherwise `rollback` runs. Irreversible actions go to `needs_human` without verify or rollback. The record, the grant and `CHANGE_RECOVERED` are written in one transaction, so a crash before commit leaves both `applying` for the next start. Actions must make `verify` and `rollback` safe to repeat and accept `applied=None`.
9. **Failure handling in the loop.** Database errors and lost finalizations are logged and retried after the poll interval; the executor exits non-zero at start if it has no grant public key.

## Consequences

- Fault-injection tests use a test-only action and the `Executor(hook=...)` stages `before_finalize` and `finalize_before_commit`; `SimulatedCrash` derives from `BaseException` so the runner does not treat it as an action failure.
- A record whose plan no longer matches its dry run ends `failed`; a new change record is needed.
- Grant revocation, maintenance windows and concurrency limits remain Phase 1 work.
