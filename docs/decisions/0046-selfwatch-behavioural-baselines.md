# 0046 — Behavioural baselines for Athena's own agents

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), Track S item S.4 and item 0.7 (kill switch)

---

## Context

S.4 asks Athena to watch its own agents: the investigation loop, triage, worker job kinds and the networked sandboxes. Their behaviour is already on record in the audit chain, `egress_log`, `sandbox_connection`, `job` and the `investigation` table. Drift should raise an alert and, optionally, pause Athena through the global halt.

## Decision

- **Features per agent per hour.** `core/athena/selfwatch/features.py` derives hourly counts from the existing tables: tool mix (`tool:<name>`, `tool_calls`, `investigations`), model calls, tokens and refusals (blocked attempts in `egress_log`), evidence requests, grant requests (`GRANT_` and `CHANGE_RECORD_` actions), policy denials, screen flags, sandbox connections and refusals, job runs and failures, and distinct egress destinations. Agents come from the audit actor (`model:*`, `system:policy`, `system:screen` and `system:investigation` are the investigation agent; `system:triage` is triage), the egress purpose, the sandbox run purpose, or the job kind.
- **Robust baselines.** Each `(agent, feature)` is learned over a trailing window (default 14 days) as median and MAD, with quiet hours counted as zero. The spike limit is `median + threshold * scale`, where `scale = max(1.4826 * MAD, 0.1 * median, 1)` and the default threshold is 6. Twice the threshold is high severity. A baseline is stored with its window, sample count, method (`median_mad_v1`) and a version that increments on each relearn (`selfwatch_baseline`, migration 0064).
- **Learning is never normal.** An agent is learning until it has been seen for `ATHENA_SELFWATCH_MIN_SAMPLES` hours (default 72). A learning baseline never raises a spike and is reported as `learning`.
- **Set-based rules need no baseline.** A never-seen egress destination, any grant request from an investigation actor, and any tool outside `TOOLS` raise drift whatever the learning state. A new destination for investigation or triage is high severity; for a sandbox it is medium. An executed unregistered tool is high; a denied one is medium. A grant request from an investigation actor is always high.
- **First run seeds, later runs evaluate.** The first run backfills the window from history and records destinations without alerting, so install does not page on old data. Afterwards only buckets within the lookback (default 3 hours) are evaluated. Each bucket is evaluated once, and drift is unique per agent, kind, feature and bucket, so re-runs never double-alert.
- **Late records are reconciled.** Each run re-collects the whole window and compares what it finds in each bucket with the observation stored by the previous run (`selfwatch_bucket.observation`). A bucket whose records changed (a transaction that committed after the bucket was evaluated, at any age) is refreshed. Buckets that were evaluated are re-evaluated, so a new drift alerts once and a drift whose severity rises is updated, audited, notified and passed to the halt check. For a bucket that was only seeded, just the difference from the stored observation can alert, so history present at install stays silent but a record committed after the seed does not.
- **Oldest first.** New and changed buckets are processed together in time order, so each hour is judged against history that already includes late records.
- **Alerting.** Each new drift writes `SELF_BEHAVIOUR_DRIFT` to the audit chain (actor `system:selfwatch`) and emits a `selfwatch.drift` notification, urgent when high. The notification body carries only code-defined agent and kind names; tool names chosen by the model stay in the drift row.
- **Optional pause, off by default.** With `ATHENA_SELFWATCH_PAUSE_ON_DRIFT=true`, a new high-severity drift sets the global halt through `athena.control.set_halt` with actor `system:selfwatch` and writes `ATHENA_HALTED` with the drift ids. It never overwrites an existing halt and never resumes; a person resumes through the step-up control route. When pausing is on, the control lock is taken before the first drift is recorded, the same order as an operator halt (control lock, then audit lock), so the two cannot deadlock. The existing halt is checked under that lock.

## Consequences

- Drops in activity (for example a stalled worker) are not alerted; only spikes are.
- A compromised agent that behaves badly during its own learning period is caught only by the set-based rules.
- Notification deliveries are not yet a selfwatch agent; their hosts are fixed by channel configuration.
