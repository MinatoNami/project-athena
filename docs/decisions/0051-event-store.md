# 0051 — Event store: daily Postgres partitions behind an interface

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), decision 6.4 and workstream 5.1 · [0001](0001-prd-scope-amendment.md)

---

## Context

Workstream 5.1 brings runtime and network telemetry into Athena as evidence for investigation. Decision 6.1 is explicit that this is not a SIEM: no search, dashboards or alerting over logs. The data is still high-volume, hostile input, and it must say honestly what was not seen.

The options in decision 6.4 were Postgres partitions, OpenSearch and ClickHouse. Athena already runs one Postgres with per-service least-privilege roles (0.3), one backup path and one audit chain.

## Decision

1. **Store events in one Postgres table, `telemetry_event`, range-partitioned by day on event time.** Each row holds the normalised OCSF 1.10 document (decision 6.2), a few indexed columns (source, asset, hostname, class, time, batch) and the raw record in its own column. Rows are deduplicated per source on a fingerprint of the raw record.
2. **Put the store behind the `EventStore` protocol** (`athena.telemetry.store`), so ClickHouse can replace the Postgres implementation without touching normalisers, watermarks or readers.
3. **Create partitions on demand, ahead of writes, and drop them for retention**, through two `SECURITY DEFINER` functions owned by the migration role: `telemetry_ensure_partition(date)` and `telemetry_drop_partitions_before(date)`. Only `athena_worker` may execute them; `PUBLIC` may not. They take a date, build names themselves, refuse days outside a bounded window, and refuse a cutoff that would drop today. No service role gains DDL. Partitions live in their own schema, `telemetry_part`, and are reachable only through the parent table.
4. **Keep retention short.** `ATHENA_TELEMETRY_RETENTION_DAYS` defaults to 14. The hourly `telemetry.retention` job drops expired partitions, prepares tomorrow's, sweeps coverage rows and staged batches, and records `TELEMETRY_PARTITIONS_DROPPED` in the audit chain. Events older than retention, or too far in the future, are rejected at ingest and counted.
5. **Enforce a volume budget per source per day** (`ATHENA_TELEMETRY_SOURCE_DAILY_BUDGET`, default 1,000,000, with a per-source override). Events over budget are not stored, but they are counted and their time buckets are marked, so overflow shows as an `over_budget` gap and never as silence.
6. **Keep a watermark per source**: last event and ingest times, accepted, rejected, over-budget, duplicate and out-of-window counts, per-day counts, and coverage buckets (`ATHENA_TELEMETRY_COVERAGE_BUCKET_SECONDS`, default 300). Gaps are derived from the buckets: before the first event is `unobserved`, an empty bucket is `silence`, overflow is `over_budget`, and anything past retention is `expired`. A source or asset is complete only when it is fresh and has no gaps; no source at all is unobserved, never clean.
7. **Treat log content as hostile.** Every stored event is passed through the untrusted-text screen (`athena.llm.screen`) and the result is stored beside it. The investigation-facing accessor returns screened OCSF only, never the raw record, and re-screens when the rule set has changed.

## Consequences

- One database, one backup and one role model, as decision 6.4 intended. Postgres write volume becomes a capacity concern; the budget and short retention bound it.
- Readers depend on `EventStore`, `athena.telemetry.service` and `athena.telemetry.watermark`, not on the table, so a ClickHouse store is a new implementation of the protocol plus a migration of the watermark tables or not, by choice.
- Two privileged functions exist. They are small, fixed-purpose and covered by role tests; any change to them is a migration.
- Out-of-order data is fine: late events fill their coverage buckets, so a gap closes when its data arrives.

## Alternatives

- **OpenSearch.** Rejected: a second datastore with its own security model and backup, and it pulls Athena toward log search.
- **ClickHouse now.** Deferred: better at volume, but a second service to run. The protocol keeps the door open.
- **Granting the worker DDL on the table.** Rejected: it breaks invariant 12, that only migrate changes schema.
- **A default partition instead of on-demand creation.** Rejected: rows in a default partition are not dropped by day and block later partition creation for their range.
