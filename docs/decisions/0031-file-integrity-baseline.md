# 0031 — File integrity findings and the accepted baseline

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item 2.3 · [Node agent](../../deploy/node/README.md)

---

## Context

`check_file_integrity` reports the type, SHA-256, mode and owner of every path core asks it to watch (`ATHENA_NODE_INTEGRITY_PATHS`), walking directories. Migration 0029 stored each report in `host_file` and noted what changed since the previous report, but nothing raised a finding, so a changed `/etc/sudoers` or a new file in `/etc/cron.d` was visible only to someone reading the table.

Two questions had to be settled:

1. What a change is compared against. Comparing each report with the one before it means a change shows once and then becomes normal, and a partial report (an unreadable directory, a limit reached) could silently move the comparison point.
2. How an operator says "this change was expected".

## Decision

**An accepted baseline per path.** `host_file.baseline` (migration 0053) holds the type, SHA-256, mode, uid and gid that are considered normal for a watched path. It is set:

- the first time a complete run observes the path, unless the path is new inside a directory that was already watched; or
- when an operator accepts the current state (below).

Nothing else moves it. The observed columns keep being updated by every run, so the views show the latest observation, while findings compare against the baseline.

**Only complete runs are compared.** A run with an unreadable path, a truncated walk, a limit reached or a malformed entry stores what it saw but neither raises nor moves a baseline. The next complete run compares against the last accepted state, so a change seen first in a partial run is not lost.

**What raises a finding.** On a complete run, for each watched path:

| Change | When |
|---|---|
| `modified` | the SHA-256, mode, uid or gid differs from the baseline (a field the agent could not read, such as the hash of an unreadable file, is not compared) |
| `type_changed` | the type differs, for example a file replaced by a symlink |
| `appeared` | a configured path that was `missing` now exists, or a new path appears in a directory whose baseline is a directory (including everything inside a directory that itself appeared) |
| `disappeared` | an existing path becomes `missing`, or a path inside a directory that is still present is gone |

Adding or removing a path in `ATHENA_NODE_INTEGRITY_PATHS` raises nothing: a newly watched path takes its first complete observation as its baseline, and an unwatched path is simply dropped.

**The finding.** Kind `misconfiguration` (OCSF Compliance Finding, class 2003), subject the host asset and the reporting node, key `file-integrity:<path>`, recorded with `record_finding`. Severity is `high` when the change adds a setuid, setgid or world-writable bit or turns a path into a symlink, otherwise `medium`. The detail holds the baseline, the observation and the fields that differ. Creating or regressing the finding writes a `FILE_INTEGRITY_CHANGED` audit event; refreshes on later runs do not. At most 200 findings are raised or refreshed per run, and the stats say when that cap was hit. Changes without a live finding go first, then findings whose recorded state is out of date, then plain refreshes, so every change is reported over successive runs. A file found missing but over the cap keeps its row, marked `missing`, and its baseline until its finding is raised.

**Integrity findings are never auto-resolved.** If the file is changed back, the finding stays open: a tamper-and-restore is still something an operator should see. `resolve_absent` is not used for this key family, and a producer that calls `resolve_absent` for `misconfiguration` on a host must not sweep keys starting `file-integrity:`.

**Acknowledging a change.** `POST /api/v1/nodes/{node_id}/files/accept` (operator role with step-up, a reason required, and `reviewed`: the type, SHA-256, mode, uid and gid the operator was shown) refuses with 409 when the row has since been updated to a different state, so only the reviewed state can become the baseline; otherwise it sets the path's baseline to its latest observation and resolves its open integrity finding, writing `FILE_INTEGRITY_BASELINE_ACCEPTED` with the path, the new baseline, the resolved finding ids and the reason. It also refuses with 409, and the reason, a regular file whose latest collection could not hash it: the stored digest may be carried forward from an earlier run, or absent, so nobody has reviewed the content that is there now. The view returns that reason as `accept_blocked` and the page shows it in place of the button. A file too large to hash therefore cannot be accepted; stop watching it, or handle its finding in the findings list. For a path that disappeared, accepting resolves the finding; there is no baseline left to set. If the path changes again later, `record_finding` moves the resolved finding to `regressed`.

## Consequences

- Change review is explicit and audited, and an unacknowledged change keeps showing on every complete run.
- Accepting is consequential (it closes a security finding and redefines normal), so it needs step-up, like suppression.
- A host whose watched set always includes an unreadable directory never has a complete run, so it never raises integrity findings; its scan runs say partial, and the fix is to watch only paths the agent can read, or to grant read access.
- `host_file.baseline` is null for rows written before migration 0053; the first complete run fills it.
