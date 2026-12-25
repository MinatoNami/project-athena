# Regulatory reporting and CSAF VEX

> **Workflow support, not legal advice.** Athena drafts and reminds. A person decides whether, what and where to report, submits it outside Athena, and records the submission. Check every obligation and deadline with your own legal or compliance advisers.

See [ADR 0063](decisions/0063-regulatory-reporting-timers-and-csaf-vex.md) for the design.

## Turning it on

Both regimes are off by default.

| Setting | Meaning |
|---|---|
| `ATHENA_REPORTING_NIS2_ENABLED` | `true` turns on NIS2 incident timers for your own estate. |
| `ATHENA_REPORTING_CRA_MANUFACTURER_PRODUCTS` | Comma-separated `key=Display name` entries. Listing a product declares that you are its manufacturer and turns on CRA timers for it, and only for it. Keys are lower case letters, digits, `.`, `_` and `-`. |
| `ATHENA_REPORTING_CRA_DESTINATION`, `ATHENA_REPORTING_NIS2_DESTINATION` | Free text naming where reports go (for example a CSIRT portal or the single reporting platform). Shown in drafts and on the page; Athena sends nothing there. |
| `ATHENA_REPORTING_REMINDER_HOURS` | Hours before each deadline to send an urgent reminder. Default `12,3`. An overdue reminder is always sent once. |

## Deadlines

| Trigger | Early warning | Notification | Final report |
|---|---|---|---|
| CRA: actively exploited vulnerability in a product you manufacture | 24 h after awareness | 72 h after awareness | 14 days after a corrective or mitigating measure is available (record it on the page; until then the clock is not running) |
| CRA: severe incident affecting a product's security | 24 h | 72 h | one month after the notification |
| NIS2: significant incident in your estate | 24 h | 72 h | one month after the notification |

"One month after the notification" counts from when the notification was recorded as submitted, or from its deadline until then.

## Using it

1. An operator opens a record on **Reports**, choosing the regime, trigger, product (CRA) and, optionally, the finding. Athena drafts all three stages from recorded facts, with prompts for what a person must add.
2. Operators edit or regenerate drafts and mark a stage **ready**.
3. A person submits it through the authority's channel.
4. An approver or admin, after confirming their identity, records the submission with the authority's reference and the time it was sent. The record is then fixed and audited. A final report can be recorded only after the event its deadline runs from: the notification's submission, or, for an actively exploited vulnerability, the corrective measure.

## CSAF VEX export

`GET /api/v1/export/csaf-vex` (operator or admin) returns a CSAF 2.0 VEX document; add `csaf_version=2.1` for CSAF 2.1, and `asset_id` or `vulnerability_id` to narrow it. Each document is checked against the vendored OASIS schema and the VEX profile before it is served. The Reports page has a download button.
