# 0063 — Regulatory reporting timers and CSAF VEX export

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item 4.4; [Reporting guide](../REPORTING.md)

---

## Context

Item 4.4 asks Athena to support two European reporting regimes and to export CSAF VEX beside the existing OpenVEX export. The EU Cyber Resilience Act (CRA) Article 14 applies to manufacturers reporting on their own products. NIS2 Article 23 applies to significant incidents in an entity's own estate. Neither is something Athena can decide on an operator's behalf, and report routing may change (the EU Digital Omnibus, unverified).

## Decision

- **Workflow support, not legal advice.** Athena drafts reports, tracks deadlines and reminds. It never submits anything. A person submits through the authority's channel and records the submission in Athena. The disclaimer is shown on the Reports page, returned by `GET /api/v1/reports/config`, and appended to every draft.
- **Both regimes are off by default.** NIS2 turns on with `ATHENA_REPORTING_NIS2_ENABLED=true`. CRA turns on only for named products: `ATHENA_REPORTING_CRA_MANUFACTURER_PRODUCTS=key[=Display name],...` is the operator's declaration that it manufactures each product. A CRA record must name one of them; a NIS2 record must name none.
- **Triggers and deadlines** (`core/athena/reporting/regimes.py`), counted from when the operator became aware:
  - CRA, actively exploited vulnerability: early warning 24 hours, notification 72 hours, final report 14 days after a corrective or mitigating measure is available. That clock does not run until an operator records the measure.
  - CRA, severe incident affecting a product's security: 24 hours, 72 hours, and a final report one month after the notification.
  - NIS2, significant incident: 24 hours, 72 hours, and a final report one month after the notification.
  - "One month after the notification" runs from the recorded submission of the notification, or from its deadline while it is unsubmitted. Months are calendar months, clamped to the end of a shorter month.
- **Records** (migration 0073). `regulatory_event` holds the regime, trigger, product, optional finding, awareness time, corrective-measure time and a snapshot of the configured destination. `regulatory_report` holds one row per stage with its deadline, state (`draft`, `ready`, `submitted`), the draft text, who drafted it and marked it ready, and the human submission: who, when, the authority's reference and when it was recorded. A check constraint refuses a submitted row without all four.
- **Deterministic drafts.** Drafts are rendered from the record and, when linked, the finding (identifiers, severity, KEV, asset, component, fixed version). Each draft lists what the regime asks for as prompts marked `[for a person to complete]`. No model is called. A generated draft is refreshed when its deadline moves; a draft a person edited is never overwritten.
- **Destination.** `ATHENA_REPORTING_CRA_DESTINATION` and `ATHENA_REPORTING_NIS2_DESTINATION` are free text shown in drafts and on the page, so routing can change without a code change.
- **Reminders.** The scheduler enqueues `reporting.remind` every five minutes. For each unsubmitted stage with a deadline it emits one urgent `regulatory_deadline` notification as each lead in `ATHENA_REPORTING_REMINDER_HOURS` (default `12,3`) is crossed, and one when it is overdue. Sent reminders are recorded against the deadline they were for, so a moved deadline reminds again and a late first look raises one reminder, not a burst.
- **Roles.** Viewers and above read. Operators and admins open records, edit, regenerate, record a corrective measure and mark a stage ready. Recording a submission needs an approver or admin with a fresh step-up, and the stage must be ready. Every mutation writes an audit event; `REGULATORY_REPORT_SUBMITTED` carries the submitter, time, reference, deadline, whether it was late and who marked it ready.
- **CSAF VEX.** `GET /api/v1/export/csaf-vex` emits a `csaf_vex` document, CSAF 2.0 by default and 2.1 with `csaf_version=2.1`. Assets and components are full product names; each installed component is a `default_component_of` relationship (2.0) or product path (2.1), and statuses refer to those. Statuses follow the OpenVEX mapping: resolved is `fixed`; a person's `not_applicable`, `compensating_control` or `false_positive` suppression is `known_not_affected` with an impact statement (and the `inline_mitigations_already_exist` flag for a compensating control); `accepted_risk` and `fix_scheduled` suppressions, published malware and confirmed applicable findings are `known_affected` with a remediation; everything else is `under_investigation`, including the model's own `not_applicable` verdicts.
- **Validated against the official schemas.** The OASIS CSAF 2.0 schema and the 2.1 schema from the committee's repository are vendored unchanged and pinned by SHA-256 (`core/athena/export/schemas/NOTICE-csaf.md`). A small standard-library JSON Schema validator (`core/athena/export/schema_check.py`) checks every keyword the schemas use and refuses any keyword or external reference it cannot check, rather than skipping it. The export route also runs the CSAF VEX profile checks (identifiers, notes, one status per product, product ids defined, impact statements, action statements) and refuses to serve an invalid document.

## Consequences

- No model-drafted summary: the gateway is not used here. Drafts are templates over recorded facts; a person writes the judgement.
- Intermediate reports on request and per-Member-State routing are not modelled.
- CSAF 2.1 support tracks a committee draft; the pin and notice must be updated when OASIS publishes 2.1.
- No new dependency: the validator is standard library only, at the cost of supporting only the keywords the vendored schemas use.
