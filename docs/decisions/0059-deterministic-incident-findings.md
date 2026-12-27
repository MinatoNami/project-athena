# 0059 — Deterministic incident findings

**Status:** Accepted, 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), items 5.2 and 5.6 · [ADR 0048](0048-automated-compromise-assessment.md) · [ADR 0054](0054-pysigma-detection-matching.md)

---

## Context

`incident` has been a reserved finding kind (OCSF class 2005) since the finding model landed, and the close-out report already reads an incident's `detail.related_findings`. Nothing created incidents, so every close-out report was about a single finding. Detection findings (5.2) and the automated compromise assessment (3.2) now give enough signal to group findings into incidents.

The plan's invariant is that the model never decides outcomes. Opening an incident changes what operators are told and what a close-out report covers, so it is an outcome.

## Decision

Incidents are opened and extended only by fixed rules in `core/athena/findings/incidents.py`:

- **Severe detection:** a new or regressed, unsuppressed detection finding of high or critical severity.
- **Several tactics:** three or more distinct ATT&CK tactics across the open, unsuppressed detection findings on one subject evaluated in the last 24 hours.
- **Confirmed compromise:** an automated compromise assessment that moves to `evidence_found`.

A rule that fires looks for an open incident on the same subject (asset, node, cloud resource and identity, compared exactly). If there is one, the triggering findings are added to `detail.related_findings` and the rule to `detail.rules`, severity only rises, and `INCIDENT_EXTENDED` is audited, once per change. Otherwise a new incident is recorded with `INCIDENT_OPENED`. A closed incident is never extended; a new one opens. Incidents go through `record_incident`, a separate path from `record_finding`, which keeps refusing the reserved kind.

## Consequences

- Close-out reports for an incident cover every linked finding.
- The thresholds are code constants, not settings; changing them is a reviewed change.
- No model output is read by the rules. A model verdict on a detection does not open or close an incident.
- Open: incident notifications, a merge of incidents on related subjects (for example a node and its asset), and a web view listing incidents.
