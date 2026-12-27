# Athena — Documentation

| Document | What it answers |
|---|---|
| [Product Requirements Document](../Athena%20—%20Product%20Requirements%20Document.md) | What Athena does, for whom, and why |
| [Technical Design](TECHNICAL_DESIGN.md) | How the system is built |
| [Web UI Specification](WEB_UI.md) | How the Nuxt dashboard is built |
| [Milestones and Checkpoints](MILESTONES.md) | What gets built when, and how each stage is proven |
| [Security Agent Implementation Plan](SECURITY_AGENT_PLAN.md) | How Athena grows to identify, mitigate and resolve threats |
| [Security Tooling Research, Nov 2026](RESEARCH_2026-11.md) | Which tools, standards and threats from 27 Oct to 27 Nov 2026 shape that plan |
| [Decision 0001: Amend the PRD scope](decisions/0001-prd-scope-amendment.md) | Whether detection, telemetry, runtime control and cloud posture come into scope, and on what terms (proposed) |
| [Decision 0033: NVD as a partial source and the alias sidecar](decisions/0033-nvd-partial-source-and-alias-sidecar.md) | How NVD, CISA ADP from CVE Services and Vulnerability-Lookup aliases enter Athena without overriding better sources |
| [Vulnerability-Lookup sidecar](VULNERABILITY_LOOKUP.md) | How an operator runs and connects the optional AGPL alias sidecar |

### Reading order

New to the project: **PRD** → **Milestones** → **Technical Design**.
Starting implementation: **Milestones M0** → **Technical Design §§1–6** → the module sections you are working in.

### Conventions

- The PRD owns intent. The Technical Design owns mechanism. Where they conflict, each wins in its own domain and the other is updated.
- Superseded technical decisions are recorded as new ADRs, never edited in place.
- Every document carries a version and a date. Bump both when the content changes materially.
