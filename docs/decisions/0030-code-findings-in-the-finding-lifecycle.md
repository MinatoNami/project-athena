# 0030 — Code findings join the generic finding lifecycle

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item 2.1 and decision 6.2 · migration `0050_code_findings_lifecycle`

---

## Context

Item 2.1 added `finding.kind`, an OCSF `class_uid`, subject references and per-kind fingerprints, but repository observations (Gitleaks secrets, Trivy misconfigurations and `.pth` start-up hooks, from repository scans and the node `.pth` collector) stayed in `code_finding`. That table had no OCSF class, no states beyond open and resolved, and no per-finding audit. Decision 6.2 makes the relational finding tables, with per-kind fingerprints, the source of truth.

## Decisions

### 1. `finding` is the only store; `code_finding` becomes a read-only view

`record_code_scan` keeps its signature and `CodeObservation` is unchanged. Each observation is recorded with `record_finding`. The subject is the asset and the key is the observation's fingerprint. Scanner metadata (scan kind, tool, version, rule, path, line, scan run, last seen) is kept under `finding.detail.code`. The rest of `detail` is the observation's own detail.

Migration 0050 copies every `code_finding` row into `finding` with the same id, drops the table, and creates a `code_finding` view with the old columns, plus `finding_kind` and `state`. Services get SELECT only. The `/code-findings` API, `web/pages/code.vue` and the asset panel keep reading the same shape. The downgrade rebuilds the table from `finding`, removes those rows, and restores the 0024 grants.

A view rather than a plain drop keeps other Phase 2 producers' tests and ad hoc queries working, with no second copy of the data.

### 2. Resolution keeps its old scope and gains the lifecycle

A scan resolves only findings that it recorded itself: same asset, same scan kind and same tool. It never resolves findings from other producers, such as host file-integrity findings or AI inventory findings. Only a `succeeded` scan resolves; partial, failed and timed-out scans never do. Identity groups of identical secrets are still held open. Each resolution is audited as `FINDING_RESOLVED`. A resolved finding that is seen again becomes `regressed` (`FINDING_REGRESSED`). A finding a person marked `false_positive`, `accepted_risk` or `mitigated` is neither reopened nor resolved by a scan.

Severity `info` is stored as `informational`. The view maps it back.

### 3. Kinds

| Scan kind | Finding kind | OCSF class |
|---|---|---|
| `secret` | `secret` | Data Security Finding (2006) |
| `misconfiguration` | `misconfiguration` | Compliance Finding (2003) |
| `startup-hook` with a known-bad indicator | `malicious_package` | Detection Finding (2004) |
| `startup-hook` otherwise | `misconfiguration` | Compliance Finding (2003) |
| `malicious_package` (for example YARA-X) | `malicious_package` | Detection Finding (2004) |
| `ai-asset`, `ai-asset-scan` | `ai_asset` | Application Security Posture Finding (2007) |

**Start-up hooks are a judgement call.** An executable `.pth` line runs code at every interpreter start. That is exactly what recent PyPI malware used, but it is also what legitimate tools do. Calling every unexplained hook a `malicious_package` would claim malice that Athena has not established. Treating it as a deviation from the expected installation policy ("no code at interpreter start-up except allowlisted hooks") is accurate and keeps the urgency through its `high` severity and its guidance.

A hook becomes `malicious_package` only when it carries a known-bad indicator: the file's SHA-256 is in `startup_hooks.KNOWN_BAD_SHA256` (empty today, filled from curated intelligence), or a producer sets `detail.known_bad`. The kind is part of the fingerprint. So when a hook moves from misconfiguration to malicious package, a new finding is raised and the old one is resolved by the same complete scan.

### 4. Malicious advisories raise `malicious_package` alongside the vulnerability finding

A component matching an advisory flagged `malicious` keeps its vulnerability finding. The compromise assessment, risk scoring and the "malware cannot be dismissed by the model" rule depend on it. Alongside it, `sync_malicious_packages` (`athena/findings/malicious.py`) raises one `malicious_package` finding per asset and component. It runs after every `correlate.advisory` and `correlate.asset` job and rebuilds the desired set from database state, so every run is complete for its scope.

The finding is open while all of these hold:

- the package is installed;
- the advisory is malicious and not withdrawn;
- the vulnerability finding is not `unmatched`, `resolved` or `mitigated`.

It is resolved, with an audit record, when any of them stops holding, and it regresses if the package returns. Replacing the vulnerability path instead was rejected: it would break the compromise-assessment flow and the existing tests for little gain.

## Consequences

- Code findings appear in the OCSF export, in `/kind-findings` and on the new web view, alongside node and intelligence findings.
- Writes to `code_finding` now fail. Producers must call `record_code_scan`.
- `test_every_application_table_is_granted_to_some_service` now counts views too.
- Open: state changes for non-vulnerability findings (for example, marking one a false positive) have no API yet, and no curated `.pth` indicator feed exists yet.
