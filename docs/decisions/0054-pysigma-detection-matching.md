# 0054 — pySigma for detection matching, with RE2 and SafePolicy

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item 5.2 and decisions 6.1 and 6.2 · [0051](0051-event-store.md) · [0053](0053-indicator-confidence-and-expiry.md)

---

## Context

Item 5.2 runs Sigma rules over the OCSF events that 5.1 stores, and turns matches into detection findings that are investigated rather than alerted raw. The plan names pySigma 2.1.2 or later `sigma.matching` with RE2 and SafePolicy. It also lists two risks: pySigma is LGPL-2.1, and its matching module is new.

Writing our own Sigma evaluator would mean re-implementing modifiers (`contains`, `endswith`, `all`, `re`, `windash`, `cidr` and others), condition parsing and value typing. The rules we write are only useful if they behave as Sigma rules behave elsewhere.

## Decision

1. **pySigma 2.5.0, pinned exactly** (`pysigma==2.5.0` in `core/pyproject.toml`). It is past the 2.1.2 floor and ships `sigma.matching` (`SigmaMatcher`, `Event`, `EventLogSource`) and `sigma.policy` (`SigmaPolicy`, `SafePolicy`).
2. **Licence.** pySigma is LGPL-2.1-only. Athena uses it as an unmodified library dependency installed from PyPI, imported like any other package, and never vendored, patched or statically bundled. A user can replace the installed pySigma with another build, which is what LGPL-2.1 section 6 asks of a work that uses the library. No AGPL code is involved.
3. **Transitive dependencies and their licences**, checked from the installed metadata on 21 December 2026:

   | Package | Version | Licence |
   |---|---|---|
   | google-re2 | 1.1.20261208 (pinned) | BSD-3-Clause |
   | diskcache-community | 5.8.5 | Apache-2.0 |
   | jinja2 | 3.1.6 | BSD-3-Clause |
   | markupsafe | 3.0.4 | BSD-3-Clause |
   | jq | 1.13.0 | BSD-2-Clause |
   | packaging | 26.4 | Apache-2.0 OR BSD-2-Clause |
   | pyparsing | 3.3.4 | MIT |
   | pyyaml | 6.0.5 | MIT |
   | requests | 2.34.2 | Apache-2.0 |
   | urllib3, idna, charset-normalizer, certifi | 2.8.1, 3.22, 3.5.3, 2026.11.20 | MIT, BSD-3-Clause, MIT, MPL-2.0 |
   | types-pyyaml | 6.0.12.20261220 | Apache-2.0 |

   None is AGPL or GPL. certifi's MPL-2.0 applies file by file and is used unmodified.
4. **RE2 and SafePolicy.** Every compile uses `sigma.policy.profiles.SafePolicy`, whose regex engine is `RE2RegexEngine`, so `|re` modifiers run in linear time and a hostile rule or event cannot cause catastrophic backtracking. `google-re2` is pinned exactly because SafePolicy needs it and pySigma only requires `>=1.0`. The OCSF pipeline carries the same policy, and a test asserts the engine is RE2.
5. **OCSF field mapping.** `core/athena/detection/pipeline.py` builds a pySigma `ProcessingPipeline` of `FieldMappingTransformation`s, one per Sigma log source category, mapping Sigma taxonomy fields (`Image`, `CommandLine`, `ParentImage`, `DestinationIp`, `QueryName`, `TargetFilename` and others) to OCSF 1.10 paths in the stored events (`process.file.path`, `process.cmd_line`, `process.parent_process.file.path`, `dst_endpoint.ip`, `query.hostname`, `file.path`). OCSF class and activity decide the category: Process Activity launch and Process Query to `process_creation`, Network Activity to `network_connection`, DNS Activity to `dns_query`, HTTP Activity to `proxy`, and File System Activity to `file_event` (create, update, rename) or `file_access` (read, open). Events are flattened to dotted keys, capped at 512 keys and 8 KiB per value. Events of other classes are counted as unmapped, not as clean.
6. **Rules are versioned data.** Rules live as Sigma YAML under `core/athena/detection/rules/` (package data) and sync into `detection_rule`, with every content change recorded in `detection_rule_version` (migration 0081). A rule must carry a stable id, a known category and at least one ATT&CK technique tag that `athena.intel.attack.validate` accepts. A stored rule whose YAML no longer matches its content hash is refused at match time, and the batch is marked partial. An administrator's enable, disable or test choice survives syncs. A rule removed from the directory is retired, not deleted.
7. **Fallback not taken.** The pinned pySigma worked for the matching API, RE2 and SafePolicy, so no in-house Sigma subset matcher was written.

## Consequences

- Each pySigma upgrade is a deliberate change: re-pin, re-run the rule tests (one hit and one near miss per rule), and re-check this table.
- The matcher instance is cached per rule set and guarded by a lock. Match errors are collected per batch, and one private attribute (`_failed_rules`) is reset between batches so a recurring error keeps being reported. A pySigma change there shows up in the tests.
- Detection findings come from `record_detection` (`core/athena/findings/kinds.py`), with one fingerprint per rule, subject and UTC day. Repeats inside the day add to `match_count` and to a `telemetry_events` list (capped at 100) instead of creating new findings. New and regressed findings queue `investigate.detection`, which attaches screened evidence and only then notifies. Suppressed detections are recorded but not queued. Rules in `test` status count hits without raising findings.
