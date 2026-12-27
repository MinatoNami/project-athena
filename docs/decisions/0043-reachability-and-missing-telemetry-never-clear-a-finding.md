# 0043 — Reachability and missing telemetry never clear a finding

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item 3.1 and invariant 9

---

## Context

Item 3.1 adds four read-only investigation tools: `get_reachability`, `lookup_attack_technique`, `lookup_indicator` and `query_events`. Each can return an answer that looks favourable but is not evidence of safety:

- OSV-Scanner call analysis (`experimentalAnalysis.called = false`) is static. It misses reflection, dynamic dispatch, plugins and entry points outside the scanned tree.
- Before this change, a `reachable_in_code` value of `no` or `unlikely` could on its own justify a `not_applicable` verdict, and its 0.05 or 0.30 weight could drop a finding several bands.
- The indicator store (5.3) and event store (5.1) do not exist yet, so there is nothing to look in.
- The ATT&CK catalogue arrives with 5.3; until then only a small vendored subset exists.

## Decision

1. **Potentially reachable counts as reachable.** One reachable analysis outweighs any number that say otherwise. A group with no analysis, or a partly analysed one, is `unknown`, never `not_reachable`.
2. **A reachable answer is a system fact**: it is established as `reachable_in_code = likely`. A not-reachable answer is shown to the model but is not established.
3. **Reachability never suppresses on its own.** `reachable_in_code` is no longer a dismissing signal, so a `not_applicable` verdict resting only on it becomes `uncertain`. Scoring computes the band as if reachability were unknown whenever the answer is negative. The lower weight still ranks the finding lower within that band, and the risk explanation says so.
4. **Missing telemetry is unknown, never clean.** `IndicatorSource` and `EventSource` default to answers with `source: "none"` and a reason. The system-owned signals `indicator_match` and `exploitation_events` are `found` or `not_found` only when a real source returns a complete answer. Otherwise they are `unknown`. Only `found` changes the score, by flooring the band at high.
5. **ATT&CK sits behind `AttackCatalogue`.** The vendored source is a pinned ATT&CK v20.1 subset carrying MITRE's copyright and licence notice. The CWE-to-technique table is hand-curated by Athena and documented as such, not presented as MITRE data. An unmapped weakness answers `no mapping`.

## Consequences

- Some findings that a model would previously have dismissed on reachability alone now stay `uncertain` for a person to decide.
- Phase 5 replaces the default sources with `use_indicator_source`, `use_event_source` and `use_attack_catalogue` without changing the tools or the policy. The tool arguments use only the existing scoped names (`asset_id`, `component_id`, `vulnerability_id`).
- Investigation fingerprints now include the reachability and telemetry answers. Existing cached verdicts miss once, and a new analysis forces a fresh investigation.
