# 0053 — Indicator confidence, expiry and the MISP client-only stance

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item 5.3 and decisions 6.1 and 6.7 · [0001](0001-prd-scope-amendment.md)

---

## Context

Item 5.3 brings indicators of compromise (addresses, domains, URLs, file hashes, email addresses and command lines) into Athena from MISP, OpenCTI and CISA STIX 2.1 files. Detection (5.2) and telemetry (5.1) match observed events against them, and a match can raise a finding.

`SOURCE_AUTHORITY` (`core/athena/intel/authority.py`) ranks who may say a version range is affected. It does not fit indicators. An indicator is not more or less authoritative by source class. It is a claim with a confidence that goes stale. A C2 address from last month is weak evidence today, while a malware hash stays meaningful for a long time.

Decision 6.7 says MISP is AGPL software that Athena may only talk to as a client of the user's own instance.

## Decision

1. **Indicators have their own model** (`core/athena/intel/indicators.py`, tables `indicator` and `indicator_match`, migration 0082). Each indicator records its source, source reference, type, normalised value, confidence, validity window, when the source last asserted it, ATT&CK ids and labels.
2. **Confidence.** The stored confidence is the feed's own value clamped to 0 to 100, or a per-source default when the feed gives none (MISP 50, OpenCTI 60, CISA 80, otherwise 40). MISP has no native confidence, so the `estimative-language` and `admiralty-scale` taxonomies map to values. At match time the confidence decays by half per type half-life, counted from when the source last asserted the indicator. The half-life is 14 days for IP addresses, 30 days for URLs, 60 for domains, 90 for email addresses, 180 for command lines and 365 for hashes. The decayed value is stored on the match. Callers may pass a minimum.
3. **Expiry.** `valid_until` comes from the feed, or else from a per-type TTL counted from the later of `valid_from` and the last assertion. The TTL is 30 days for IP addresses and URLs, 90 for domains, 180 for email addresses and command lines, and 365 for hashes. Expired and not-yet-valid indicators do not match events observed outside their window. Matches made while an indicator was valid stand.
4. **Nothing is deleted silently.** Withdrawal is a state. The publisher may revoke an indicator, delete it in MISP, clear its IDS flag or put it on a warninglist. A value may drop out of its record, or its pattern may become unsupported. Each of these sets `revoked_at` and a reason. The worker role holds no DELETE on either table.
5. **Withdrawal retracts matches.** Withdrawing an indicator retracts its live matches. A finding that a match raised, as opposed to one a match only corroborates, becomes `unmatched` once no live raising match remains. This mirrors advisory withdrawal (`core/tests/test_source_withdrawal.py`). If the indicator is later reinstated and the same evidence matches again, the finding reopens. Withdrawal, reinstatement, unmatching and reopening are all audited.
6. **STIX patterns.** A small deterministic parser accepts only equality comparisons joined by OR, on `ipv4-addr`, `ipv6-addr`, `domain-name`, `url`, `email-addr`, `file:hashes` (MD5, SHA-1, SHA-256) and `process:command_line`. It rejects anything else with a counted reason: AND, qualifiers, other operators, grouping, other paths, network ranges wider than one address, malformed values, and oversized patterns. Matching only part of a conjunctive pattern would claim more than the publisher meant.
7. **MISP is a client of the user's own instance only.** It needs a configured https base URL and an API key from a secret file. There is no public default, and a MISP older than 2.5.52 is refused. No MISP code is imported or linked. OpenCTI follows the same rules over its GraphQL API. CISA bundles are read only from a configured import directory.
8. **ATT&CK v20 and D3FEND 1.6.0 data are curated, pinned subsets** under `core/athena/intel/data/`. They cover the techniques Phase 5 uses, plus related breadth, with deprecated and revoked markers. Each file records its upstream version and source URL. Its sha256 is pinned in code and checked at load. A mismatch refuses to load. A full upstream refresh replaces the files and the pins together.

## Consequences

- Detection and telemetry call `match_indicators(session, observables)` and may link a finding with `raised_finding=True` or `attach_finding`.
- The MISP poll advances its cursor only after it drains every page, because restSearch ordering is not guaranteed. A backlog larger than `ATHENA_MISP_ATTRIBUTES_PER_POLL` re-reads from the same cursor until a poll drains it. OpenCTI pages in `updated_at` order, so its cursor always advances.
- Decay and TTL constants are code, not settings, until there is evidence they need tuning per deployment.
- The curated catalogues will lag upstream until someone runs a full refresh.
