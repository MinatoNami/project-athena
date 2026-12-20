# 0033 — NVD as a partial source, CISA ADP from CVE Services, and the alias sidecar

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item 2.2 and decision 6.7 · [Vulnerability-Lookup sidecar](../VULNERABILITY_LOOKUP.md)

---

## Context

Plan item 2.2 adds three intel sources. NVD now enriches only a prioritised subset of CVEs and its CPE ranges describe products, not packages, so it cannot stand beside OSV, GHSA or the distribution trackers. CISA's ADP data reaches CVE Services before the Vulnrichment repository. Vulnerability-Lookup supplies EUVD and GCVE aliases, but it is AGPL.

## Decision

- **NVD is partial.** `intel.poll.nvd` stores NVD's CPE ranges under the `cpe` ecosystem with `Authority.NVD_CPE`, which `is_partial` names. Correlation applies them only to a component whose CPE names the same vendor and product and whose own ecosystem has no range for that CVE, and `evaluate` drops them whenever a non-partial source covers the package. When NVD alone says a component is outside its ranges, the result carries an `unknown` conflict, so the pair stays undecided instead of counting as clean. A CVE NVD rejects loses only NVD's ranges.
- **CISA ADP comes from CVE Services.** `intel.enrich.cisa_adp` reads `https://cveawg.mitre.org/api/cve/<id>` for CVEs with open findings and takes the `CISA-ADP` container's SSVC, KEV listing, CWE and CVSS. It fills gaps only: it never replaces a stored score or CWE and never clears a KEV listing. `intel.enrich.vulnrichment` stays registered and delegates, so queued jobs still run.
- **Vulnerability-Lookup is an HTTP-only sidecar,** disabled until `ATHENA_VULNERABILITY_LOOKUP_URL` is set. Its aliases live in `vulnerability_alias` (migration 0051) with their source, apart from the advisory's own aliases, and never drive matching. It stays out of `deploy/compose.yaml` because no versioned, digest-pinnable image is published.

## Consequences

- Components with a CPE but no ecosystem advisory, such as vendor appliances and binaries Syft can only name by CPE, can now get findings, at `cpe_range` confidence (0.70).
- NVD backfill covers the last 120 days by default (`ATHENA_NVD_BACKFILL_DAYS`). Older CVEs reach Athena only when NVD next modifies them.
- An NVD-only finding that NVD later calls fixed becomes `uncomparable` rather than resolved, so an operator or a better source must settle it.
