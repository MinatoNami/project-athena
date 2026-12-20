# 0047 — OSV-Scanner call analysis on repository checkouts

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), items 0.10 and 3.1; [ADR 0043](0043-reachability-and-missing-telemetry-never-clear-a-finding.md)

---

## Context

`get_reachability` (3.1) reads `reachability` evidence written by `record_reachability`, but nothing produced that evidence. OSV-Scanner v2 can run call analysis over a source tree. Its Go analysis runs govulncheck against the OSV records it has just fetched; Rust analysis runs `cargo` build scripts from the repository, which is untrusted code.

OSV-Scanner needs a vulnerability source. Two options:

1. **Online:** query `api.osv.dev` with the package names and versions found in the checkout.
2. **Offline:** `--download-offline-databases` fetches whole per-ecosystem zips from `osv-vulnerabilities.storage.googleapis.com`, then matches locally.

Either way, Go call analysis loads the module graph with `go list`, which needs `proxy.golang.org` and `sum.golang.org`.

## Decision

1. `core/athena/scanners/osv.py` runs `ghcr.io/google/osv-scanner:v2.8.0`, pinned by digest, as `scan source --recursive --format=json --call-analysis=go --no-resolve`. The checkout is mounted read-only at `/scan`. The run uses the standard sandbox: all capabilities dropped, read-only root filesystem, uid 10001, Go caches on the `/tmp` tmpfs.
2. **Go only.** Rust call analysis runs repository build scripts, so it stays off. Other ecosystems get no call analysis from OSV-Scanner. Their results are not recorded, so they stay `unknown`.
3. **Online mode, with an explicit allowlist of exactly `api.osv.dev`, `proxy.golang.org` and `sum.golang.org` on port 443** (0.10). Offline mode would download hundreds of megabytes per ecosystem on every scan, or need a writable cache mount beside the read-only checkout, and Go analysis would still need the module proxy. `--no-resolve` keeps deps.dev and Maven Central out of the allowlist. `GOPROXY` has no `direct` fallback, `GOVCS=*:off` and `GOTOOLCHAIN=local`, so Go never clones from a VCS host or downloads a toolchain. A private module therefore fails to load, govulncheck fails, and the run is partial.
4. **Opt-in** (`ATHENA_REACHABILITY_SCANS_ENABLED=false` by default). Online mode sends the repository's dependency names and versions to Google's OSV API, and Go module paths to the Go module proxy. Gitleaks and Trivy send nothing, which is why they are on by default. An operator turns this scan on and adds the three hosts to `ATHENA_SANDBOX_EGRESS_ALLOW`. If the hosts are missing, the sandbox never starts and reachability stays unknown.
5. **Only a complete run counts.** Exit 0, exit 1 (vulnerabilities found) and exit 128 (no packages) are complete. Any other exit, a timeout, truncated output, JSON that does not parse, more than 5,000 results, or "Failed to run code analysis" on stderr is a failed or partial run. A failed or partial run records nothing, so reachability stays unknown and earlier evidence is left as it was.
6. **Evidence is attached after correlation.** On a first scan, findings do not exist until `correlate.asset` runs. The repository scan therefore queues `reachability.record` with the analysed results. That job correlates the asset itself (correlation is idempotent, and the finding unique constraint settles a race), then calls `record_reachability`. Only groups OSV-Scanner actually analysed are recorded, so an npm finding does not get an "unknown" row.

## Consequences

- Turning the scan on shares dependency inventory with `api.osv.dev` and `proxy.golang.org`. The ADR and the README say so.
- With the scan on, a repository scan runs correlation twice. The second run finds nothing to change.
- Evidence from a successful run is replaced only by the next successful run. Because not-reachable never lowers a band on its own (ADR 0043), leftover evidence can only keep a finding ranked higher.
- A repository's own `osv-scanner.toml` can ignore vulnerabilities. Ignored groups are left out of the report, so they read as unknown, never as not reachable.
- Not tested against a live Docker daemon or the real image: the tests fake the container boundary.
