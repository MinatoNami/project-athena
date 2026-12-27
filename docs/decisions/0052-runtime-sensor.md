# 0052 — Runtime sensor: Tetragon by default, Falco accepted

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), decision 6.5 and workstreams 5.1 and 5.5 · [0051](0051-event-store.md)

---

## Context

Workstream 5.1 needs host runtime evidence (process execution, file access, network connections) so an investigation can answer whether a compromised package actually ran and what it reached. Workstream 5.5 later needs runtime enforcement, but only as a granted, approved, audited executor action (decision 6.1).

Decision 6.5 weighed Tetragon 1.8, which observes and can enforce through TracingPolicies, against Falco 0.45, which detects only. Many operators already run one of them, and network sensors (Suricata, Zeek) and osquery cover what a host sensor does not.

## Decision

1. **Tetragon is the default runtime sensor.** One component serves observation now and enforcement in 5.5. Athena normalises its JSON export: `process_exec` and `process_exit` to OCSF Process Activity, and `process_kprobe` to File System Activity, Network Activity or Process Activity by hooked function, with the policy name and arguments kept in `unmapped`.
2. **Falco alerts are accepted** from operators who already run Falco. They map to OCSF Detection Finding, with severity from the Falco priority and ATT&CK technique ids taken from tags.
3. **Suricata EVE (alert, dns, http, flow), Zeek JSON (conn, dns, http, ssl, notice) and osquery results (differential and snapshot) are accepted** alongside, normalised to the matching OCSF classes.
4. **Sensors push through their enrolled node.** `POST /api/v1/telemetry/node/batches` uses the node agent's signed, nonce-checked request, and each node writes only to its own `node.<node id>.<format>` source, bound to its asset. Operators can also upload batches with the operator role. Athena never pulls from, installs or configures a sensor in this workstream.
5. **No enforcement here.** Generating and applying TracingPolicies is 5.5's job, as an executor action under a grant.

## Consequences

- Tetragon's export format is the reference shape for fixtures and tests; Falco, Suricata, Zeek and osquery each have their own normaliser and fixtures.
- Forwarding sensor output from the host needs a node-agent change (a collector that reads the sensor's export and posts batches). The core route is ready; the Go forwarder is not part of 5.1.
- osquery query names are chosen by the operator, so the OCSF Discovery class is inferred from the query name and falls back to Live Evidence Info when it is unclear.

## Alternatives

- **Falco as the default.** Rejected: detection only, so 5.5 would need a second runtime component.
- **Accept only Tetragon.** Rejected: operators who already run Falco would get nothing, and decision 6.5 says to accept Falco events.
- **Pull from sensor APIs.** Rejected for now: it needs credentials and network paths to each sensor; push through the enrolled node reuses existing trust.
