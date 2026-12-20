# 0044 — Live evidence through allowlisted evidence requests

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) items 3.1, 3.2, 3.4, 3.5 and section 5 invariants 3, 6 and 9

---

## Context

Plan item 3.1 lets the investigation model ask for live host evidence without making it a registry tool. The registry must stay read-only, the node agent must have no shell or generic exec, and every node capability must have fixed arguments.

## Decision

- **Only an id crosses the wire.** Core keeps `EVIDENCE_QUERIES` (`core/athena/nodes/evidence_queries.py`): ids, descriptions and platforms, never SQL. The node keeps its own id to SQL table (`node/internal/collect/evidence.go`) and runs `osqueryi --json <fixed sql>` through the fixed-argument runner, with a 30 second timeout, a 4 MiB output cap and a 500 row cap. It refuses an unknown id or any argument other than `query_id`. A test keeps the two id lists equal. Shell history and command lines are never queried.
- **The model files, policy decides.** A reply `{"evidence_request": {"query_id", "asset_id"}}` goes through `check_evidence_request` (rules `evidence_well_formed`, `evidence_allowed`, `evidence_asset_in_scope`, `evidence_budget`). Denied requests are stored and audited (`EVIDENCE_REQUEST_DENIED`, isolated) and never dispatched. Allowed requests are audited (`EVIDENCE_REQUEST_FILED`) and become one signed `run_evidence_query` node task (`EVIDENCE_REQUEST_DISPATCHED`).
- **Scope until the mandate lands.** `evidence_grant` in `core/athena/workers/investigate.py` computes the investigation's evidence ids and budget: the whole allowlist and two requests only when the asset has an enrolled, unrevoked node; nothing otherwise. A finding gets at most six non-denied requests over its life, which bounds re-investigation chains. The mandate (3.5) replaces this one function.
- **Results arrive later.** The result is stored as `Evidence` of kind `evidence_query_result`, screened as untrusted text (`EVIDENCE_REQUEST_COMPLETED`), and a re-investigation of the finding is enqueued. The next investigation receives completed results as quoted DATA and may cite them as `evidence:<query_id>`. New evidence changes the cache fingerprint and lets an already answered finding be asked again.
- **Unobserved is not clean.** No node, no osquery, a failed or expired task, malformed output or an output over the cap all complete as `unavailable`. A row-capped result is `incomplete`. Neither is ever reported as "nothing found".
- **The kill switch holds requests.** While halted or paused, an allowed request stays `queued`. Core also withholds already-issued evidence tasks from node polls while halted. The `evidence.sweep` job dispatches queued requests after resume, re-queues tasks that expired undelivered, and completes delivered tasks that never reported as unavailable.

## Consequences

- Velociraptor artifacts are not covered yet; they would be a second capability with the same id-only shape.
- Nodes enrolled before this change list their capabilities without `run_evidence_query`. Core still dispatches to them; an agent without the collector answers "not implemented", which is stored as unavailable.
