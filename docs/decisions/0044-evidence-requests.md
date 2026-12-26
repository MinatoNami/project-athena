# 0044 — Live evidence through allowlisted evidence requests

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) items 3.1, 3.2, 3.4, 3.5 and section 5 invariants 3, 6 and 9

---

## Context

Plan item 3.1 lets the investigation model ask for live host evidence without making it a registry tool. The registry must stay read-only, the node agent must have no shell or generic exec, and every node capability must have fixed arguments.

## Decision

- **Only an id crosses the wire.** Core keeps `EVIDENCE_QUERIES` (`core/athena/nodes/evidence_queries.py`): ids, descriptions and platforms, never SQL. The node keeps its own id to SQL table (`node/internal/collect/evidence.go`) and runs `osqueryi --json <fixed sql>` through the fixed-argument runner, with a 30 second timeout, a 4 MiB output cap and a 500 row cap. It refuses an unknown id or any argument other than `query_id`. A test keeps the two id lists equal. Shell history and command lines are never queried.
- **The model files, policy decides.** A reply `{"evidence_request": {"query_id", "asset_id"}}` goes through `check_evidence_request` (rules `evidence_well_formed`, `evidence_allowed`, `evidence_asset_in_scope`, `evidence_budget`). Denied requests are stored and audited (`EVIDENCE_REQUEST_DENIED`, isolated) and never dispatched. Allowed requests are audited (`EVIDENCE_REQUEST_FILED`) and become one signed `run_evidence_query` node task (`EVIDENCE_REQUEST_DISPATCHED`).
- **Requests are stored when the loop ends.** Policy decides on each request during the model loop and denials are audited at once, but rows, `EVIDENCE_REQUEST_FILED` and the dispatch are written after the last model call. The investigation therefore never holds the audit lock while it waits for a model, and a node cannot answer before the investigation that asked has finished.
- **Scope until the mandate lands.** `evidence_grant` in `core/athena/workers/investigate.py` computes the investigation's evidence ids and budget: the whole allowlist and two requests only when the asset has an enrolled, unrevoked node; nothing otherwise. A finding gets at most six non-denied requests over its life, which bounds re-investigation chains. The mandate (3.5) replaces this one function.
- **Results arrive later.** The result is stored as `Evidence` of kind `evidence_query_result`, screened as untrusted text (`EVIDENCE_REQUEST_COMPLETED`), and a re-investigation of the finding is enqueued. The next investigation receives completed results as quoted DATA and may cite them as `evidence:<query_id>`. New evidence changes the cache fingerprint and lets an already answered finding be asked again.
- **Every selected result gets a share of the prompt.** The result that triggered the investigation comes first, then the newest, five at most. They share the 6,000-character quote: small results are quoted whole and larger ones are cut by rows, marked `incomplete` with the number of rows shown. A large result therefore cannot push another one out.
- **Freshness is what the model was given.** Each investigation stores the ids of the evidence represented in its prompt (`investigation.consumed_evidence_ids`, migration 0065). A follow-up runs unless the finding's current investigation consumed that evidence, so a result that lands while the model is thinking, or that did not fit, is not lost. If an older overlapping investigation applies its verdict first, the follow-up is asked once more and normally applies its stored answer from the cache. Records without ids count as not having consumed the result, so the follow-up asks the model again. The cache fingerprint includes which results were shown, so an answer given without a result is not reused for it. A follow-up is queued only when a request completes, so this cannot loop.
- **Unobserved is not clean.** No node, no osquery, a failed or expired task, malformed output or an output over the cap all complete as `unavailable`. A result is `incomplete` when the node or core cut anything from it: rows over the cap, a shortened cell or column name, or dropped columns. Neither is ever reported as "nothing found".
- **Absence needs a source that can show it.** A `not_applicable` verdict that rests on something being absent must cite a source listed for that signal in `ABSENCE_SOURCES` (`core/athena/investigation/verdict.py`), and no citation for it may be incomplete. A result that was cut to fit the prompt counts as incomplete for that investigation, because the model did not see all of it. Advisory text, telemetry lookups and unrelated evidence queries cannot establish absence on the host. Positive observations from partial results remain usable.
- **The kill switch holds requests.** While halted or paused, an allowed request stays `queued`. Core also withholds already-issued evidence tasks from node polls while halted. The `evidence.sweep` job skips requests of held findings when it picks its page, so they cannot starve others, dispatches queued requests after resume, re-queues tasks that expired undelivered, and completes delivered tasks that never reported as unavailable.

## Consequences

- Velociraptor artifacts are not covered yet; they would be a second capability with the same id-only shape.
- Nodes enrolled before this change list their capabilities without `run_evidence_query`. Core still dispatches to them; an agent without the collector answers "not implemented", which is stored as unavailable.
