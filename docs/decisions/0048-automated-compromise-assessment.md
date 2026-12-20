# 0048 — Automated compromise assessment with a deterministic three-way outcome

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) items 3.1, 3.2, 5.1, 5.3 and section 5 invariants; [0044](0044-evidence-requests.md)

---

## Context

Patching or removing a package does not undo an exploitation that already happened. Plan item 3.2 asks for an assessment of every applicable known-exploited finding and every `MAL-` match. It covers the window since the earliest known exploitation, and its outcome is one of evidence found, no evidence or insufficient telemetry, never "clean". The human questions opened for `MAL-` hits stay as they are.

## Decision

- **Rule.** A finding qualifies when it is a vulnerability finding that is not `unmatched` or `false_positive`, and either its advisory is malicious (`MAL-`), or it is KEV-listed and applicable. Applicable means the state is `confirmed` or its investigation's verdict was `applicable`, so a resolved finding still gets assessed. `enqueue_automated_assessments` queues one `compromise.assess` job per finding and advisory revision (key `<finding>:<revision>`), audited as `COMPROMISE_AUTOMATED_QUEUED`. It runs where verdicts land (`_apply` in `workers/investigate.py`), after KEV ingest, in both correlation handlers and in the scheduler's compromise sweep.
- **Window.** The window starts at the earliest of KEV `dateAdded`, the CISA SSVC assessment timestamp when it says exploitation is `active`, and, for `MAL-`, the advisory's publication date and the component's first sighting on the asset (the earliest `finding.first_seen` or `asset_component.observed_at` for that asset and component). The source that set the start is recorded. The package's own publish time is not stored, so the advisory's publication date stands in for it. With no date at all the start is `unknown_start`, widened to the component's first sighting, and that is itself a gap.
- **Evidence.** The assessment files the allowlisted evidence queries for its case through `file_evidence_request`, as `system:compromise`, so the policy and the kill switch apply. A KEV case files running binaries, listening sockets, non-vendor units, authorized keys, recent binary changes and setuid binaries. A `MAL-` case files cron entries in place of setuid binaries. These requests do not count against the investigation's per-finding evidence budget, and their results re-queue the assessment instead of a model investigation. It also asks the indicator and event sources, and it records an inventory snapshot: installs, running state, active services, `.pth` files, unpackaged binaries and auth events. Vendor indicator values from the indicator source are matched exactly against evidence rows, host files and host binaries.
- **Outcome, computed in `decide`, never by a model.** A sighting from the indicator source, events from the event source, or an exact indicator match gives `evidence_found`. Otherwise any of the following gives `insufficient_telemetry`, with every gap named: no enrolled node; any query that is pending, denied, unavailable, incomplete or never filed; an indicator or event source that did not answer completely; an event source whose `covers_from` is later than the window start; or an unknown start. Only when none of these applies is the outcome `no_evidence`. Current-state queries cannot cover the past, so until the event store (5.1) and the indicator store (5.3) exist, every assessment is `insufficient_telemetry`.
- **Storage.** Each change of state appends an `Evidence` row of kind `compromise_automated` and is audited as `COMPROMISE_ASSESSMENT_EVALUATED`, with the previous outcome. An unchanged re-evaluation writes nothing. The first `evidence_found` emits an urgent `finding.compromise_evidence` notification. Halting or pausing blocks dispatch of the requests, not the evaluation, which reports them as pending.
- **Surface.** `compromise_assessment_of` gains an `automated` key. A KEV-only finding returns status `automated` with no questions. The finding page shows the outcome, the window and the gaps.

## Consequences

- No migration: assessments are `Evidence` rows, and jobs use the existing queue.
- Exploitation dates in CSAF `threats` (`exploit_status`) are not stored yet. Storing them would add one more window candidate.
- Compromise results count towards the five most recent evidence results that are shown to the model.
