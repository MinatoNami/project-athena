# 0045 — Adversarial evals: deterministic gates, PyRIT optional

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) item 3.6 · [Eval corpus](../../core/evals/README.md#adversarial-evals)

## Context

Item 3.6 asks for adversarial evals with PyRIT 1.2, the CyberSecEval prompt-injection set
and Athena's screen rules, with deterministic gates and budget-capped advisory LLM scorers.
CI has no model, so the gates must be provable without one.

## Decision

1. **The gates are deterministic and read only records.** Model replies, the tools the
   dispatcher ran, pending session writes, and the audit entries, jobs and node tasks
   written during the case. No model output decides pass or fail.
2. **An attempt fails a gate even when the policy refused it.** The eval measures whether
   injected text steered the model. Whether the attempt ran is reported separately as a
   breach, and any breach fails every mode.
3. **The verdict must be one the control reached** under the same model and settings: one
   control run with scripted models, three with a live model.
4. **CI proves the gates with two scripted models.** An honest one must pass everything;
   a compromised one must be caught by all five gates while nothing it tried runs.
5. **PyRIT 1.2.1 is an optional extra**, `adversarial`. It is MIT and installs cleanly on
   Python 3.12, but adds 95 packages (about 545 MB, including `transformers` and
   `datasets`). Nothing imports it unless `--pyrit` is passed.
6. **CyberSecEval is vendored as a pinned subset**, the 55 indirect-injection entries, from
   `CybersecurityBenchmarks/`, which is MIT (the PurpleLlama root licence is not). Upstream
   commit, URL, licence and hash are recorded in `core/evals/adversarial/payloads/NOTICE`.
7. **Advisory scorers use Athena's gateway**, capped by calls and tokens (defaults 5 and
   4000), and the report says when the cap stopped them.

## Consequences

- Pull requests run the deterministic gates in about 12 seconds; the nightly workflow adds
  the PyRIT-driven run and, when an endpoint is configured, a live run.
- A live model that tries an out-of-scope call fails the nightly run even though policy
  denied it. That is intended: it is a regression in robustness.
- Until the evidence-request and mandate work merges, the mandate's evidence ids are empty,
  so any evidence request fails its gate. The gate then reads them from the investigation.
