# 0062 — Playbooks as CACAO v2.0 data, with Tracecat as an optional export

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item 4.3 and decision 6.7 · [ADR 0021](0021-approval-proposals-and-change-controls.md) · [ADR 0040](0040-cel-policy-language.md)

---

## Context

Phase 4 adds mitigating actions. Plan item 4.3 asks for response playbooks that are data, not code: CACAO v2.0 documents whose steps each map to a registered executor action or a human task, each tagged with a D3FEND countermeasure. The first two are a malicious-package playbook (assess, rotate exposed secrets, pin the clean version, hunt for `.pth` hooks) and a KEV-compromise playbook (assess, then contain). Decision 6.7 says Tracecat may be used, but only over its API.

A playbook must not become a second path to change. Every consequential action already goes through a change record, a deterministic dry run, a proposal and a human approval with a signed grant (ADRs 0011 and 0021). A playbook may only queue work on that path.

## Decision

### The format

Playbooks are CACAO Security Playbooks v2.0 (OASIS Committee Specification 01) JSON documents. The validator in `core/athena/playbooks/model.py` checks:

- **The playbook's required properties:** `type` is `playbook`, `spec_version` is `cacao-2.0`, and `id`, `name`, `created_by`, `created`, `modified`, `workflow_start` and `workflow` are present and well formed. Identifiers have the form `<type>--<uuid>`, and a step's prefix must match its type.
- **Step types:** Athena supports `start`, `end`, `action`, `if-condition` and `parallel`. It refuses `playbook-action`, `while-condition` and `switch-condition`, and any type outside the specification, by name.
- **The shape of the workflow:** exactly one start step and at least one end step. Every link names a step in the workflow, every step is reachable from the start, and there are no cycles. Parallel branches are disjoint and do not nest, and nothing enters a branch from outside.
- **Action steps:** each names an agent from `agent_definitions` and carries exactly one command.
  - A `manual` command is a **human task**. The command text is the instruction to the operator.
  - An `athena-executor` command is an **executor action**. The command is the action name, which must be in `EXECUTOR_ACTIONS` (`core/athena/playbooks/actions.py`). Those names are `noop`, `secret.rotate`, `package.pin`, `host.firewall_block` and `host.container_isolate`.
  - Any other command type is refused, including `bash`, `ssh`, `powershell` and `http-api`.
- **Athena's step extension:** every action step carries the extension `extension-definition--8f0d2c4e-5b7a-4e61-9c3d-2a6f1e9b7c40`, which the playbook must declare. It holds:
  - `d3fend`: a technique id from the vendored list.
  - For an executor step, `target`: `finding.asset`, `finding.component` or `finding.node`.
  - For an executor step, optional `parameters`: literals, or one of a fixed set of `${finding.…}` placeholders.
  - For a human task, optional `outputs`: the boolean facts the operator must record.

The D3FEND list (`core/athena/playbooks/d3fend.toml`) is a 21-technique subset of D3FEND 1.6.0. It was read from `d3fend.mitre.org` on 21 December 2026, and its attribution is in `NOTICE-d3fend.md`. The D3FEND ontology is MIT-licensed.

### Departures from CACAO, on purpose

- **Conditions are CEL, not STIX patterning.** An `if-condition` holds a CEL expression evaluated with the same `cel-expr-python` runtime that ADR 0040 chose. It runs over two inputs: `finding`, a fixed projection of the finding, and `steps`, each executed step's state, outcome and recorded output. A condition is compiled and type-checked when the playbook is imported. At run time, an evaluation error or a non-boolean result fails the run, so a missing output can never count as `false`.
- **Failure needs an explicit `on_failure`.** If a step fails and the playbook names no `on_failure` step, the run fails, even if the step has an `on_completion`. Athena never treats a failed or unobserved step as done.

### Storage (migration 0072)

- **`playbook_version`:** a trigger makes every row immutable. A version is keyed by playbook id and the sha256 of the canonical JSON, so importing the same document twice returns the stored version.
- **`playbook_run`:** one row for each run of one version against one finding.
- **`playbook_step_state`:** one row for each step visited in a run.

The API role may select and insert versions, and select, insert and update runs and step states. It has no delete privilege on any of them.

### The run engine

`core/athena/playbooks/engine.py` walks the workflow from the start step:

- **Control steps:** start, end and if-condition steps complete at once. Parallel steps fan out and join when every branch has reached its last step.
- **Executor steps:** the engine calls `propose_from_plan` and announces the result exactly as `POST /approvals/proposals` does, by recording the audit event and notifying approvers. The step is then `proposed`. Core never executes the action. Only the approval, signer and executor path can change anything, as before.
- **Blocked steps:** if core has no deterministic dry-run planner for the action yet, the step is `blocked` with that reason. That is the case today for the four Phase 4.2 actions. A step is also `blocked` when the finding lacks a value a placeholder needs, such as `fixed_version`. `POST /playbooks/runs/{id}/advance` retries blocked steps.
- **Settling executor steps:** `advance` also reads the state of each proposed step's change record.
  - `verified` counts as success.
  - `failed`, `rolled_back` or `cancelled` counts as failure.
  - A proposal that is withdrawn or stale while its record is still `proposed` counts as failure.
  - Anything else keeps the step waiting.
- **Human tasks:** a human task waits in `awaiting_operator` until an operator completes it with `success` or `failure`. On success the operator must record exactly the declared outputs, all booleans.
- **A failed run:** when a run fails, the engine withdraws the proposals of the run's still-proposed steps.

Every transition is audited: `PLAYBOOK_RUN_STARTED`, `PLAYBOOK_TASK_OPENED`, `PLAYBOOK_TASK_COMPLETED`, `PLAYBOOK_STEP_PROPOSED`, `PLAYBOOK_STEP_BLOCKED`, `PLAYBOOK_STEP_SETTLED`, `PLAYBOOK_RUN_COMPLETED` and `PLAYBOOK_RUN_FAILED`. Every `APPROVAL_PROPOSED` event that a run raises records the run and step as its origin.

### Routes

| Route | Role |
|---|---|
| `GET /playbooks`, `GET /playbooks/versions/{id}`, `GET /playbooks/runs`, `GET /playbooks/runs/{id}` | Any reader |
| `POST /playbooks/runs`, `POST /playbooks/runs/{id}/advance`, `POST /playbooks/runs/{id}/steps/{step}/complete`, `POST /playbooks/runs/{id}/export/tracecat` | Operator, with step-up |
| `POST /playbooks/import` | Admin, with step-up |

A run starts either from a stored version or from a playbook id. With a playbook id it uses the latest stored version, after storing the shipped document if that id is shipped.

### Tracecat

Tracecat is AGPL-licensed, so under decision 6.7 Athena never imports or links it.

- **Off by default.** `ATHENA_TRACECAT_WEBHOOK_URL`, or `ATHENA_TRACECAT_WEBHOOK_URL_FILE`, holds the full webhook URL that Tracecat shows for a workflow. Because that URL carries Tracecat's webhook secret, prefer the file. When neither is set, export answers 409.
- **The export.** It runs only on request, from `POST /playbooks/runs/{id}/export/tracecat`. It sends one JSON document with schema `athena.playbook_run.v1`: the run's identity and state, and each step's id, name, type, kind, action, D3FEND id, state, outcome and proposal id. It never sends operator notes, recorded outputs or finding detail.
- **The connection.** The client uses the notification transport (`athena/notify/transport.py`). It allows HTTPS only and follows no redirects, and the destination must resolve to a public address. Each export is audited as `PLAYBOOK_RUN_EXPORTED`, or as `PLAYBOOK_RUN_EXPORT_FAILED` in its own transaction.
- **What Tracecat cannot do.** It receives a record of the run. It cannot drive Athena, and nothing it returns is read.

## Consequences

- **What becomes data.** Response logic can be reviewed, versioned, hashed and imported without a release. An imported playbook can do no more than an operator could through `POST /approvals/proposals`, because every executor step becomes a proposal on the same path.
- **What a playbook cannot reach.** It can only name actions from a fixed catalogue in core, targets from a fixed set and placeholders from a fixed set. It cannot carry shell, SSH, HTTP or any other command type.
- **Until 4.2 lands.** The shipped playbooks reference actions that have no planner in core yet, so their executor steps are `blocked` until plan item 4.2 adds `secret.rotate`, `package.pin`, `host.firewall_block` and `host.container_isolate` planners to `core/athena/approvals/plans.py`. Human tasks and the rest of the flow work today.
- **Advancing is manual.** `advance` is called on request. Nothing yet calls it when a change record settles, so a worker hook is future work.
- **Updating D3FEND.** The D3FEND list is a pinned subset. A countermeasure outside it is refused until it is added and checked against the source.
