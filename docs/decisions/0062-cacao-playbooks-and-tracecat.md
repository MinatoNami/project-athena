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
  - An `athena-executor` command is an **executor action**. The command is the action name, which must be in `EXECUTOR_ACTIONS` (`core/athena/playbooks/actions.py`). Those names are `noop`, `secret.validate`, `credential.revoke`, `secret.rotate`, `package.pin`, `indicator.block` and `host.container_isolate`. A test checks that each one has a planner in `core/athena/approvals/plans.py`, apart from those listed in `AWAITING_PLANNER`. Today that is only `host.container_isolate`, which waits on decision 6.3.
  - Any other command type is refused, including `bash`, `ssh`, `powershell` and `http-api`.
- **Athena's step extension:** every action step carries the extension `extension-definition--8f0d2c4e-5b7a-4e61-9c3d-2a6f1e9b7c40`, which the playbook must declare. It holds:
  - `d3fend`: a technique id from the vendored list.
  - For an executor step, `target`: `finding`, `finding.asset`, `finding.component` or `finding.node`.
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
- **Blocked steps:** a step is `blocked`, with the reason recorded, in any of these cases:
  - The action has no planner (`host.container_isolate`).
  - The finding lacks the target or a placeholder value.
  - The planner refused the parameters.

  `POST /playbooks/runs/{id}/advance` retries blocked steps.
- **Operator-supplied parameters:** a connector or host action needs facts that a playbook cannot know in advance, such as the provider, the credential name, who confirmed with the owner, or the indicator to block. An operator supplies them with `POST /playbooks/runs/{id}/steps/{step}/parameters`. The parameters the playbook fixes cannot be overridden. The planner still validates everything, and the result is only a proposal.
- **Workspace actions:** `package.pin` is proposed from a patch workspace (ADR 0061), never by the engine. Its step stays `blocked` until a proposal from a patch workspace exists for the same finding and action, was created after the run started, and is linked to no other step. The engine then links that proposal (`PLAYBOOK_STEP_LINKED`). A unique index (migration 0075) lets only one step hold a proposal, so of two runs advanced at once one links it and the other stays `blocked`.
- **Settling executor steps:** `advance` also reads the state of each proposed step's change record.
  - `verified` counts as success.
  - `failed`, `rolled_back`, `cancelled` or `needs_human` counts as failure.
  - A proposal that is withdrawn or stale while its record is still `proposed` counts as failure.
  - Anything else keeps the step waiting.
- **Human tasks:** a human task waits in `awaiting_operator` until an operator completes it with `success` or `failure`. On success the operator must record exactly the declared outputs, all booleans.
- **A failed run:** when a run fails, the engine withdraws the proposals of the run's still-proposed steps.
- **Automatic advance:** the scheduler calls `engine.sweep` every minute, in `_sweep_playbooks` (`core/athena/workers/scheduler.py`). It does so as `system:playbooks`, under its own role. The worker role is not granted `change_record`, so this runs in the scheduler.
  - **What it finds:** active runs with a proposed step whose change record has settled, or whose proposal was withdrawn or marked stale. It also finds runs with a blocked workspace step that a patch-workspace proposal can now fill.
  - **What it does:** it settles those steps, walks on through control steps and human tasks, links workspace proposals, and fails the run where the playbook says to.
  - **What it never does:** create a change record. An executor step it reaches is left `ready`, audited as `PLAYBOOK_STEP_READY`, until an operator's `advance` proposes it under that operator's identity.
  - **Idempotent:** each settled step moves once under a row lock on the run, so a second sweep finds nothing. Each run gets its own savepoint, so one failing run does not stop the others.
  - **Grants (migration 0074):** the scheduler may select playbook versions, select and update runs, and select, insert and update step states. It may also select change records and proposals, and update `approval_proposal.state` only, so that it can withdraw a failed run's open proposals. The proposal guard trigger allows only the move from `ready` to a final state.

Every transition is audited: `PLAYBOOK_RUN_STARTED`, `PLAYBOOK_TASK_OPENED`, `PLAYBOOK_TASK_COMPLETED`, `PLAYBOOK_STEP_PROPOSED`, `PLAYBOOK_STEP_BLOCKED`, `PLAYBOOK_STEP_READY`, `PLAYBOOK_STEP_LINKED`, `PLAYBOOK_STEP_PARAMETERS` (parameter names only), `PLAYBOOK_STEP_SETTLED`, `PLAYBOOK_RUN_COMPLETED` and `PLAYBOOK_RUN_FAILED`. Every `APPROVAL_PROPOSED` event that a run raises records the run and step as its origin.

### Routes

| Route | Role |
|---|---|
| `GET /playbooks`, `GET /playbooks/versions/{id}`, `GET /playbooks/runs`, `GET /playbooks/runs/{id}` | Any reader |
| `POST /playbooks/runs`, `POST /playbooks/runs/{id}/advance`, `POST /playbooks/runs/{id}/steps/{step}/complete`, `POST /playbooks/runs/{id}/steps/{step}/parameters`, `POST /playbooks/runs/{id}/export/tracecat` | Operator, with step-up |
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
- **The shipped actions.** With plan item 4.2's planners, the shipped playbooks propose real changes:
  - `secret.rotate`, once an operator supplies the connector parameters.
  - `indicator.block`, the firewall containment, which replaces the host verb `host.firewall_block` that the playbooks first named. It needs a finding with a node and an operator-supplied indicator.
  - `package.pin`, through its patch workspace.

  `host.container_isolate` stays blocked until decision 6.3 is settled and a planner exists.
- **Advancing.** Settled changes advance runs on their own. Proposing the next change still takes an operator, by design.
- **Updating D3FEND.** The D3FEND list is a pinned subset. A countermeasure outside it is refused until it is added and checked against the source.
