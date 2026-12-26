# 0060: Grant delivery to nodes and the privileged node helper

**Status:** accepted, 21 December 2026. Plan items 4.1 and the node-helper rows of 4.2; decision 6.3.

## Context

Mitigating actions on a host (firewall block, stopping a service, isolating a container, pinning an OS package) need privilege. The node agent is deliberately unprivileged and has no generic exec path. Nodes pull work from core; only the signer holds the grant key; core must not be able to forge a host action.

## Decision

1. **Delivery through a task table.** The executor writes each host step to `node_grant_task` (migration 0070): the grant payload exactly as the signer signed it, the grant signature, the node, and an operation (`apply`, `verify` or `rollback`). Core's API may only read the row and fill in `dispatched_at`, `completed_at` and the result (column grants; a trigger makes the grant columns immutable and a completed result final). Core serves each row once, inside its usual node-task envelope signed with the node-task key, as capability `helper_grant`. A halt withholds `apply` rows; `verify` and `rollback` still flow.
2. **Results are signed by the node.** The agent signs `{task_id, node_id, op, grant_id, helper}` with its enrolment key. Core checks the signature before storing; the executor checks it again against `node.public_key` and checks the binding, so core can neither forge a grant (no grant key) nor a result (no node key).
3. **A separate helper.** `athena-helper` has its own systemd unit, a reduced capability set, and a local unix socket reachable by the agent's group. It verifies every grant itself: pinned grant public key and `key_id`, `target = node:<own id>`, a lifetime of at most 15 minutes, expiry, a persisted nonce cache, and revocations. It refuses to start if the pinned grant key equals the node-task key. Each action is one fixed verb with its inverse; binaries are resolved from a fixed table of absolute paths and run with fixed argv, no shell. Before applying it journals a snapshot; after applying it verifies; on failure it runs the inverse.
4. **Revocation list.** The agent fetches `GET /nodes/grant-revocations` immediately before each delivery and passes it with the request; the helper persists it. The list holds grants for that node that were revoked, or consumed or expired without an apply task. A failed fetch means no delivery.
5. **Executor actions.** `host.firewall_block`, `host.service_stop`, `host.container_isolate`, `host.package_pin` (planned identically in core and the executor from the byte-identical `helper_plans.py`), and `indicator.block` through `NodeHostActions`, which maps `host.firewall_block`/`host.firewall_unblock` onto the apply and rollback of the grant being applied.
6. **Isolation (decision 6.3).** `host.container_isolate` is capped at autonomy level 1 in `configure_autonomy`, so it always needs a grant an approver signs, and it ships with a tested rollback (reattach).

## Consequences

- A poll response can be lost after core records the delivery, so a delivery is a 60-second lease: an unfinished, unexpired task is offered again with the same task id. The agent keeps signed results until core accepts them and resends them for a repeated task, and the helper answers a repeated `apply` from its journal, so a change never runs twice.
- An agent that cannot reach the helper or fetch the revocation list submits nothing, so the lease offers the task again until it expires. Core does not complete a task on an `unavailable` result from an older agent either; it audits it as `NODE_GRANT_UNAVAILABLE`. If no real outcome arrives, the executor stops waiting after `ATHENA_NODE_RESULT_TIMEOUT_SECONDS`: an apply is followed by a rollback, and a rollback without an answer moves the change to `needs_human`.
- Core relays and can withhold work, but cannot change what runs. A compromised core could re-deliver a signed, unexpired grant it read from `approval_grant`; the helper's nonce cache, journal and the 15-minute expiry bound that to the action an approver already signed. The revocation list is relayed by core, so it protects against stale delivery, not against a compromised core.
- Result authenticity rests on the node's enrolment key, which core recorded at enrolment; re-enrolment is audited.
- The helper's unit allows `AF_INET` because package pins download packages, and keeps `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_FSETID`, `CAP_SETUID`, `CAP_SETGID` for package maintainer scripts. Operators who do not need pins can drop the action with `--helper-actions`.
- Verification checks rule presence, unit state, detached networks and the installed version. It does not yet probe that a blocked connection is refused.
- The release workflow does not yet build and sign `athena-helper`; the installer verifies it like the agent when a bundle exists.
