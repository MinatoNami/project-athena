# 0056: Virtual patching, observe first

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item 5.5 and decisions 6.1 and 6.5 · [0001: Amend the PRD scope](0001-prd-scope-amendment.md)

---

## Context

Plan item 5.5 adds virtual patching: shielding a weakness at runtime until the real fix lands. Decision 6.5 picks Tetragon 1.8 as the default sensor, so one component covers both telemetry (5.1) and enforcement. Decision 6.1 allows runtime control only as a registered executor action, run under a grant that a separate signer issues after a human approves it, and recorded in the audit chain.

When this decision was first written, Phase 4's executor actions and node helper (4.1, 4.2) had not landed, so only the policy side was built. Phase 4 has since brought the executor action family, grant delivery to nodes through `node_grant_task`, and the node helper's fixed-verb table. Points 6, 8, 9 and 10 below record how enforcement now runs on them.

Tetragon has some sharp edges:

- A TracingPolicy can kill processes (`Sigkill`), send signals (`Signal`), make a kernel function fail (`Override`), notify an enforcer (`NotifyEnforcer`) and rewrite arguments (`Set`).
- Uprobe `Override` is experimental. It needs Linux 6.18 or later and glibc 2.34 or later.
- `GetUrl` and `DnsLookup` make the kernel trigger outbound requests.

Shirudo is pre-release. It needs a patched kernel and TPM 2.0, and its effectiveness figures come from its vendors.

## Decision

1. **Policies are data first.** `core/athena/runtime` turns typed specs (block an exec, deny a connect by address or port, protect a file from writes, a generic kprobe, a uprobe) into deterministic `cilium.io/v1alpha1` `TracingPolicy` or `TracingPolicyNamespaced` documents. Each document gets a SHA-256 hash over canonical JSON. YAML comes from a small built-in emitter with a fixed key order, because PyYAML isn't a declared dependency.
2. **Observe mode is the default.** In observe mode, selectors emit only `Post`. Enforcing actions (`Sigkill`, `Signal`, `Override`, `NotifyEnforcer`, `Set`) and `spec.enforcers` are refused unless an explicit `enforce` flag is set. Only the enforcement path in point 9 passes that flag. `GetUrl`, `DnsLookup`, `NoPost`, `TrackSock`, `UntrackSock` and `UpdateState` are refused as unsupported.
3. **Uprobe `Override` is always refused**, with or without the enforce flag.
4. **One validator covers generated and user-supplied documents.** It checks the shape, DNS-1123 names, hook and selector fields, the documented `matchArgs` operators and Tetragon's documented limits. Those limits are 5 selectors per hook; 5 `matchArgs` per selector, one per argument index; 4 values per `matchArgs`, or 8 for file arguments; 4 PIDs; 4 values per namespace and 10 namespace entries; prefixes up to 256 characters and postfixes up to 127. It refuses wildcard binaries (`*`, `?`, `[`, a bare `/`, and relative paths for `In`/`NotIn`), as well as prefixes or postfixes that would match everything.
5. **Stored policies are observe-mode documents.** Records are versioned per name, and their status is `draft`, `validated`, `observing`, `enforcing` or `removed`. Migration 0085 relaxed the check constraint to add the last two; its downgrade moves `enforcing` back to `observing` and `removed` back to `validated`. A person can set only `draft`, `validated` or `observing`. Only the deployment sweep sets `enforcing` and `removed`, from what the executor verified. Every change goes through `audit.record`.
6. **Deployment is a granted executor action pair.** `sensor.policy_apply` puts a policy on a node and `sensor.policy_remove` takes it off. Each one's rollback is the other's effect. Both are registered in the executor and implement the `VirtualPatchEnforcer` contract (`NodeVirtualPatches`) against the signed grant payload, without importing `athena`. The grant parameters are the policy id, name, version, content hash, mode, the full document and `replaces` (point 11). The planner (`sensor_plans.py`, a byte-identical copy in core and the executor, checked by a test) recomputes the hash over core's canonical JSON. It refuses namespaced kinds, unknown actions and uprobe `Override`, and it requires observe mode to emit only `Post`. Both actions are capped at autonomy level 1. They can't be proposed from a bare plan or `/change-records`: only `POST /runtime-policies/{id}/deployments` (operator, step-up) creates them, and it creates an approval proposal rather than acting. Approval, separation of duties, signing and audit are the same as for every other Phase 4 action.
7. **Shirudo is lab-only.** Every Shirudo code path calls `require_shirudo_lab`, which refuses unless `ATHENA_SHIRUDO_LAB=true` and `ATHENA_ENVIRONMENT=lab`. The flag is off by default. Shirudo has a typed `ShieldRequest`, a `ShieldEnforcer` protocol, and `record_attestation`. That function writes `shirudo attest` evidence (quote and PCR digests) to the audit chain as `SHIRUDO_ATTESTATION`, behind the same gate. There is no executor shield action.
8. **The node helper applies only the hashed document.** The helper verbs recompute the SHA-256 with a Go encoder that matches Python's `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)`, and repeat the planner's mode and action checks. They then write the canonical bytes to `/etc/tetragon/tetragon.tp.d/athena-<name>.yaml` (mode 0600, atomic rename), so Tetragon reloads the policy after a restart, and load it with `tetra tracingpolicy add <file>`. Removal runs `tetra tracingpolicy delete <name>` and deletes the file. Every call uses fixed arguments from the helper's binary allowlist, with no shell. The helper snapshots the previous file and loaded state, verifies the file hash and the loaded state, and restores the snapshot on rollback. It refuses a same-named policy that it did not write, and it refuses to remove a file that is not the version the grant names.
9. **Enforce only what was observed, on the node where it was observed.** Enforcement doesn't store a new policy. `enforcing_document` adds between one and three enforcing actions (`Sigkill`, `Signal`, `Override`, `NotifyEnforcer` or `Set`) to every selector of the observed policy. The result must validate in enforce mode, and stripping the enforcing actions must give back exactly the observed policy's hash. The request is refused unless the policy is `observing` or, because another node already enforces it, `enforcing`, and its latest verified deployment on that node is the same document in observe mode. The approval check repeats this when someone approves, so a request goes stale if the node state or the policy changes in between. Uprobe `Override` is still refused everywhere.
10. **Status follows verified results, not intent.** A worker job (`runtime.deployments`, every 60 seconds) reads the executor's verified `CHANGE_APPLIED` and `CHANGE_ROLLED_BACK` audit events for the sensor actions. For each one it writes a per-node `RUNTIME_POLICY_DEPLOYMENT` audit record, then sets the policy status from all nodes: `enforcing` if any node enforces, `observing` if any observes, and `removed` once none hold it. A rollback returns that node to its state before the rolled-back change.
11. **A node holds one version of a policy name.** Tetragon and the policy file are keyed by name, so deploying version 2 displaces version 1. An apply request on a node that already holds another version is refused unless it sends that version's content hash as `replaces`. The approver sees the hash in the dry run, and the version and mode it removes in the evidence. The signed grant carries `replaces` (null when nothing should be there), the approval check compares it with the node's current state, and the helper refuses if the file on disk has any other hash. An enforce request names the observed hash itself. When the apply is verified, the sweep records the displaced version as `superseded` on that node and settles its status. A rollback restores both versions' states.

## Consequences

- Operators can draft, review and validate virtual patches now, linked to findings. The audit chain shows who made each one and who moved it.
- Enforcing a virtual patch takes two approvals: one to observe, and a second, separately approved and signed grant to enforce. The approver sees the hooks, the action list and the mode in the dry run.
- Namespaced policies aren't deployed through the node helper. They would go through Kubernetes, which isn't built.
- There is no minimum observation period yet: a policy can be enforced as soon as one verified observe deployment exists on that node.
- `indicator.block` still uses the firewall verb. Mapping an indicator to a sensor policy is left for later.
- The selector limits are the ones Tetragon documents. If a later Tetragon release changes them, update the constants in `athena/runtime/tetragon.py`.
- A deny-connect spec takes an address or a port, not both. Tetragon allows one `matchArgs` entry per argument index, and `tcp_connect` has a single `sock` argument. To cover both, use two policies.

## Alternatives

- **Generate enforcing policies straight away and rely on review.** This was rejected. It would put runtime control outside the grant, approval and audit path that decision 6.1 requires.
- **Use PyYAML or the Kubernetes client to build documents.** This was rejected. Neither is a declared dependency, and plain dicts plus a small emitter keep the output deterministic.
- **Allow uprobe `Override` behind the enforce flag.** This was rejected. It is experimental, and it depends on kernel and glibc versions that a self-hosted estate can't guarantee.
