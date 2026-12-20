# 0056: Virtual patching, observe first

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item 5.5 and decisions 6.1 and 6.5 · [0001: Amend the PRD scope](0001-prd-scope-amendment.md)

---

## Context

Plan item 5.5 adds virtual patching: shielding a weakness at runtime until the real fix lands. Decision 6.5 picks Tetragon 1.8 as the default sensor, so one component covers both telemetry (5.1) and enforcement. Decision 6.1 allows runtime control only as a registered executor action, run under a grant that a separate signer issues after a human approves it, and recorded in the audit chain.

Phase 4's executor actions and node helper (4.1, 4.2) have not landed yet. Enforcement can't be built until they do, but the policy side can be.

Tetragon has some sharp edges:

- A TracingPolicy can kill processes (`Sigkill`), send signals (`Signal`), make a kernel function fail (`Override`), notify an enforcer (`NotifyEnforcer`) and rewrite arguments (`Set`).
- Uprobe `Override` is experimental. It needs Linux 6.18 or later and glibc 2.34 or later.
- `GetUrl` and `DnsLookup` make the kernel trigger outbound requests.

Shirudo is pre-release. It needs a patched kernel and TPM 2.0, and its effectiveness figures come from its vendors.

## Decision

1. **Policies are data first.** `core/athena/runtime` turns typed specs (block an exec, deny a connect by address or port, protect a file from writes, a generic kprobe, a uprobe) into deterministic `cilium.io/v1alpha1` `TracingPolicy` or `TracingPolicyNamespaced` documents. Each document gets a SHA-256 hash over canonical JSON. YAML comes from a small built-in emitter with a fixed key order, because PyYAML isn't a declared dependency.
2. **Observe mode is the only mode in use.** In observe mode, selectors emit only `Post`. Enforcing actions (`Sigkill`, `Signal`, `Override`, `NotifyEnforcer`, `Set`) and `spec.enforcers` are refused unless an explicit `enforce` flag is set. Nothing passes that flag yet: no route, store path or request builder does. `GetUrl`, `DnsLookup`, `NoPost`, `TrackSock`, `UntrackSock` and `UpdateState` are refused as unsupported.
3. **Uprobe `Override` is always refused**, with or without the enforce flag.
4. **One validator covers generated and user-supplied documents.** It checks the shape, DNS-1123 names, hook and selector fields, the documented `matchArgs` operators and Tetragon's documented limits. Those limits are 5 selectors per hook; 5 `matchArgs` per selector, one per argument index; 4 values per `matchArgs`, or 8 for file arguments; 4 PIDs; 4 values per namespace and 10 namespace entries; prefixes up to 256 characters and postfixes up to 127. It refuses wildcard binaries (`*`, `?`, `[`, a bare `/`, and relative paths for `In`/`NotIn`), as well as prefixes or postfixes that would match everything.
5. **Stored policies never enforce.** Records are versioned per name, and their status is `draft`, `validated` or `observing`. A database check constraint rejects any other status, and every change goes through `audit.record`. Moving a policy to `observing` records intent only: nothing deploys it until the executor action exists.
6. **Enforcement will be a granted executor action.** Core defines the request that action receives (`VirtualPatchRequest`, action `runtime.tracing_policy`) and the `VirtualPatchEnforcer` protocol it implements. The executor must not import `athena`, so it implements the same contract against the JSON payload. `build_request` refuses `mode="enforce"`, drafts, and documents whose hash or validation no longer matches.
7. **Shirudo is lab-only.** Every Shirudo code path calls `require_shirudo_lab`, which refuses unless `ATHENA_SHIRUDO_LAB=true` and `ATHENA_ENVIRONMENT=lab`. The flag is off by default. For now, Shirudo has only a typed `ShieldRequest` and a `ShieldEnforcer` protocol.

## Consequences

- Operators can draft, review and validate virtual patches now, linked to findings. The audit chain shows who made each one and who moved it.
- When Phase 4 lands, the executor action implements `VirtualPatchEnforcer.apply` and `remove` against `VirtualPatchRequest.payload()`. Wiring enforcement then needs a new grant-gated path, a new status value and a migration that relaxes the check constraint. Each of those is a deliberate, reviewable change.
- The selector limits are the ones Tetragon documents. If a later Tetragon release changes them, update the constants in `athena/runtime/tetragon.py`.
- A deny-connect spec takes an address or a port, not both. Tetragon allows one `matchArgs` entry per argument index, and `tcp_connect` has a single `sock` argument. To cover both, use two policies.

## Alternatives

- **Generate enforcing policies straight away and rely on review.** This was rejected. It would put runtime control outside the grant, approval and audit path that decision 6.1 requires.
- **Use PyYAML or the Kubernetes client to build documents.** This was rejected. Neither is a declared dependency, and plain dicts plus a small emitter keep the output deterministic.
- **Allow uprobe `Override` behind the enforce flag.** This was rejected. It is experimental, and it depends on kernel and glibc versions that a self-hosted estate can't guarantee.
