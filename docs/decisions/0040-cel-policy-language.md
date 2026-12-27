# 0040 — CEL as the investigation policy language

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), decision 6.6 and item 3.4 · [Policy files](../../core/athena/llm/policies/README.md)

---

## Context

Before every tool call, the investigation loop asks a deterministic policy whether the call may run. Until now that policy was six Python predicates in `core/athena/llm/policy.py`: tool allowed, arguments well formed, arguments known, arguments in scope, call budget and per-tool budget. Phase 3 adds two more inputs to the same decision:

- **Evidence requests (3.1).** The model may ask for an allowlisted evidence query on an asset in scope.
- **Mandates (3.5).** A signed mandate fixes the scope, the tools, the evidence ids and the budgets of an investigation.

Plan item 3.4 asks for that policy to be expressed in CEL, checked before every tool call and every evidence request, as NeMo Guardrails 0.25 does for tool rails. Decision 6.6 recommends CEL, stored as versioned data, after a maturity check of the Python implementation.

The policy has to stay outside the model's reasoning. It must be deterministic, it must not be Turing-complete, and every decision must name the exact policy that made it.

## Options

1. **CEL, evaluated by a maintained Python implementation, with rules stored as versioned files.** CEL is the language of Kubernetes validating admission policies, Envoy RBAC, Tetragon `MatchCEL` and Google Cloud IAM conditions. It is side-effect free, has no unbounded loops, and type-checks against declared inputs.
2. **Keep extending the Python predicates.** This is simple and has no dependency, but the policy stays code: it cannot be versioned or hashed apart from a release, an operator cannot read it in one place, and any rule can reach anything in the process.

## Maturity check (21 December 2026)

Both candidates were checked on PyPI and GitHub on 21 December 2026.

| | `cel-expr-python` (cel-expr org, Google) | `cel-python` (cloud-custodian) |
|---|---|---|
| Implementation | pybind11 wrapper over **cel-cpp**, the C++ reference runtime | Pure-Python reimplementation on a Lark parser |
| Latest release | 0.1.4, 6 November 2026 | 0.5.0, 31 January 2026 |
| Release cadence | 0.1.1 Feb, 0.1.2 Jun, 0.1.3 Jun, 0.1.4 Nov 2026 | 0.2.0 Feb 2025, 0.3.0 May 2025, 0.4.0 Jul 2025, 0.5.0 Jan 2026, after a gap from 0.1.5 in 2021 |
| Conformance | Inherits cel-cpp, which runs the cel-spec conformance suite; the repo carries a `conformance` directory | Its README makes no conformance claim and lists no known gaps |
| Licence | Apache-2.0 | Apache-2.0 |
| Native code | Yes: prebuilt wheels | Package is pure Python, but it requires `google-re2` (native) and `pendulum` (native) |
| Python 3.12 wheels | cp310 to cp314 for macOS x86_64 and arm64, manylinux 2.28 x86_64 and aarch64, Windows amd64 | `py3-none-any` |
| Transitive dependencies | None | `google-re2`, `jmespath`, `lark`, `pendulum`, `pyyaml` |
| Static type check | Yes: compile against declared variable types; `return_type()` is available | Not documented in the README |
| Errors | Returned as an `ERROR` value from evaluation (checked locally) | Mapped to `EvalError` |

Both licences are compatible with the project, and neither is AGPL.

### Why 0.1.4 is mature enough

The version number understates the maturity of what runs. The judgement rests on three points:

- **Maintainer.** The package is published by the `cel-expr` organisation, which also owns `cel-spec`, `cel-go` and `cel-cpp`: the CEL project itself, led by Google, not a third party. Its evaluation engine is cel-cpp, which is in production use behind Google Cloud IAM conditions and Envoy, so the binding is the only new code.
- **Release history.** Four releases in 2026 (February, June twice, November), each tracking a cel-cpp update, with no yanked releases. The Python surface Athena uses (compile with declared variables, evaluate, inspect the result type) has been stable across all four.
- **Conformance.** Semantics come from cel-cpp, which runs the cel-spec conformance suite in its own CI; the binding's repository carries a conformance runner over the same suite. `cel-python` states no conformance coverage at all.

The residual risk is the binding layer. Athena contains it by using a small surface, pinning the exact version, type-checking every rule at load, failing closed on any error or non-boolean result, bounding every input, and keeping a differential test against the previous Python predicates. If those checks fail on an upgrade, the pin stays; if the binding stalls, `cel-python` can evaluate the same files.

## Decision

Use **CEL**, evaluated by **`cel-expr-python==0.1.4`**, pinned exactly in `core/pyproject.toml`.

- It runs cel-cpp, the C++ runtime maintained by the CEL project, rather than a reimplementation, so its semantics track the specification and the conformance suite.
- It brings no transitive Python dependencies. `cel-python` would bring five, two of them native anyway.
- Expressions are type-checked at load against the declared inputs, so a typo or a rule that is not boolean is refused before the service starts.
- The `python:3.12-slim` base image is Debian with glibc newer than 2.28, so the manylinux wheels install without a compiler.

The policies live in `core/athena/llm/policies/tool_call.toml` and `evidence_request.toml`, shipped as package data. Each has a `policy` name, a `version`, declared `[variables]` and `[constants]`, and ordered `[[rule]]` entries with a `name`, a boolean CEL `expression` and a CEL `reason`. They are loaded and compiled once per process. Python only builds the activation from the loop's own data: the tool name and arguments as the model sent them, the scope sets and budgets, the ledger counts and the mandate id. CEL decides.

- **Fail closed.** A rule that errors or returns anything but `true` denies. A request beyond the input bounds is denied as `policy_input` without being evaluated.
- **Bounded.** The loader caps the file at 64 KB, 32 rules and 2,000 characters an expression. Inputs are capped at 32,000 characters and 1,024 values each, eight levels of nesting, and 64-bit integers. CEL has no unbounded loops, so evaluation is linear in the bounded input.
- **Audited.** Every `PolicyDecision` carries `policy_version` (`<policy>@<version>`) and `policy_sha256`, the SHA-256 of the file's bytes, and a `TOOL_CALL_DENIED` audit entry records both.

## Consequences

- The rule names and denials of the old predicates are unchanged; a differential run over 512 combinations of tool, arguments and ledger state gave identical rule and reason for every case.
- Changing a policy is a data change with its own version and hash, reviewable on its own. Tests load tampered copies to prove the files, not Python, decide.
- The mandate (3.5) feeds the same activation through `InvestigationScope`; its id is already an input.
- Athena takes on a native dependency at 0.1.x. Platforms without a wheel (musl or Alpine, 32-bit) would need a Bazel source build; the core image is not one of them. Upgrades are deliberate: the pin is exact, and the differential and conformance-style tests in `core/tests/test_cel_policy.py` and `core/tests/test_tool_policy.py` must pass on a new version.
- cel-cpp's comprehension iteration limit is not exposed through the Python binding, so the bounds are enforced on the input instead.
- If `cel-expr-python` stalls, `cel-python` can evaluate the same files; only `core/athena/llm/cel_policy.py` would change.

## Alternatives

- **`cel-python`.** Rejected for now: five transitive dependencies, two of them native, a long gap between 2021 and 2025, and no stated conformance coverage. It remains the fallback.
- **Python predicates.** Rejected: the policy would stay code, unversioned apart from releases, and unable to be hashed into the audit trail.
- **OPA and Rego.** Not considered further: a separate server or a WebAssembly runtime, and a richer language than a deny-by-default rule list needs.
