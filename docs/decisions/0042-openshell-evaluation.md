# 0042 — Defer OpenShell for confining tool execution

**Status:** Accepted (defer) · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), Track S item S.5 · `core/athena/scanners/sandbox.py` · `core/athena/investigation/loop.py` · `executor/`

---

## Context

Track S item S.5 asks for an evaluation of OpenShell, which the plan names from a secondary source as a CNCF Sandbox project for confining LLM tool execution, and for the decision to be recorded.

Three places in Athena execute anything on a model's or scanner's behalf:

- **Investigation loop.** The model may call only the tools in the read-only investigation registry (`get_asset`, `get_component`, `get_advisory`, `list_listening_ports`, `count_affected_assets`, `get_related_findings`). They are in-process SQLAlchemy queries over Athena's own database. The model never runs code, touches a filesystem or opens a network connection. Policy (`athena/llm/policy.py`, and CEL under 3.4) checks every call before it runs.
- **Executor.** The executor runs registered actions under grants that a separate signer issues after human approval. It never imports `athena` or a model client, and the model never chooses what it runs.
- **Scanners.** Scanners (Syft, Trivy and Gitleaks) run in Docker sandboxes built by `athena/scanners/sandbox.py`. Each image is pinned by version and digest and runs read-only with `--cap-drop ALL`, `no-new-privileges`, a non-root user, memory and PID limits, and no network unless a declared egress allowlist routes it through Athena's egress proxy, which records every connection in a ledger.

## Findings (checked 21 December 2026)

OpenShell exists as described, with one correction: it is a general agent runtime, not a tool-call confiner.

- **What it is.** "The safe, private runtime for fleets of autonomous AI agents" (repository README). A gateway (control plane) and a per-sandbox trusted supervisor confine an agent process inside a sandbox. Landlock restricts files, seccomp user notification mediates TCP and DNS, the workload runs as non-root with no capabilities, and egress is denied except through the supervisor. The supervisor checks policy and adds real credentials only to requests bound for approved endpoints. A formal-verification "policy prover" flags risky policy changes for human review. Policies cover files, processes, network destinations and API calls, and the project's own organisation hosts a Cedar fork. Sources: https://github.com/ai-openshell/openshell (README and `docs/about/architecture.mdx`).
- **Provenance and licence.** NVIDIA created it. The repository was created 24 February 2026 and moved to `ai-openshell/openshell` on donation to the CNCF. It is written in Rust under Apache-2.0 (`LICENSE`: "Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES"). Apache-2.0 is compatible with this project, and OpenShell would run out of process anyway.
- **Maturity.** The CNCF project page lists it at **Sandbox** maturity, accepted 26 September 2026 (https://www.cncf.io/projects/openshell/). The newest stable release is v0.1.13 (16 December 2026). The project ships stable releases roughly weekly and supports the latest minor release and the one before it (`docs/about/support-matrix.mdx`, RFC 0014). Interfaces marked Experimental may change in a patch release. It needs Docker, Podman, Kubernetes or host virtualisation, and the gateway sends anonymous telemetry unless disabled.
- **Secondary sources.** The Red Hat blog and NVIDIA's announcement agree with the above but are promotional. Nothing here depends on them.

The investigation was read-only: brief rule 6 forbids pulling the images or installing the binaries, so OpenShell was not run.

## What it would confine in Athena

- **Investigation tools: nothing useful.** The model's tools are in-process database reads with no process, file or network effect. Sandboxing the whole worker would confine Athena itself, not the model. The real controls there are the read-only registry, the call policy and mandates (3.4, 3.5), the untrusted-text screen (3.3) and the verdict rules, and OpenShell replaces none of them.
- **Executor: no fit today.** Actions are fixed, registered and granted. The model never directs them, so an agent runtime adds a second control plane without removing a risk. OpenShell's credential injection at the network boundary is interesting for executor actions that call cloud APIs, but the signer and grant model already bounds them.
- **Scanners: the only real overlap.** OpenShell's Landlock, seccomp and per-program egress mediation are stronger than Docker flags plus an HTTP egress proxy, and its credential injection could keep registry or cloud tokens out of scanner containers. Adopting it would replace a tested, digest-pinned sandbox with a 0.1.x gateway, supervisor and policy language that Athena would have to operate, pin and upgrade weekly.

## Options

1. **Adopt now.** Run scanners, and any future model-directed execution, in OpenShell sandboxes. This brings a large new runtime dependency at 0.1.x and CNCF Sandbox maturity, and protects mainly the part that is already confined.
2. **Defer.** Keep the current boundaries, and revisit when a trigger below occurs.
3. **Reject.** This would close the door on a credible project that may become the right scanner or executor boundary later.

## Decision

**Defer.** Athena has no LLM-directed code execution for OpenShell to confine. The investigation path is in-process and read-only by construction, which is a stronger guarantee than a sandbox around it. The scanner sandbox already meets the invariants: pinned images, no network by default, and audited egress. Taking on OpenShell's control plane at 0.1.x for a marginal gain there is not worth it yet.

## What would change this

Revisit S.5 when any of these happens:

- Athena adds a tool or action whose code, command or destination the model chooses, such as running an evidence query on a host or a remediation script it drafts. The plan's invariants forbid this today. If that ever changes, a runtime like OpenShell becomes the minimum boundary.
- Scanner sandboxes need per-program egress or credential injection that the Docker and egress-proxy design cannot give. Cloud posture scanning under 5.4 is the likely trigger.
- Athena gains a Kubernetes deployment in which OpenShell's gateway would replace per-scan `docker run`.
- OpenShell reaches a 1.0 release with stable sandbox and policy interfaces, or moves to CNCF Incubation.
