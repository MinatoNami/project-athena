# 0010 — A sandbox runner reached over a signed HTTP channel

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item S.1 · [Technical Design](../TECHNICAL_DESIGN.md) §12, §18, §23

---

## Context

The worker mounted the Docker socket read-write so `core/athena/scanners/sandbox.py` could run `docker run` and `docker pull`. Socket access is root on the host. Anything that compromised the worker, such as a parser bug triggered by a hostile repository or a malicious dependency, could start a privileged container and own the machine.

Item S.1 moves the socket to a `sandbox-runner` service with one narrow job. The worker then needs a way to ask the runner for a run. That channel must be authenticated, must resist replay, and must not let the worker widen what the runner does.

## Options

1. **A unix socket on a dedicated volume.** Only containers that mount the volume can connect.
2. **HTTP on a dedicated internal network, every request signed with a shared-secret HMAC.**
3. Both together.

## Decision

Option 2. The runner listens on port 8700 on an internal `runner` network that only the worker and the runner join. Every request carries `X-Athena-Timestamp`, `X-Athena-Nonce` and `X-Athena-Signature`. The signature is HMAC-SHA256 over the method, path, timestamp, nonce and the SHA-256 of the body, keyed by `sandbox_runner_secret`, which only those two services mount. The runner refuses:

- unsigned or altered requests;
- timestamps more than 60 seconds from its clock;
- any nonce it has already accepted within that window.

Responses are signed over the request's nonce, the status and the body digest. The worker rejects an unsigned answer or one meant for another request.

## Why not the unix socket

- **It proves less.** A unix socket authenticates by file permission. The worker and runner run the same image as the same uid, so any container given the volume could connect, and nothing proves a request came from a holder of a specific secret.
- **No replay or integrity property.** A socket gives neither by itself. The HMAC scheme gives both per request and lets the tests show it: unsigned, forged, altered and replayed requests are each refused.
- **It authenticates the answer too.** A scan result is security evidence: a forged empty Gitleaks report reads as "no secrets". Signed responses close that gap. A bare socket would not.
- **Standard library only.** `http.server` on the runner and the existing `httpx` on the worker. No new dependency, and the transport can be faked in tests with `httpx.MockTransport`.

Option 3 adds deployment complexity for no property option 2 lacks once the network is internal and the secret is held only by the two services.

## Consequences

- **The runner owns its trust decisions.** It re-validates every spec on its own (pinned, allowlisted image; work-volume mounts only; network `none`, or the sandbox network with a declared allowlist; no privileged or capability fields; bounded limits). It checks the egress allowlist against its own operator policy, opens the `sandbox_run` egress grant itself, and audits each run before it starts.
- **Sandbox secrets cross the channel.** A spec's `secret_env` (the cloud credentials of a Prowler scan, see [0055](0055-prowler-cloud-posture.md)) travels in the signed body. The channel is signed, not encrypted: it relies on the `runner` network carrying only these two services. The runner passes each value to the container by name, redacts it from output, never audits it, and refuses names that would change the docker client's own environment.
- **New database role.** Migration 0031 adds `athena_sandbox_runner` with `sandbox_run` and the audit chain, and removes the worker's write access to `sandbox_run`. The worker can no longer issue itself an egress grant.
- **Replay window.** The nonce cache is in memory. After a runner restart, a request captured in the previous 60 seconds could be replayed once. The channel is an internal network that carries only the two services, and a replayed request can only repeat a run the worker already asked for, which the runner validates and audits again.
- **New secrets.** Operators generate `sandbox_runner_secret` and `sandbox_runner_db_password` with `deploy/scripts/gen-secrets.sh`.
- **Remaining privilege.** The runner still holds a root-equivalent socket. Running it under rootless Podman or gVisor stays open (Technical Design §23).
