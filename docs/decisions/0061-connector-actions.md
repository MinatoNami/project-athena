# 0061 — First connector actions: secrets, indicators and package pins

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) items 2.5 and 4.2; [0012](0012-executor-claim-and-recovery.md); [0014](0014-executor-sealed-credentials-and-egress.md); [0020](0020-patch-workspace-proposals.md); [0021](0021-approval-proposals-and-change-controls.md)

---

## Context

Item 4.2 lists the first executor actions. This decision covers the rows that run through a provider connector (validate a leaked secret live, rotate it, revoke federated credentials), the indicator block on its firewall path, and the package pin through the patch workspace. Item 2.5 left live secret validation open because it sends the secret to a third party, so it must run in the executor under a grant. The executor may not import `athena`, and core must compute the same dry-run digest as the executor for the same inputs (0012 §3).

## Decision

### Planning

1. **One planner, two copies.** Each action's planner is a pure function over `(target, parameters)`. The executor owns `athena_executor/actions/connector_plans.py` and `host_plans.py`; core keeps byte-identical copies in `athena/approvals/`. A core test requires the files to be identical, and a cross-check test runs both registries over valid and invalid inputs: equal plans and digests, and refusals on both sides.
2. **Everything the approver signs is in the parameters.** `credentials` and `egress` must equal exactly what the planner derives from the provider (no extra names, no extra hosts), so the grant's egress allowlist is the provider host and nothing else.

### Secrets (`secret.validate`, `credential.revoke`, `secret.rotate`)

3. **Target.** `finding:<uuid>` or `code_finding:<uuid>`, the finding the secret leaked in. `propose_from_plan` requires a `finding:` target to match the proposal's finding.
4. **The leaked secret is a sealed credential.** The operator seals it with `athena seal-credential` (0014); core never holds it in plaintext. AWS credentials are sealed as `access_key_id:secret_access_key[:session_token]`.
5. **Providers.** GitHub (`token_kind` is `personal_access_token` or `installation_token`), GitLab (the plan names the lowercase host), Slack and AWS. Validation probes are `GET /user` or `GET /installation/repositories`, `GET /api/v4/personal_access_tokens/self`, `POST /api/auth.test`, and STS `GetCallerIdentity`. Revocation uses `POST /credentials/revoke` for a GitHub PAT, `DELETE /installation/token`, `DELETE /api/v4/personal_access_tokens/self`, `POST /api/auth.revoke`, and IAM `UpdateAccessKey Status=Inactive` signed with a separate sealed IAM credential (`admin_credential`), after checking that the sealed leaked key is the declared `access_key_id`.
6. **SigV4 is hand-written** (`athena_executor/sigv4.py`, standard library only) and tested against the AWS test-suite vectors (`get-vanilla`, `post-vanilla`, query ordering) and the IAM `ListUsers` documentation example. No AWS SDK is added.
7. **Transport.** Every provider call goes through `ProxiedTransport`, an HTTPS-only `urllib` opener whose proxy is `ApplyContext.egress_proxy_url()`, with redirects refused and bodies capped at 1 MB. Tests replace it with a loopback transport against fake provider servers that also enforces the grant's egress list.
8. **Outcomes.** Validation is read-only: `verify` passes only on a definite answer (`live` true or false); anything else (5xx, unknown error, unreachable) is inconclusive and never recorded as "not live". Revocation and rotation are `reversible = False`: an apply error or a failed verify goes to `needs_human`, rollback raises, and recovery of an interrupted run goes to a human (0012 §7–8). Verify re-runs the validation probe and passes only when the provider rejects the old credential.
9. **Preconditions.** Both need `owner_confirmed_by` (who confirmed with the credential's owner); rotation also needs `replacement_confirmed: true`, because Athena deactivates the old credential and never issues or stores the new one. Both are recorded in the signed parameters and plan.
   Core also pins `credential_revisions`, the SHA-256 of each sealed value at the time of the request (migration 0076), and the executor opens exactly that value for apply and verify. Submitting a new value under the same name never changes what an approved revocation acts on. A credential must be sealed before its revocation is requested.
10. **Autonomy.** `IRREVERSIBLE_ACTIONS` (revoke and rotate) can only be configured at level 0 or 1, even once standing approval exists.
11. **Results on the finding.** `Action.observation()` lets an action report a non-secret result after a verified run; the runner adds it to the `CHANGE_APPLIED` audit entry. The `connector.observations` job (scheduled every minute, not user-enqueueable) reads recent verified `CHANGE_APPLIED` entries written by the executor and copies a whitelisted set of fields to `detail.secret_validation` or `detail.credential_revocation` on the finding, keyed by audit sequence so reruns are idempotent, and audits `SECRET_VALIDATION_RECORDED` or `REVOCATION_RECORDED`. No migration is needed: the worker already reads `audit_event` and updates findings.

### Indicator block (`indicator.block`)

12. **Validation.** The target is `node:<uuid>`. The indicator is an IP address or CIDR (strict), at least /16 for IPv4 and /48 for IPv6, and globally routed (no loopback, private, link-local, multicast, reserved or documentation space). Core also refuses an indicator that overlaps `ATHENA_NETWORKS` (Athena's own management addresses, a new setting).
13. **Dispatch is delegated.** The plan carries the host action `host.firewall_block {cidr, direction}` and its inverse `host.firewall_unblock`. The executor action depends only on a `HostActions.perform(node_id, verb, parameters)` interface and is registered only when one is supplied, so the node helper (4.1) supplies dispatch. Sensor policy waits for 5.5.

### Package pin (`package.pin`)

14. **Through the patch workspace.** `pin_target` accepts only a malicious finding (`kind = malicious_package` or a malicious advisory) with an explicit clean version, refusing the installed version, any version known to be malicious for the same package, and transitive placements. `remediation.prepare_patch` takes an optional `clean_version`. The workspace pins exactly (`==` for Python, no range operator for npm) on branch `athena/pin/<ecosystem>/<package>-<version>`, runs the same scope check and tests, and plans `package.pin` instead of `forge.open_pull_request`. `propose_from_workspace` recognises the pin by its digest.
15. **No reinstall on rollback.** The plan records `refused_versions` and `rollback: {close_pull_request: true, reinstall_previous: false}`. The executor action opens the pull request through a `PullRequests` interface, verifies it is open, and rolls back only by closing it. It is registered only when a forge connector is supplied (1.2).

## Consequences

- `indicator.block` and `package.pin` are planned, proposed and approved today but are not in the executor's default registry until the node helper and forge connector are wired in.
- Grants for secret actions carry the leaked credential's sealed name; the approver sees which credential and which provider host the executor will reach.
- GitHub fine-grained PAT revocation relies on the credential revocation API; GitHub App installation tokens are revoked with themselves.
- Azure federated credentials and other cloud identities wait for 5.4.
