# 0055 — Cloud posture with Prowler in the sandbox, and Athena's own RFC 10070 audience check

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) item 5.4, decision 6.1, invariants 7 to 9 · [Research, November 2026](../RESEARCH_2026-11.md) (Prowler 5.48 to 5.53, RFC 10070, wfx-loot) · [0001](0001-prd-scope-amendment.md)

---

## Context

Decision 6.1 moved cloud posture forward from PRD Phase 3. Plan item 5.4 asks Athena to run Prowler against cloud accounts, turn its output into misconfiguration findings with cloud resources as assets, put the GitHub OIDC, Bedrock/AgentCore and wfx-loot checks first, and add an RFC 10070 audience check that belongs to Athena rather than to Prowler.

Prowler talks to cloud APIs with real credentials and ships "fixers" that change cloud resources. Running it carelessly would give Athena write access to the user's cloud and an open network path out of the sandbox. Athena's invariants forbid both: the model never acts, sandboxes reach only declared destinations, scanner images are pinned by digest, and a partial result never means clean.

## Decision

1. **Prowler, licensed Apache-2.0, runs only in the scanner sandbox.** It runs from `prowler_image`, which is pinned by version and digest. The sandbox drops every capability, runs as uid 10001 on a read-only root filesystem, and writes OCSF JSON (`--output-formats json-ocsf`) to a per-run scratch directory that is deleted afterwards.
2. **Athena never uses fixers.** `refuse_fixers` rejects any `--fix…` argument, `--list-fixer` included, when the sandbox runner builds the command; the worker cannot send one ([0015](0015-sandbox-runner-holds-cloud-credentials.md)).
3. **Credentials are read-only.** *Superseded in part by [0015](0015-sandbox-runner-holds-cloud-credentials.md): credentials are now files only the sandbox runner holds, named by profile; the sealed table below is gone.* The admin stores each account's credential with the envelope crypto in `cloud_credential`, whose `access` column has a CHECK constraint allowing only `read_only`. The worker can read credentials and cannot write them. A credential reaches the container as sandbox secrets: the container gets `-e NAME`, the value travels in the docker client's own environment, and it is redacted from output. The exception is gcp, whose key goes in a 0600 file in the scratch directory. Athena cannot prove from outside that a key is read-only, so the operator must grant only the provider's audit roles: AWS `SecurityAudit` plus `ViewOnlyAccess`, Azure `Reader`, GCP `roles/viewer` plus `roles/iam.securityReviewer`.
4. **Egress is an exact-host allowlist** (purpose `prowler.cloud`):
   - **aws:** STS, IAM and Organizations, plus each service endpoint in Athena's fixed set (iam, ec2, kms, cloudtrail, lambda, bedrock, bedrock-agent, bedrock-agentcore-control) for each region the account declares. An aws account has to declare its regions.
   - **azure:** the login, management and graph hosts.
   - **gcp:** a fixed list of `*.googleapis.com` APIs.
   
   The operator must also list these hosts in `ATHENA_SANDBOX_EGRESS_ALLOW`, or the run never starts. S3 is left out because bucket operations use per-bucket virtual hosts that cannot be listed in advance.
5. **Ingestion semantics:**
   - Prowler's FAIL records or refreshes a `misconfiguration` finding (class 2003) on a `cloud_resource` asset. The asset is keyed by its ARN or resource URI, and Azure IDs are lower-cased.
   - PASS resolves the matching open finding only after a complete run.
   - MANUAL, an unknown status, or a check that did not report never counts as clean.
   - When one resource is reported twice, the worse status wins.
   - A run is partial if Prowler exits uncleanly or logs ERROR. A partial run records failures and resolves nothing. A run with no usable output ingests nothing.
   - Records for another account, another provider or another OCSF class are rejected and counted.
6. **Priority:**
   - Prowler checks whose ids match these patterns are tagged and raised to at least `high`: GitHub OIDC trust restriction, AgentCore identity, and Bedrock identity (role, IAM, policy, trust, auth).
   - The wfx-loot indicators are a short data list in `athena/cloud/priority.py`, each with its source: `wfx-ci-` prefixed federated credentials and identities (plan 2.4), and GitHub trust policies widened by a wildcard `sub` (plan 2.4, "widened AWS trust policies").
   - Exact Prowler check ids are not hard-coded, so a rename between 5.x releases does not drop the priority.
7. **Athena's own checks** are deterministic. They run over the trust data Prowler collects for each resource: IAM role trust policies, OIDC provider audience lists and Azure federated identity credentials.
   - `athena_github_oidc_sub_unrestricted`: a GitHub trust with no `sub` condition is critical.
   - `athena_wfx_loot_widened_github_trust`: a wildcard in the owner or repository part of `sub`. A wildcard owner is critical; a wildcard repository within one owner is high. A wildcard ref within one repository is not flagged.
   - `athena_wfx_loot_named_identity`: a `wfx-ci-` named identity or federated credential.
   - The RFC 10070 audience checks, described next.

### Our reading of RFC 10070

The research summary says RFC 10070 fixes audience injection: a client-authentication JWT's `aud` must be the authorization server's issuer, which is exactly one intended recipient. Athena sees no client assertions. It does see the relying-party side of federated trust, where the same failure happens if a trust accepts tokens minted for a different audience. Athena therefore applies the principle as follows:

- `athena_rfc10070_audience_pinned`: each web-identity trust statement, for any issuer, must constrain `<issuer>:aud`.
  - The condition must use an exact operator (`StringEquals` or `ForAnyValue:StringEquals`).
  - It must not contain a wildcard.
  - It must accept exactly one value.
  - A missing condition is medium. The provider's own client-id list still filters, but nothing in the trust pins the recipient.
  - `StringLike`, a wildcard, or `ForAllValues:*` is high. `ForAllValues:*` passes when the token has no `aud` at all.
  - More than one accepted value is medium.
- `athena_rfc10070_provider_audience`: an IAM OIDC provider must declare a non-empty audience list with no wildcard.
- `athena_rfc10070_federated_audience`: an Azure federated credential's audiences must be exactly `api://AzureADTokenExchange`.

This reading is narrower than the RFC, which governs authorization servers and clients. If Athena later collects OAuth client configurations, the check should extend to them.

## Consequences

- Cloud findings use the general finding-kind API with per-kind fingerprints. No Prowler-specific table exists.
- A resource that disappears from a later scan keeps its open finding until a PASS is observed. Being absent is not evidence of being fixed. Closing findings on deleted resources is open work.
- **Image digest:** `prowlercloud/prowler:5.53.0` is pinned to its OCI index digest `sha256:33c2e70cd610aa02d74df35f1db22f9e1f92d2a457599f01423e7ecd965a16dc`, read from the registry's manifest metadata on 21 December 2026 without pulling the image. The agent that built this first left a placeholder of zeros, and the phase lead replaced it.
- Scans run only on demand (`POST /api/v1/cloud/accounts/{id}/scan`, operator). A scheduled sweep is open work.
