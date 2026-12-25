# 0015 — The sandbox runner is the only holder of cloud credentials

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) items 0.10, S.1 and 5.4; [0010](0010-sandbox-runner-channel.md); [0055](0055-prowler-cloud-posture.md), whose credential handling this replaces

---

## Context

Phase 5 (5.4) stored read-only cloud credentials sealed in `cloud_credential`, and the worker unsealed them and passed the values to Prowler as `SandboxSpec.secret_env`. Phase 0 (S.1) had already moved every container launch to the `sandbox-runner` service, and its wire format never carried `secret_env`. Prowler's image was also missing from the runner's allowlist. So with the runner in place, Prowler could not run, and even if it had, the worker would still have handled cloud credential values.

## Decision

1. **Only `sandbox-runner` holds cloud credentials.** They are files named `cloud_<provider>_<profile>`, mounted only into the runner as compose secrets (`cloud_aws_default`, `cloud_azure_default`, `cloud_gcp_default`). `deploy/scripts/gen-secrets.sh` creates them empty. The runner reads them from `ATHENA_CLOUD_CREDENTIALS_DIR` (default `/run/secrets`). AWS files hold `access_key_id`, `secret_access_key` and an optional `session_token`. Azure files hold `tenant_id`, `client_id` and `client_secret`.
2. **The worker names a profile, never a value.** A cloud account records `credential_profile`, a lower-case name. Without a runner, a cloud scan is refused, and `run_locally` refuses a spec whose profile the runner has not resolved.
3. **The runner builds every run that carries a credential.** The HMAC channel proves the request came from the worker, not that the run is safe: a caller that chose the command, environment or mounts could make Prowler load its code next to the credentials. So `/v1/run` accepts no profile at all, and a cloud scan goes to `/v1/cloud-scan`, which accepts only `provider`, `account_ref`, `regions`, `profile` and `scratch`, each checked against a strict pattern. From these the runner builds the image, command, environment, egress and mount itself.
   - The container mounts only the scan's own output directory (`volume-subpath`), not the whole work volume.
   - `HOME`, `TMPDIR` and the cache are on the container's private tmpfs, so an `~/.aws/config` or Python package planted on the work volume is never loaded.

   The runner then checks the egress against the operator allowlist. Only after that does it read the file and set the values as the container's secret environment, passed to `docker run` as `-e NAME` without the value, with the output redacted. Audit records carry the profile name only. A missing, empty or malformed file is refused and audited as `SANDBOX_REFUSED` (`credential_profile`), and the scan is recorded as failed.
4. **Egress is unchanged.** The runner admits only the provider API hosts that 5.4 declares per account and region.
5. Migration 0093 drops `cloud_credential` and `cloud_account.credential_id` and adds `credential_profile`. `PUT /cloud/accounts/{id}/credential` becomes `PUT /cloud/accounts/{id}/credential-profile` (admin with step-up, audited as `CLOUD_CREDENTIAL_PROFILE_CHANGED`).

## Consequences

- No core process but the runner can read a cloud credential. A boundary test checks the compose mounts and which core modules mention the credential directory.
- Sealed credentials stored before 0093 are discarded, so operators write them to the runner's secret files instead. The downgrade recreates the table empty.
- GCP is not supported yet. Prowler needs a key file inside the container, and the runner mounts only the scan volume, which the worker can read. A GCP profile is refused, so the scan fails and is never reported clean.
- An AWS role to assume is not supported yet. It would need another typed input on `/v1/cloud-scan`.
- Cloud scans need Docker Engine and CLI 26 or later for `volume-subpath`. On an older one the container does not start and the scan is recorded as failed.
- Adding a profile means adding a compose secret to the runner and restarting it.
