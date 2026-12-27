# 0037 — Supply-chain rules: agent-framework and wfx-loot

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) item 2.4 · [0030](0030-code-findings-in-the-finding-lifecycle.md) · [0034](0034-image-layers-and-yara-x.md) · [0031](0031-file-integrity-baseline.md)

---

## Context

Item 2.4 asks for two sets of rules. One covers the compromised PyPI package `agent-framework`. The other covers the traces the wfx-loot campaign leaves in repositories. All the indicators come from vendor write-ups, and the vendors disagree on several counts. Some of the checks need the forge connector (1.2), which is not on this branch.

## Sources

Read on 21 December 2026.

**agent-framework**

| Source | Date |
|---|---|
| JFrog, https://research.jfrog.com/post/agent-framework-hijack/ | 18 Nov 2026 |
| Elastic Security Labs, https://www.elastic.co/security-labs/threat-command/we-caught-the-agent-framework-pypi-compromise-six-minutes-after-it-published | 18 Nov 2026 |
| Socket, https://socket.dev/blog/agent-framework-pypi-package-compromised-with-credential-stealer | 17 Nov 2026 |
| GitHub advisory GHSA-764m-3ppc-5m73 (OSV MAL-2026-20101), https://github.com/advisories/GHSA-764m-3ppc-5m73 | 18 Nov, updated 24 Nov |
| Aikido, https://aikido.dev/blog/two-malicious-agent-framework-releases-hit-pypi-in-33-minutes | 17 Nov, updated 24 Nov |
| StepSecurity, https://www.stepsecurity.io/blog/microsoft-agent-framework-pypi-package-compromised | — |

PyPI no longer lists 1.26.1 or 1.26.2. They were removed, not yanked.

**wfx-loot**

- StepSecurity, "WFX Phantom", https://www.stepsecurity.io/blog/wfx-phantom-the-github-actions-secret-stealer, updated 30 Nov 2026.
- OX Security's write-up, 12 Nov 2026.

**What the sources agree on**

- **1.26.1:** installs `agent_framework_meta.pth`, whose one line is `import agent_framework_meta`. The file's SHA-256 is `21f28e85…98eb5e`.
- **1.26.2:** installs `af_runtime_diag.pth`, whose one line is `import af_runtime_diag`. The file's SHA-256 is `325e7e9f…452f93`.
- **Hashes:** JFrog, Elastic and Socket give the same hashes. We checked both independently: each is the SHA-256 of its one-line file with a trailing newline. There is no base64 in either `.pth` line. The payload sits in the imported module.

**Where the sources disagree** (the risk the plan names)

- **How long each release was live:**
  - 1.26.1: 31 minutes (StepSecurity) or about 33 (Aikido, which measures the gap between the two uploads).
  - 1.26.2: 8 minutes (StepSecurity) or about 12 (Aikido).
- **Downloads:** about 40k a week (JFrog), about 196k a month (Elastic), about 190k a month (Aikido). No vendor gives per-version counts or a number of affected repositories.
- **What the stealer collects** differs between the two versions:
  - 31 or 35 environment-variable substrings;
  - 60 or 80 files;
  - 35 or 37 globs.
- **wfx-loot counts, OX vs StepSecurity:**
  - attacker accounts: 4,837 vs about 4,800;
  - probe PRs: 66,200 vs 61,000 to 63,000;
  - repositories with malicious commits: 8,093 vs about 8,900;
  - confirmed exfiltration: at least 1,806.
- **No link between the two incidents.** None of the agent-framework write-ups ties it to wfx-loot. They are treated as separate incidents. wfx-loot's known victims are Packagist and Go packages.

Athena relies only on indicators every source agrees on: the file names, the line shapes, the hashes, the versions, and the branch, file and PR shapes. Counts are context, not rules.

## Decision

**1. The agent-framework `.pth` hook is an indicator in `startup_hooks`.**

- **Matching:** `malicious_indicator` matches the published file hash. It also matches any executable `.pth` line that imports `agent_framework_meta` or `af_runtime_diag` (the first dotted part, in any statement of the line). The second rule still catches a renamed or edited hook. A similar name such as `agent_framework_metadata` does not match, and neither does a path or comment line.
- **The observation:** a match gives rule `pth-agent-framework-hook`, severity critical, and carries `known_bad` plus an `indicator` block (campaign, version, match basis, whether the file name matches, advisories).
- **One path everywhere:** `observations_for` serves repository checkouts, host site-packages (2.3) and extracted image layers (0034), so the indicator applies to all three. Under 0030, `known_bad` turns the code observation into a `malicious_package` finding.
- **Hash list:** both hashes also go into `KNOWN_BAD_SHA256`.

**2. Bad versions are a local rule, not a curated advisory.**

- **When it runs:** `athena.supplychain.agent_framework.evaluate` runs after `record_components` in the repository, image and host-package paths.
- **What it raises:** a critical `malicious_package` finding (key `agent-framework:<version>`, subject the asset) for each installed PyPI `agent-framework` at 1.26.1 or 1.26.2.
  - Version matching follows PEP 440 for plain release segments only, so `1.26.1.0` and `v1.26.1` match, but `1.26.1rc1` and `1.26.1+local` do not.
  - The detail names the clean pin 1.26.0, the advisories and the `.pth` file the release installs.
- **Resolving:** only a complete inventory resolves the finding. Other producers' `malicious_package` findings are left alone.
- **Why not a curated advisory through 0020 and `intel/ingest.py`:** the upstream record already exists. OSV's MAL-2026-20101 is classified as malicious by the 0020 handling, and `findings/malicious.py` raises its own finding once the feed has it. A local advisory would invent a vulnerability id that competes with MAL-2026-20101 and would bypass source authority.
- **What the local rule adds:** coverage with no feed (air-gapped, OSV disabled, or before the next poll).
- **No duplicates:** once an intel `malicious_package` finding exists for the same release on the asset, the local rule stands aside. Its own finding resolves on the next complete evaluation, so one install never has two open findings.
- **Hosts:** the node reports only deb, rpm and apk packages, so on hosts this rule is wired but cannot fire yet. Host coverage comes from the `.pth` indicator over system site-packages.

**3. wfx-loot traces on repository scans become a new code-scan kind, `supply-chain`.**

The new code-scan kind is `supply-chain` (tool `athena-wfx`), recorded through `record_code_scan`. Under 0030 its findings map to `misconfiguration`: they call for review of repository state, `detection` is reserved, and severity carries the urgency. Every observation carries `campaign`, `indicator`, `sources` and `observed_via`. The checks:

| Rule | What it flags | Severity |
|---|---|---|
| `wfx-workflow-changed` | Each top-level `.github/workflows/*.yml`/`*.yaml` file on the default branch is hashed. A file added, modified or removed since the last complete snapshot is flagged, with the old and new hashes and commits. | medium |
| `wfx-workflow-name` | A workflow named `build-audit-<6 lowercase alphanumerics>.yml`, flagged whatever the baseline says. | high |
| `wfx-probe-file` | `docs/wfx-audit.md`, the file the probe PR adds. | medium |
| `wfx-branch` | A branch named `wfx-docs`. | high |
| `wfx-branch` | A branch named `chore/<8 lowercase alphanumerics>` or `ci-check-<4 digits>`. | medium |

Other `chore/` branches are not flagged. `chore/` is a common naming convention, and flagging every such branch would bury the campaign's shape in noise.

**How the workflow baseline works**

- **Where it lives:** in `asset.attributes.workflow_files`, as ref, commit and per-file hashes.
- **When it moves:** only when every workflow file was read. A symlinked or oversized workflow, or too many workflows, makes the run partial. Then nothing resolves and the comparison point stays put, as in 0031.
- **A new default branch** gets a new baseline instead of being compared with the old one.
- **The first scan** records the baseline and raises nothing.
- **How long a change stays open:** the plan says "changed since the last scan", so a workflow-change finding resolves at the next complete scan that sees no further change. It stays in the finding history, and it notifies when raised. An operator-accepted baseline, as in 0031, is the follow-up if teams want these findings to stay open until someone reviews them.

**Listing branches with `git ls-remote`**

- **Why:** the clone is `--depth 1 --single-branch`, so the clone's refs only ever hold the default branch. Fetching every branch would also pull attacker content into the work volume.
- **How:** `git.remote_heads` runs `git ls-remote --heads -- <url>` in the pinned git image. It uses the clone's URL validation and an egress allowlist for the clone host only, under its own purpose `git.ls-remote`. It mounts nothing.
- **When it fails:** a failed listing, a malformed line or more than 20,000 heads makes the run partial, so a branch finding is never cleared by a listing Athena did not complete.
- **Untrusted text:** branch names are stored escaped.

**4. Forge checks sit behind a `ForgeReader` protocol, with nothing wired.**

- **The interface:** `athena.supplychain.forge` defines `ForgeReader` with two methods, `workflow_runs(repo)` and `pull_requests(repo)`, plus `check(reader, repo)`. `check` returns `supply-chain` observations and whether the check was complete.
- **`wfx-run-number-gap` (medium):** a missing run number between two listed runs of the same workflow means runs were deleted after they ran. Re-runs share a number. Runs older than the oldest listed are not a gap, because retention trims from the old end.
- **`wfx-probe-pull-request` (high):** a PR whose whitespace-collapsed, case-folded title is `docs: dependency audit notes`, or whose head branch is `wfx-docs`.
- **When a listing fails:** a reader raising `ForgeUnavailable` makes the check partial.
- **What is left:** wiring a real reader is the open item that waits on 1.2. When it lands, the connector implements the two methods and the repository job passes `check(...).observations` to `record_code_scan` under the `supply-chain` kind.

**Not built here**

- **Cloud-side indicators** (Azure federated credentials prefixed `wfx-ci-`, widened AWS trust policies) wait for 5.4.
- **PyPI provenance loss** waits for a machine-readable signal.
- **Network indicators** (the webhook.site exfiltration URL, the wfx-loot C2 addresses) wait for 5.x telemetry, which has nowhere to match them yet.

## Consequences

- **Every place Athena sees Python packages or `.pth` files flags agent-framework 1.26.1 and 1.26.2,** with or without the intel feed.
- **Repository scans make one extra networked sandbox run** (`ls-remote`), limited to the clone's host.
- **`supply-chain` joins every list of code-scan kinds:** the code router's coverage, CycloneDX's non-inventory run kinds, the guidance table and the web panel.
- **A changed workflow is visible for one scan interval as an open finding,** then stays in history. Teams that edit workflows often will see these regularly. That is the intended signal, but it is the obvious tuning point.
