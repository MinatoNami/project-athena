# 0022 — Forge connector and the pull request action

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item 1.2 · [0012](0012-executor-claim-and-recovery.md) · [0014](0014-executor-sealed-credentials-and-egress.md) · [0020](0020-patch-workspace-proposals.md)

---

## Context

ADR 0020 left two pieces of item 1.2 open: dedupe against open pull requests was recorded as unchecked because no forge reader existed, and `forge.open_pull_request` was planned in core but had no executor action. The grant carried only `branch` and `diff_sha256`, which is not enough for the executor to do anything.

## Decision

### Reading open pull requests (core)

- `core/athena/remediation/forge.py` implements `ForgeReader` for GitHub (`/repos/{owner}/{repo}/pulls?state=open`) and GitLab (`/projects/{path}/merge_requests?state=opened`, nested groups allowed). `ATHENA_FORGE_HOSTS` maps a host to `github` or `gitlab`; `github.com` uses `api.github.com`, other GitHub hosts `/api/v3`, GitLab hosts `/api/v4`.
- Requests go through the notify `StdlibTransport` (https only, no redirects, DNS answers vetted as public and pinned for the connection), with a 4 MiB reply cap and the forge timeout. The token is read-only and comes from `ATHENA_FORGE_READ_TOKEN_FILE`; with no token there is no reader.
- Pages of 100 are read up to `ATHENA_FORGE_MAX_PAGES`. A non-200 answer, malformed item, oversized reply or more pages than allowed raises `ForgeUnavailable`. The workspace then records dedupe as `unchecked` with the reason in its evidence and carries on; a partial list never counts as checked. Pull requests from forks are keyed `owner:branch` (GitHub) or `fork:branch` (GitLab) so they never match our own branch.
- The workspace's repository is the normalised clone URL (`host/owner/repo`), so the reader and the executor see the same name whatever the asset's display name is.

### Grant parameters

`forge.open_pull_request` now takes exactly `branch`, `base` (or null for the default branch), `base_commit`, `diff`, `diff_sha256`, `title`, `body`, `egress` and `credentials`. Core builds them in `propose_from_workspace`: the title and body are deterministic functions of the upgrade and finding, `egress` is the forge API host (`api.github.com` for github.com, the host itself for GitHub Enterprise and GitLab), and `credentials` is `forge.<host>`. A workspace without a base commit, or on a host that is not a configured forge, is refused.

The dry-run digest stays ADR 0020's `{action, target, branch, diff_sha256}`. Both planners check that `diff_sha256` is the SHA-256 of `diff`, so the digest binds the diff bytes. Base, base commit, title, body, egress and credentials are bound by the grant signature and by the executor's comparison of the signed parameters with the change record (0012). A core test runs the executor's planner and core's planner on the same parameters and requires equal plans and digests.

### Opening the pull request (executor)

- The action applies the diff itself over the GitHub REST API; no git binary. `executor/athena_executor/patch.py` parses `git diff --full-index` output (regular files only; no binary, rename, symlink, submodule, quoted or `.git` paths) and applies hunks exactly, with no fuzz. Each file's original blob is read at `base_commit` and must hash to the diff's `index` old id; the result must hash to the new id, and the blob the forge stores must have that id.
- Apply builds a tree on the base commit's tree, a commit whose only parent is `base_commit` and whose message ends `Athena-Plan: <plan digest>`, the branch ref, and the pull request (`maintainer_can_modify: false`).
- A branch is ours only when its head commit has that tree, that single parent and that message. Because the tree id is content-addressed, a retry or recovery recomputes it and reuses a branch and pull request it already created, and refuses (`BranchTaken`) a branch or open pull request that holds anything else.
- Verify requires our branch and an open pull request whose head is our commit and whose base is the planned base. Rollback closes open pull requests whose head is our commit and deletes the branch, only if the branch is ours; both tolerate being run again. The action is reversible until the pull request is merged.
- Rollback reports success only when it has confirmed the result. A 404 or 422 answer to the branch deletion is not proof, so the ref is read back and a rollback error is raised if it remains. A merged pull request, or a branch that now holds commits that are not ours, cannot be undone this way and leaves the change `needs_human`.
- Finalization stores the pull request the action opened (number, URL and head commit) in `change_record.applied_reference`, which can be set once. Verification uses it to confirm the merge (0023).
- The token is `forge.<host>` from the sealed store, read through `ApplyContext` during apply, verify and rollback only (0014). All calls tunnel through the executor-egress proxy with the grant id as the proxy user; the action's own client also refuses any host outside the grant's `egress` list, and the plan refuses a grant whose forge API host is not in that list or that names another credential.
- On a GitLab host (`ATHENA_FORGE_HOSTS` says `gitlab`; nested groups allowed) the same plan, digest, egress and credential rules apply. Each file is read at `base_commit` through the files API and must have the diff's old blob id; one `POST /repository/commits` with `start_sha = base_commit` creates the branch and a commit holding `create`, `update` and `delete` actions with the patched contents. GitLab exposes no tree id, so a branch is ours when its head has `base_commit` as its only parent, carries the `Athena-Plan` message, changes exactly the diffed paths (compare API) and holds each file at the diff's new blob id. The merge request is opened from that branch into the base. Verify requires an open merge request whose head is our commit and whose target is the base; rollback closes it and deletes the branch, only when the branch is ours. The token is sent as `PRIVATE-TOKEN`.

## Consequences

- An operator writes a read-only token for the worker to `deploy/secrets/forge_read_token` (GitHub: contents and pull requests read; GitLab: `read_api` scope) and seals a write token as the executor credential `forge.<host>` (GitHub: contents and pull requests write; GitLab: `api` scope with Developer access).
- Grants for pull requests carry the whole diff (at most 1 MB), so the change record, grant and signature include it.
- OSV-Scanner fix guidance in the workspace is still open.
