# 0036 — Secret rules from Betterleaks, and git history scanning

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item 2.5 · [ADR 0030](0030-code-findings-in-the-finding-lifecycle.md)

---

## Context

Repository secret scanning ran the pinned gitleaks image over the working tree only, with gitleaks' built-in rules and `--redact`. Item 2.5 asks for three things: rules refreshed from Betterleaks (MIT), including its AI-provider rules; git history as well as the working tree, so that M7 can later open a rotation workflow for a secret that is only in history; and live validation, which sends a secret to a third party and so belongs to the executor under a grant (4.2), not to a scan.

Betterleaks v1.10.1 is the stable release (v2 is a release candidate). Its `config/betterleaks.toml` is a superset of the gitleaks schema: rules carry CEL `filter` and `validate` expressions, `confidence`, `components` and `skipReport`, and the file has global CEL `prefilter`/`filter` blocks. The pinned gitleaks image does not evaluate any of these.

## Decision

**Vendor the AI-provider rules, ported to the gitleaks schema, on top of the gitleaks defaults.** `core/athena/scanners/rules/gitleaks.toml` sets `[extend] useDefault = true` and adds the 42 Betterleaks v1.10.1 AI-provider rules, with ids, descriptions, regexes and keywords unchanged. Each CEL entropy filter becomes a gitleaks `entropy` threshold; `validate`, `confidence`, `components` and `skipReport` are dropped; the component-only `langfuse-public-key.1` is not imported. The upstream tag commit, the adaptations and the MIT licence sit beside the file (`SOURCE.md`, `BETTERLEAKS-LICENSE`). We do not vendor the whole Betterleaks file: its non-AI rules largely duplicate the gitleaks defaults already in the pinned image, and most of the file's precision comes from CEL that gitleaks would silently ignore.

**The rules reach the sandbox as data on a read-only mount.** The worker copies the file into a `secretrules-<hex>` scratch directory in the work volume, the scanner reads it through the existing read-only `/scan` mount with `--config`, and the scratch is removed afterwards. Tests parse it as TOML, check it holds only gitleaks fields (no `validate`), and match synthetic keys against representative rules.

**History is scanned with gitleaks `git` mode over a deepened clone.** The clone stays `--depth 1`; before the code scans the worker asks git whether the checkout is shallow and, if so, runs `git fetch --unshallow` in the git sandbox through the egress proxy under the clone allowlist. History hits already present in the working tree (same rule and secret hash; or same rule, path and entropy when either side has no value to hash) are dropped. The remaining hits are grouped per secret and raised as `secret` observations with `in_history: true`, the earliest commit SHA, its author time, path and line, a commit count and up to ten occurrences. Author names, emails and commit messages are not stored. Identity is a hash of rule, path, earliest commit, entropy and the secret's HMAC, so it survives rescans and keeps apart two secrets that entered in the same commit, file and entropy.

**Partial is never clean.** If the clone cannot be deepened, or the history scan fails, the gitleaks run is recorded as `partial` with the working-tree hits (and any history hits found), so no secret finding is resolved by that run.

**Values are never stored.** `--redact` is no longer passed, so gitleaks reports the value to the worker; the parser keeps only an HMAC-SHA256 of it (keyed with the master key, domain-separated) and a preview of at most the first four characters plus the length. `Match`, `Secret`, author and message fields are discarded.

**Live validation is not built here.** It is an executor action under a grant (4.2, Phase 4).

## Consequences

- AI-provider keys from Anthropic, OpenAI, Gemini, Groq, xAI, Together, Hugging Face, OpenRouter, LangSmith and others are detected with the current Betterleaks patterns; a Betterleaks rule with the same id as a gitleaks default replaces it.
- Without the CEL filters and `tokenRatio`, some rules are a little noisier than in Betterleaks.
- A rescan after a master-key rotation changes `secret_hash`. Working-tree findings keep their identity. History findings get a new one: the old findings resolve and the same secrets are raised again, without any triage recorded on the old ones.
- History is the cloned branch's history (the clone is `--single-branch`); other branches are not searched.
- Deepening needs network egress for the clone host and time proportional to the repository's history.
