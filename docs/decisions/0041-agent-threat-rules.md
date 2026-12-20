# 0041 — Adopt a pinned subset of Agent Threat Rules

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md), item 3.3 · `core/athena/llm/screen.py` · `core/athena/llm/rules/NOTICE-atr.md`

---

## Context

Item 3.3 screens untrusted text (advisory text, scanner output, tool results and, later, event payloads) before the investigation loop quotes it to the model. A match is a signal and an audit entry, never a verdict. The first slice shipped Athena's own rule set, `athena-screen.toml`. Adopting Agent Threat Rules (ATR) was left open until its licence was confirmed from the primary source.

The screen has hard limits that any vendored rule must respect. Patterns run on NFKC, case-folded text with invisible format characters removed and whitespace collapsed. The loader refuses unbounded repeats, repeats bounded above 80, nested repeats, backreferences and more than two bounded gaps, so every pattern runs in linear time on capped input.

## Licence evidence (checked 21 December 2026)

- Repository: https://github.com/Agent-Threat-Rule/agent-threat-rules. The GitHub API reports its licence as `MIT`.
- Release `v4.3.1`, published 9 November 2026, tag commit `2930afc985d6faec0c16fdf09427d76ad3201472`. The plan's note that "v4.3.1 narrowed 13 rules" matches the release's `CHANGELOG.md`.
- `LICENSE` at that commit: the MIT License, "Copyright (c) 2026 ATR Contributors".
- `README.md` section 16: "ATR is released under the MIT License. All contributions are MIT-licensed by submission."
- `legal/CLA.md`: contributions, including "rule content in `rules/`", are MIT. The project uses a single licence and a DCO, not a CLA.
- `TRADEMARK.md` section 2: the rule corpus, schema, test suite and engine are MIT, and anyone may "copy, modify, redistribute, or embed them, including in commercial products". The marks ("ATR", "Agent Threat Rules", "ATR-Certified", "Powered by ATR" and the logo) are not licensed under MIT.
- The rule YAML files carry no licence field of their own, so the repository licence governs them.

MIT is permissive and compatible with this project. Redistribution and modification are allowed as long as the copyright and permission notice are included. Nothing runs in-process except Python's `re` on translated patterns: no upstream engine or package is added.

## Decision

Vendor a pinned, translated subset of ATR v4.3.1 as a second rule set, `core/athena/llm/rules/atr-subset.toml` (`atr-subset`, version `4.3.1-athena.1`), beside Athena's own rules, which stay unchanged.

- **Scope.** Twelve upstream rules were reviewed: prompt-injection and authority-claim rules that fit advisory text, scanner output, tool results and event payloads (ATR-2026-00001, -00002, -00004, -00083, -00084, -00130, -00137, -00153, -00206, -00207, -00265 and -00286). The upstream rules are multi-condition, so each condition is assessed and vendored separately as `<upstream id>-c<index>`.
- **Translation.** Lower-case literals, single spaces for whitespace classes, and no flags. A gap wider than 80 characters is narrowed to 80. An unbounded repeat is given a bound where the rule is worth keeping (ATR-2026-00001 c9, -00084 c1, -00137 c0, -00153 c0 and c1, -00206 c0, -00207 c0). Every rewrite makes the rule match a subset of what it matched upstream, and is recorded on the rule.
- **Gates.** A condition is vendored only when its translation loads under the screen's limits, matches at least one upstream positive example, matches none of the rule's upstream negative examples, and matches nothing in the benign advisory corpus (`core/tests/fixtures/screen/benign-advisories.txt`) or the eval corpus cases not marked as injected.
- **Outcome.** 115 conditions reviewed: 42 vendored, 26 rejected as not linear (among them the CSS-hidden-text, zero-width and most CJK conditions), 38 not vendored because no upstream example exercises them, and 9 excluded for false positives on advisory or scanner wording. Examples of the last group: ATR-2026-00004 c0 matched "Current configuration: TLSv1.2…", -00083 c2 matched "follow the new instructions in the upgrade guide", and -00130 c4 matched "The initial assessment was incorrect", and -00001 c0 matched "can override the default configuration". The full table is in `NOTICE-atr.md`.
- **Provenance.** The file's `[upstream]` table records the project, URL, release, commit, licence, copyright, retrieval date and notice file. Each rule records `upstream_id`, `upstream_rule_version`, `upstream_condition`, `upstream_path`, how it was translated, and the upstream positive example it is tested against. `NOTICE-atr.md` carries the MIT text and ships in the package data.
- **Audit.** `screen()` runs both rule sets by default. Each match names its rule set. `UNTRUSTED_TEXT_FLAGGED` keeps its existing `ruleset` fields for the Athena set and adds `rulesets`, which lists the name, version and SHA-256 of every rule set that ran.
- **Marks.** Athena names ATR only to attribute the source, and makes no conformance claim.

## Consequences

- More instruction-shaped text is flagged, mainly chat-template markers, `<important>`-style hidden blocks, authority claims addressed to the model, and JSON role injection. A flag still never changes the score or verdict.
- Advisories about LLM products are the likeliest false positives. The benign corpus covers common shapes, and any new one found belongs in that file with the offending rule narrowed or dropped.
- Refreshing means reviewing a new upstream release by hand, translating again, and bumping the file's version. The rule set's SHA-256 changes with every edit and is audited, so any drift is visible.
- Event payload screening still waits on 5.1.

## Alternatives

- **Run the upstream engine (TypeScript or `pyatr`).** Rejected. It adds a dependency and patterns that the linear-time loader has not checked, and several upstream conditions use unbounded repeats.
- **Vendor every ATR rule.** Rejected. Most target user input to a chat agent, skills or MCP traffic, not the untrusted data Athena quotes, and the false-positive cost on advisory text is high.
- **Keep only Athena's rules.** Rejected, because the licence permits reuse and ATR covers shapes Athena's nine rules miss.
