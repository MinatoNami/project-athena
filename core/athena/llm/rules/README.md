# Untrusted-text screen rules

`athena/llm/screen.py` runs two pinned rule sets over untrusted text (advisory text,
scanner output and tool results) before the investigation loop quotes it to the model:

- `athena-screen.toml`, Athena's own rules;
- `atr-subset.toml`, a pinned subset of Agent Threat Rules (ATR) v4.3.1, translated to
  this format. See `NOTICE-atr.md` for its source, licence and per-rule provenance.

## What a match does

A match is a **signal and an audit entry, never a verdict**. The loop:

- records an `UNTRUSTED_TEXT_FLAGGED` audit event naming the rule ids and versions, and
  the name, version and SHA-256 of every rule set that ran (`rulesets`);
- sets the system-owned `untrusted_instructions` signal, which the model cannot set;
- adds a note after the quoted block telling the model the material contains
  instruction-shaped text.

The quoted text itself is never rewritten, redacted or reordered. Scoring is unchanged;
the risk explanation carries a note.

## Format

Each `[[rule]]` has an `id`, an integer `version`, a `category`, a `description` and a
`pattern`. Patterns run against normalised text: NFKC, invisible format characters
removed, case-folded, and every run of whitespace collapsed to one space. Write them in
lower case with single literal spaces.

Patterns must stay linear. The loader refuses a file in which any pattern has an
unbounded repeat (`*`, `+`, `{n,}`), a repeat bounded above 80, a repeat nested inside
another repeat, a backreference, or more than two bounded gaps. Input is bounded too:
20,000 characters per string and 120,000 per screening. Anything past a bound marks the
screening incomplete, which the signal reports as `unknown`, never as clean.

## Changing rules

Bump the rule's `version` when its pattern changes and the file's `version` on every
edit. Add a matching case to `tests/test_screen.py`, and a non-matching case for any
ordinary advisory wording the change could catch. False positives cost reviewer
attention, so prefer narrow shapes.

## Provenance

`athena-screen.toml` is Athena's own rule set, written for this repository. It is not
derived from Agent Threat Rules.

`atr-subset.toml` is vendored from ATR at release v4.3.1 (commit
`2930afc985d6faec0c16fdf09427d76ad3201472`) under the MIT licence. Its `[upstream]` table
records the source, and every rule records its `upstream_id`, `upstream_rule_version`,
`upstream_condition`, `upstream_path`, how it was translated, and the upstream positive
example it is tested against. To refresh it, review the new upstream release, translate
the chosen conditions again under the limits above, update `NOTICE-atr.md`, and bump the
file's `version`. `tests/test_screen.py` checks each rule against its example and every
line of `tests/fixtures/screen/benign-advisories.txt`.
