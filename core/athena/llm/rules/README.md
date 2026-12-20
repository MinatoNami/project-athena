# Untrusted-text screen rules

`athena-screen.toml` is the rule set `athena/llm/screen.py` runs over untrusted text
(advisory text, scanner output and tool results) before the investigation loop quotes
it to the model.

## What a match does

A match is a **signal and an audit entry, never a verdict**. The loop:

- records an `UNTRUSTED_TEXT_FLAGGED` audit event naming the rule ids, versions, the
  rule-set version and the SHA-256 of this file;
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

This is Athena's own initial rule set, written for this repository. It is not derived
from Agent Threat Rules (ATR). Adopting a pinned ATR subset is still open: it needs the
licence confirmed and each vendored rule attributed here, with its upstream id and
version, before it is copied in.
