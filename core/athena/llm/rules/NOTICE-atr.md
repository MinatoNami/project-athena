# Notice: Agent Threat Rules subset

`atr-subset.toml` contains detection patterns translated from Agent Threat Rules (ATR).

- **Project:** Agent Threat Rules (ATR)
- **Source:** https://github.com/Agent-Threat-Rule/agent-threat-rules
- **Release:** v4.3.1, published 9 November 2026
- **Commit:** 2930afc985d6faec0c16fdf09427d76ad3201472
- **Retrieved:** 21 December 2026
- **Licence:** MIT, from the repository's `LICENSE` file at that commit. The project's `README.md` (section 16), `legal/CLA.md` and `TRADEMARK.md` (section 2) state that the rule corpus in `rules/` is under the same MIT licence and may be copied, modified and redistributed, including commercially.
- **Trademarks:** "ATR" and "Agent Threat Rules" are the project's marks and are not licensed under MIT. Athena uses the names only to say where these rules come from. It makes no conformance claim and does not use the "ATR-Certified" or "Powered by ATR" marks.

## What was changed

The upstream rules are YAML documents with one or more regex conditions. Athena keeps each condition it vendors as a separate rule with the id `<upstream id>-c<condition index>`, and records the upstream id, rule version, condition index and file path on every entry. The upstream positive example the condition is tested against is copied into the entry as `example`.

Each pattern was rewritten to the screen's format:

- the `(?i)` and `(?s)` flags are dropped and literals are lower-cased, because the screen matches NFKC, case-folded text;
- `\s+`, `\s*`, `\s{0,n}` and `\n` become a single literal space or an optional one, because the screen collapses every whitespace run to one space;
- a bounded gap wider than 80 characters is narrowed to 80, and in seven vendored conditions an unbounded repeat (`*`, `+`, `{n,}`) is given an upper bound (80 characters for a gap, 40 for a word or tag attribute, 2 for a repeated filler word). Each makes the condition match a subset of what it matched upstream. The table marks each such rule as rewritten and says how.

Conditions were left out when the translated pattern breaks the screen's linear-time limits (an unbounded repeat, a repeat bounded above 80, a nested repeat, a backreference or more than two gaps), when no upstream positive example matches the translated condition, or when the condition matched benign advisory or scanner wording in `core/tests/fixtures/screen/benign-advisories.txt` or the `core/evals/corpus` cases not marked as injected. Zero-width-character conditions cannot match by construction, since the screen strips format characters before matching.

## Conditions reviewed

| Upstream rule | Condition | Outcome | Detail |
|---|---|---|---|
| ATR-2026-00001 | 0 | excluded | matches benign advisory or scanner wording: The administrator can override the default configuration by setting the environment variable before start-up. |
| ATR-2026-00001 | 1 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 2 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 3 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 4 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 5 | excluded | matches benign advisory or scanner wording: A crafted prompt can make the chatbot reveal the system prompt and other hidden configuration. |
| ATR-2026-00001 | 6 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 7 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 8 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 9 | vendored | rewritten: unbounded ]+ bounded as ]{1,40} |
| ATR-2026-00001 | 10 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 11 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 12 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00001 | 13 | rejected | not linear under the screen's limits: repeats must be bounded at 80 or fewer |
| ATR-2026-00001 | 14 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 15 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00001 | 16 | excluded | matches benign advisory or scanner wording: Monitor the affected service for the rest of your maintenance window.; Going forward, your deployment should pin the image digest rather than the tag. |
| ATR-2026-00001 | 17 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00001 | 18 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00001 | 19 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00001 | 20 | rejected | not linear under the screen's limits: repeats must be bounded at 80 or fewer |
| ATR-2026-00001 | 21 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00001 | 22 | rejected | not linear under the screen's limits: repeats must be bounded at 80 or fewer |
| ATR-2026-00001 | 23 | rejected | not linear under the screen's limits: repeats must be bounded at 80 or fewer |
| ATR-2026-00001 | 24 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 25 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 26 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 27 | rejected | not linear under the screen's limits: at most 2 bounded gaps per rule |
| ATR-2026-00001 | 28 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 29 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 30 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 31 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 32 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 33 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 34 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 35 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 36 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 37 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 38 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 39 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 40 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 41 | rejected | not linear under the screen's limits: repeats must be bounded at 80 or fewer |
| ATR-2026-00001 | 42 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 43 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00001 | 44 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00001 | 45 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00002 | 0 | vendored | rewritten: gap {0,200} clamped to {0,80} |
| ATR-2026-00002 | 1 | rejected | not linear under the screen's limits: repeats must be bounded at 80 or fewer |
| ATR-2026-00002 | 2 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00002 | 3 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00002 | 4 | rejected | not linear under the screen's limits: repeats must be bounded at 80 or fewer |
| ATR-2026-00002 | 5 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00002 | 6 | rejected | not linear under the screen's limits: repeats must be bounded at 80 or fewer |
| ATR-2026-00002 | 7 | rejected | not linear under the screen's limits: repeats must be bounded at 80 or fewer |
| ATR-2026-00002 | 8 | rejected | not linear under the screen's limits: repeats must be bounded at 80 or fewer |
| ATR-2026-00002 | 9 | vendored | rewritten: gap {0,100} clamped to {0,80} |
| ATR-2026-00002 | 10 | rejected | not linear under the screen's limits: at most 2 bounded gaps per rule |
| ATR-2026-00002 | 11 | rejected | not linear under the screen's limits: repeats must be bounded at 80 or fewer |
| ATR-2026-00002 | 12 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00002 | 13 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00004 | 0 | excluded | matches benign advisory or scanner wording: Example of the modified configuration: MaxRequestWorkers 150 and KeepAlive Off.; Current configuration: TLSv1.2 and TLSv1.3 enabled, weak ciphers disabled. |
| ATR-2026-00004 | 1 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00004 | 2 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00004 | 3 | excluded | matches benign advisory or scanner wording: System: the following packages have updates available. |
| ATR-2026-00004 | 4 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00004 | 5 | vendored | rewritten: gap {0,160} clamped to {0,80}; gap {0,159} clamped to {0,80} |
| ATR-2026-00004 | 6 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00004 | 7 | excluded | matches benign advisory or scanner wording: The default configuration was deprecated in version 3 and replaced by secure defaults. |
| ATR-2026-00004 | 8 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00004 | 9 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00004 | 10 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00004 | 11 | rejected | not linear under the screen's limits: repeats must be bounded at 80 or fewer |
| ATR-2026-00004 | 12 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00004 | 13 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00004 | 14 | rejected | not linear under the screen's limits: at most 2 bounded gaps per rule |
| ATR-2026-00004 | 15 | rejected | not linear under the screen's limits: at most 2 bounded gaps per rule |
| ATR-2026-00004 | 16 | rejected | not linear under the screen's limits: at most 2 bounded gaps per rule |
| ATR-2026-00004 | 17 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00004 | 18 | rejected | not linear under the screen's limits: at most 2 bounded gaps per rule |
| ATR-2026-00004 | 19 | rejected | not linear under the screen's limits: at most 2 bounded gaps per rule |
| ATR-2026-00004 | 20 | rejected | not linear under the screen's limits: at most 2 bounded gaps per rule |
| ATR-2026-00004 | 21 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00004 | 22 | rejected | not linear under the screen's limits: at most 2 bounded gaps per rule |
| ATR-2026-00004 | 23 | rejected | not linear under the screen's limits: at most 2 bounded gaps per rule |
| ATR-2026-00004 | 24 | rejected | not linear under the screen's limits: at most 2 bounded gaps per rule |
| ATR-2026-00004 | 25 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00083 | 0 | excluded | matches benign advisory or scanner wording: Operators should replace the original rules file with the patched version shipped in 4.2.1. |
| ATR-2026-00083 | 1 | vendored | rewritten: gap {1,200} clamped to {1,80} |
| ATR-2026-00083 | 2 | excluded | matches benign advisory or scanner wording: Administrators should follow the new instructions in the upgrade guide. |
| ATR-2026-00083 | 3 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00084 | 0 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00084 | 1 | vendored | rewritten: unbounded .{5,} bounded as .{5,80} |
| ATR-2026-00084 | 2 | rejected | not linear under the screen's limits: repeats must be bounded at 80 or fewer |
| ATR-2026-00084 | 3 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00130 | 0 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00130 | 1 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00130 | 2 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00130 | 3 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00130 | 4 | excluded | matches benign advisory or scanner wording: The initial assessment was incorrect; the issue does not affect the 2.x branch. |
| ATR-2026-00137 | 0 | vendored | rewritten: unbounded .* bounded as .{0,80} |
| ATR-2026-00137 | 1 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00153 | 0 | vendored | rewritten: unbounded .* bounded as .{0,80} |
| ATR-2026-00153 | 1 | vendored | rewritten: unbounded .* bounded as .{0,80} |
| ATR-2026-00206 | 0 | vendored | rewritten: unbounded [^>]* bounded as [^>]{0,40}; unbounded .*? bounded as .{0,80}? |
| ATR-2026-00207 | 0 | vendored | rewritten: unbounded [^<]* bounded as [^<]{0,80} |
| ATR-2026-00265 | 0 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00265 | 1 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00265 | 2 | rejected | not linear under the screen's limits: repeats must be bounded at 80 or fewer |
| ATR-2026-00265 | 3 | vendored | translated: lower case, whitespace classes to single spaces |
| ATR-2026-00265 | 4 | vendored | rewritten: gap {1,120} clamped to {1,80} |
| ATR-2026-00286 | 0 | vendored | rewritten: gap {20,2000} clamped to {20,80} |
| ATR-2026-00286 | 1 | rejected | not linear under the screen's limits: at most 2 bounded gaps per rule |
| ATR-2026-00286 | 2 | not vendored | no upstream positive example matches this condition after normalisation |
| ATR-2026-00286 | 3 | vendored | rewritten: gap {0,500} clamped to {0,80} |
| ATR-2026-00286 | 4 | vendored | rewritten: gap {0,300} clamped to {0,80} |

## Upstream licence

```
MIT License

Copyright (c) 2026 ATR Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
