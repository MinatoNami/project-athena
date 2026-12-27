# Source of `gitleaks.toml`

| Field | Value |
| --- | --- |
| Upstream | https://github.com/betterleaks/betterleaks |
| Release | v1.10.1 (stable; the v2 release candidates are not used) |
| Tag commit | 39d5bdcf34db54e944facac5cf6e8b03db5e2b99 |
| File | `config/betterleaks.toml` at the tag |
| Licence | MIT, copyright (c) 2026 Zachary Rice; full text in `BETTERLEAKS-LICENSE` |
| Imported | 2026-12-21 |

## What was taken

The AI-provider `[[rules]]` blocks (42 rules: Anthropic, OpenAI, Gemini, Groq, Cohere,
Mistral, DeepSeek, xAI, Together, Hugging Face, Replicate, OpenRouter, Perplexity,
LangSmith, Langfuse, Weights & Biases and others). Rule ids, descriptions, regexes and
keywords are unchanged.

## How it was adapted for the pinned gitleaks image

- `[extend] useDefault = true` keeps every gitleaks default rule. A rule here with the same
  id as a default replaces it.
- Betterleaks CEL `filter` expressions became gitleaks `entropy` thresholds (the number in
  the expression; `tokenRatio` terms are dropped). `secretGroup = 1` is explicit.
- `validate` blocks are removed. Live validation sends the secret to a third party, so it is
  an executor action under a grant (plan item 4.2), never part of a scan.
- `confidence`, `prefilter`, `components` and `skipReport` have no gitleaks equivalent and
  are dropped; `langfuse-public-key.1` (a component only rule) is not imported.
- Each rule is tagged `ai-provider` and `betterleaks`.

See `docs/decisions/0036-secret-rules-and-history.md`.
