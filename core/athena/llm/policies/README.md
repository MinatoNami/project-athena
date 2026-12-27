# Investigation policies

These files are the deterministic policy the investigation loop checks before it runs a
tool call or files an evidence request. They are written in
[CEL](https://cel.dev) and evaluated by `athena/llm/cel_policy.py` with
`cel-expr-python` (decision record [0040](../../../../docs/decisions/0040-cel-policy-language.md)).

| File | Checked by | Before |
|---|---|---|
| `tool_call.toml` | `check_tool_call` | every registry tool call |
| `evidence_request.toml` | `check_evidence_request` | every evidence request |

## Format

- `policy` names the file and must match its file name; `version` is a string that
  changes whenever a rule changes.
- `[variables]` declares every input the rules may read, with its type (`string`, `int`,
  `bool`, `dyn`, `list<string>`, `map<string,int>`, `map<string,string>`,
  `map<string,list<string>>`). Python fills each one from the loop's own data: the scope,
  the call ledger and the request as the model sent it. Model-supplied values are `dyn`, so
  the rules check their type themselves.
- `[constants]` gives values for variables that belong to the policy itself, such as the
  argument names it knows.
- Each `[[rule]]` has a `name`, an `expression` that must be true for the request to pass,
  and a `reason`, a CEL string expression evaluated only when the rule denies. Rules run in
  file order; the first that is not true denies.

## Fail closed

- A rule that errors, or returns anything but `true`, denies.
- A reason that errors falls back to a fixed sentence; the denial stands.
- A request beyond the input bounds (32,000 characters or 1,024 values per input, nesting
  deeper than 8, integers outside 64 bits, or non-JSON values) is denied as
  `policy_input` without being evaluated.
- The loader refuses a file that is not valid TOML, has an unknown variable type, a
  duplicate rule, more than 32 rules, an expression longer than 2,000 characters, an
  expression that does not type-check, or a rule whose static type is not `bool`.

## Audit

Every decision carries `policy_version` (`<policy>@<version>`) and `policy_sha256`, the
SHA-256 of the file's bytes. A denied tool call writes both into its `TOOL_CALL_DENIED`
audit entry.
