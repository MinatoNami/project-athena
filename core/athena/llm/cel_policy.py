from __future__ import annotations

import hashlib
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

from cel_expr_python import cel
from cel_expr_python.ext import ext_lists, ext_strings

POLICIES_DIR = Path(__file__).parent / "policies"

MAX_POLICY_BYTES = 64_000
MAX_RULES = 32
MAX_EXPRESSION_CHARS = 2_000
MAX_INPUT_CHARS = 32_000
MAX_INPUT_DEPTH = 8
MAX_INPUT_ITEMS = 1_024
MAX_REASON_CHARS = 1_000
MAX_INT = 2**63 - 1

INPUT_RULE = "policy_input"


class PolicyError(ValueError):
    pass


class InputTooLarge(ValueError):
    pass


_SCALAR_TYPES = {
    "string": cel.Type.STRING,
    "int": cel.Type.INT,
    "bool": cel.Type.BOOL,
    "dyn": cel.Type.DYN,
    "list<string>": cel.Type.List(cel.Type.STRING),
    "map<string,int>": cel.Type.Map(cel.Type.STRING, cel.Type.INT),
    "map<string,string>": cel.Type.Map(cel.Type.STRING, cel.Type.STRING),
    "map<string,list<string>>": cel.Type.Map(cel.Type.STRING, cel.Type.List(cel.Type.STRING)),
}


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    rule: str
    reason: str


@dataclass(frozen=True)
class CompiledRule:
    name: str
    expression: str
    reason_expression: str
    check: Any
    reason: Any


@dataclass(frozen=True)
class Policy:
    name: str
    version: str
    sha256: str
    variables: Mapping[str, str]
    constants: Mapping[str, Any]
    rules: tuple[CompiledRule, ...]

    def evaluate(self, inputs: Mapping[str, Any]) -> Verdict:
        if set(inputs) != set(self.variables) - set(self.constants):
            raise PolicyError(f"{self.name}: inputs do not match the declared variables")
        try:
            data = {key: bounded(value) for key, value in inputs.items()}
        except InputTooLarge as exc:
            return Verdict(
                False, INPUT_RULE, f"the request is outside what the policy evaluates: {exc}"
            )
        data.update(self.constants)
        for rule in self.rules:
            if _passes(rule.check, data):
                continue
            return Verdict(False, rule.name, _reason(rule, data))
        return Verdict(True, "", "")


def _passes(expression: Any, data: dict[str, Any]) -> bool:
    try:
        value = expression.eval(data=data)
        return value.type() == cel.Type.BOOL and value.value() is True
    except Exception:  # noqa: BLE001
        return False


def _reason(rule: CompiledRule, data: dict[str, Any]) -> str:
    fallback = f"policy rule {rule.name} did not allow the request"
    try:
        value = rule.reason.eval(data=data)
    except Exception:  # noqa: BLE001
        return fallback
    if value.type() != cel.Type.STRING:
        return fallback
    return str(value.value())[:MAX_REASON_CHARS]


def bounded(value: Any) -> Any:
    budget = [MAX_INPUT_CHARS, MAX_INPUT_ITEMS]
    return _copy(value, 0, budget)


def _spend(budget: list[int], chars: int) -> None:
    budget[0] -= chars
    budget[1] -= 1
    if budget[0] < 0:
        raise InputTooLarge(f"more than {MAX_INPUT_CHARS} characters")
    if budget[1] < 0:
        raise InputTooLarge(f"more than {MAX_INPUT_ITEMS} values")


def _copy(value: Any, depth: int, budget: list[int]) -> Any:
    if depth > MAX_INPUT_DEPTH:
        raise InputTooLarge(f"nested deeper than {MAX_INPUT_DEPTH}")
    if value is None or isinstance(value, bool):
        _spend(budget, 1)
        return value
    if isinstance(value, int):
        if not -MAX_INT - 1 <= value <= MAX_INT:
            raise InputTooLarge("an integer outside 64 bits")
        _spend(budget, 1)
        return value
    if isinstance(value, float):
        _spend(budget, 1)
        return value
    if isinstance(value, str):
        _spend(budget, len(value))
        return value
    if isinstance(value, (list, tuple, frozenset, set)):
        _spend(budget, 1)
        items = sorted(value, key=repr) if isinstance(value, (set, frozenset)) else value
        return [_copy(item, depth + 1, budget) for item in items]
    if isinstance(value, Mapping):
        _spend(budget, 1)
        copied: dict[Any, Any] = {}
        for key, item in value.items():
            if not isinstance(key, (str, int, bool)):
                raise InputTooLarge("a map key that is not a string, integer or boolean")
            copied[_copy(key, depth + 1, budget)] = _copy(item, depth + 1, budget)
        return copied
    raise InputTooLarge(f"a value of type {type(value).__name__}")


def _environment(variables: Mapping[str, str]) -> Any:
    return cel.NewEnv(
        variables={name: _SCALAR_TYPES[kind] for name, kind in variables.items()},
        extensions=[ext_strings.ExtStrings(), ext_lists.ExtLists()],
    )


def _compile(env: Any, source: Any, *, what: str, want: Any) -> Any:
    if not isinstance(source, str) or not source.strip():
        raise PolicyError(f"{what}: needs a CEL expression")
    if len(source) > MAX_EXPRESSION_CHARS:
        raise PolicyError(f"{what}: longer than {MAX_EXPRESSION_CHARS} characters")
    try:
        compiled = env.compile(source)
    except Exception as exc:  # noqa: BLE001
        raise PolicyError(f"{what}: does not compile: {exc}") from exc
    returns = compiled.return_type()
    if returns not in (want, cel.Type.DYN):
        raise PolicyError(f"{what}: returns {returns}, not {want}")
    return compiled


def _constant(name: str, kind: str, value: Any) -> Any:
    checks = {
        "string": lambda v: isinstance(v, str),
        "int": lambda v: isinstance(v, int) and not isinstance(v, bool),
        "bool": lambda v: isinstance(v, bool),
        "list<string>": lambda v: isinstance(v, list) and all(isinstance(i, str) for i in v),
        "map<string,string>": lambda v: (
            isinstance(v, dict)
            and all(isinstance(k, str) and isinstance(i, str) for k, i in v.items())
        ),
    }
    if kind not in checks or not checks[kind](value):
        raise PolicyError(f"constant {name} is not a {kind}")
    return value


def parse_policy(raw: bytes, *, expected: str | None = None) -> Policy:
    if len(raw) > MAX_POLICY_BYTES:
        raise PolicyError(f"policy file is larger than {MAX_POLICY_BYTES} bytes")
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"policy file is not valid TOML: {exc}") from exc
    name, version = data.get("policy"), data.get("version")
    if not isinstance(name, str) or not isinstance(version, str) or not version:
        raise PolicyError("policy file needs a policy name and version")
    if expected is not None and name != expected:
        raise PolicyError(f"expected policy {expected!r}, found {name!r}")
    variables = data.get("variables")
    if not isinstance(variables, dict) or not variables:
        raise PolicyError(f"{name}: needs a [variables] table")
    for var, kind in variables.items():
        if kind not in _SCALAR_TYPES:
            raise PolicyError(f"{name}: variable {var} has unknown type {kind!r}")
    raw_constants = data.get("constants") or {}
    if not isinstance(raw_constants, dict):
        raise PolicyError(f"{name}: [constants] must be a table")
    constants: dict[str, Any] = {}
    for const, value in raw_constants.items():
        if const not in variables:
            raise PolicyError(f"{name}: constant {const} is not a declared variable")
        constants[const] = _constant(const, variables[const], value)
    env = _environment(variables)
    entries = data.get("rule") or []
    if not entries:
        raise PolicyError(f"{name}: holds no rules")
    if len(entries) > MAX_RULES:
        raise PolicyError(f"{name}: more than {MAX_RULES} rules")
    rules: list[CompiledRule] = []
    seen: set[str] = set()
    for entry in entries:
        rule_name = entry.get("name")
        if not isinstance(rule_name, str) or not rule_name:
            raise PolicyError(f"{name}: every rule needs a name")
        if rule_name in seen:
            raise PolicyError(f"{name}: duplicate rule {rule_name}")
        seen.add(rule_name)
        expression, reason = entry.get("expression"), entry.get("reason")
        rules.append(
            CompiledRule(
                name=rule_name,
                expression=expression,
                reason_expression=reason,
                check=_compile(env, expression, what=rule_name, want=cel.Type.BOOL),
                reason=_compile(env, reason, what=f"{rule_name} reason", want=cel.Type.STRING),
            )
        )
    return Policy(
        name=name,
        version=version,
        sha256=hashlib.sha256(raw).hexdigest(),
        variables=dict(variables),
        constants=constants,
        rules=tuple(rules),
    )


@cache
def load_policy(name: str) -> Policy:
    return parse_policy((POLICIES_DIR / f"{name}.toml").read_bytes(), expected=name)
