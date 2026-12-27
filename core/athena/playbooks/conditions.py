from __future__ import annotations

from collections.abc import Mapping
from functools import cache
from typing import Any

from cel_expr_python import cel
from cel_expr_python.ext import ext_lists, ext_strings

from athena.llm.cel_policy import MAX_EXPRESSION_CHARS, InputTooLarge, bounded


class ConditionError(ValueError):
    pass


@cache
def _environment() -> Any:
    shape = cel.Type.Map(cel.Type.STRING, cel.Type.DYN)
    return cel.NewEnv(
        variables={"finding": shape, "steps": shape},
        extensions=[ext_strings.ExtStrings(), ext_lists.ExtLists()],
    )


def compile_condition(source: Any) -> Any:
    if not isinstance(source, str) or not source.strip():
        raise ConditionError("a condition needs a CEL expression")
    if len(source) > MAX_EXPRESSION_CHARS:
        raise ConditionError(f"a condition is longer than {MAX_EXPRESSION_CHARS} characters")
    try:
        compiled = _environment().compile(source)
    except Exception as exc:  # noqa: BLE001
        raise ConditionError(f"the condition does not compile: {exc}") from exc
    if compiled.return_type() not in (cel.Type.BOOL, cel.Type.DYN):
        raise ConditionError(f"the condition returns {compiled.return_type()}, not bool")
    return compiled


def evaluate(compiled: Any, *, finding: Mapping[str, Any], steps: Mapping[str, Any]) -> bool:
    try:
        data = {"finding": bounded(finding), "steps": bounded(steps)}
    except InputTooLarge as exc:
        raise ConditionError(f"the condition input is too large: {exc}") from exc
    try:
        value = compiled.eval(data=data)
    except Exception as exc:  # noqa: BLE001
        raise ConditionError(f"the condition did not evaluate: {exc}") from exc
    if value.type() != cel.Type.BOOL:
        raise ConditionError(f"the condition did not give a boolean: {value.value()}"[:500])
    return value.value() is True
