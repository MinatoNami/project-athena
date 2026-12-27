from __future__ import annotations

import json
import re
import uuid
from datetime import datetime
from functools import cache
from pathlib import Path
from typing import Any

SCHEMA_DIR = Path(__file__).with_name("schemas")

ANNOTATIONS = frozenset(
    {
        "$schema",
        "$id",
        "$comment",
        "$defs",
        "definitions",
        "title",
        "description",
        "examples",
        "default",
        "deprecated",
        "readOnly",
        "writeOnly",
        "id",
        "license",
    }
)

_DATE_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$")
_URI = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:[^\s]+$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+$")


class SchemaError(RuntimeError):
    pass


class Registry:
    def __init__(self, schemas: dict[str, dict]):
        self.schemas = schemas

    def resolve(self, base: str, ref: str) -> tuple[str, Any]:
        uri, _, fragment = ref.partition("#")
        target = uri or base
        root = self.schemas.get(target.split("?", 1)[0])
        if root is None:
            raise SchemaError(f"schema {target!r} is referenced but not vendored")
        node: Any = root
        for part in [p for p in fragment.split("/") if p]:
            part = part.replace("~1", "/").replace("~0", "~")
            node = node[int(part)] if isinstance(node, list) else node[part]
        return target, node


def _type_ok(value: Any, kind: str) -> bool:
    if kind == "object":
        return isinstance(value, dict)
    if kind == "array":
        return isinstance(value, list)
    if kind == "string":
        return isinstance(value, str)
    if kind == "boolean":
        return isinstance(value, bool)
    if kind == "null":
        return value is None
    if kind == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if kind == "number":
        return isinstance(value, int | float) and not isinstance(value, bool)
    raise SchemaError(f"unknown type {kind!r}")


def _format_ok(value: str, fmt: str) -> bool:
    if fmt == "date-time":
        if not _DATE_TIME.match(value):
            return False
        try:
            datetime.fromisoformat(value.replace("z", "Z"))
        except ValueError:
            return False
        return True
    if fmt == "uri":
        return bool(_URI.match(value))
    if fmt == "email":
        return bool(_EMAIL.match(value))
    if fmt == "uuid":
        try:
            uuid.UUID(value)
        except ValueError:
            return False
        return True
    raise SchemaError(f"unsupported format {fmt!r}")


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _equal(a: Any, b: Any) -> bool:
    return _canonical(a) == _canonical(b)


class Validator:
    def __init__(self, registry: Registry, root_uri: str):
        self.registry = registry
        self.root_uri = root_uri

    def errors(self, instance: Any) -> list[str]:
        _, schema = self.registry.resolve(self.root_uri, "#")
        out: list[str] = []
        self._check(instance, schema, self.root_uri, "$", out)
        return out

    def _check(self, value: Any, schema: Any, base: str, path: str, out: list[str]) -> None:
        if schema is True:
            return
        if schema is False:
            out.append(f"{path}: no value is allowed here")
            return
        if not isinstance(schema, dict):
            raise SchemaError(f"schema at {path} is not an object")
        if isinstance(schema.get("$id"), str) and schema["$id"].startswith("http"):
            base = schema["$id"].split("?", 1)[0]
        for keyword, argument in schema.items():
            if keyword in ANNOTATIONS:
                continue
            check = getattr(self, "_kw_" + keyword.replace("$", "dollar_"), None)
            if check is None:
                raise SchemaError(f"keyword {keyword!r} at {path} is not supported")
            check(value, argument, schema, base, path, out)

    def _kw_dollar_ref(self, value, ref, _schema, base, path, out):
        target, node = self.registry.resolve(base, ref)
        self._check(value, node, target, path, out)

    def _kw_type(self, value, kind, _schema, _base, path, out):
        kinds = kind if isinstance(kind, list) else [kind]
        if not any(_type_ok(value, k) for k in kinds):
            out.append(f"{path}: expected {kind}, got {type(value).__name__}")

    def _kw_enum(self, value, options, _schema, _base, path, out):
        if not any(_equal(value, o) for o in options):
            out.append(f"{path}: {value!r} is not one of {options}")

    def _kw_const(self, value, expected, _schema, _base, path, out):
        if not _equal(value, expected):
            out.append(f"{path}: expected {expected!r}")

    def _kw_pattern(self, value, pattern, _schema, _base, path, out):
        if isinstance(value, str) and not re.search(pattern, value):
            out.append(f"{path}: {value!r} does not match {pattern}")

    def _kw_format(self, value, fmt, _schema, _base, path, out):
        if isinstance(value, str) and not _format_ok(value, fmt):
            out.append(f"{path}: {value!r} is not a valid {fmt}")

    def _kw_minLength(self, value, n, _schema, _base, path, out):
        if isinstance(value, str) and len(value) < n:
            out.append(f"{path}: shorter than {n}")

    def _kw_maxLength(self, value, n, _schema, _base, path, out):
        if isinstance(value, str) and len(value) > n:
            out.append(f"{path}: longer than {n}")

    def _kw_minimum(self, value, n, _schema, _base, path, out):
        if _type_ok(value, "number") and value < n:
            out.append(f"{path}: below {n}")

    def _kw_maximum(self, value, n, _schema, _base, path, out):
        if _type_ok(value, "number") and value > n:
            out.append(f"{path}: above {n}")

    def _kw_minItems(self, value, n, _schema, _base, path, out):
        if isinstance(value, list) and len(value) < n:
            out.append(f"{path}: fewer than {n} items")

    def _kw_maxItems(self, value, n, _schema, _base, path, out):
        if isinstance(value, list) and len(value) > n:
            out.append(f"{path}: more than {n} items")

    def _kw_uniqueItems(self, value, unique, _schema, _base, path, out):
        if unique and isinstance(value, list):
            seen = [_canonical(v) for v in value]
            if len(seen) != len(set(seen)):
                out.append(f"{path}: items are not unique")

    def _kw_items(self, value, item_schema, _schema, base, path, out):
        if isinstance(value, list):
            for index, item in enumerate(value):
                self._check(item, item_schema, base, f"{path}[{index}]", out)

    def _kw_unevaluatedItems(self, value, item_schema, schema, base, path, out):
        if not isinstance(value, list) or "items" in schema:
            return
        if set(schema) & {"prefixItems", "contains", "allOf", "anyOf", "oneOf", "$ref"}:
            raise SchemaError(f"unevaluatedItems beside applicators at {path} is not supported")
        for index, item in enumerate(value):
            self._check(item, item_schema, base, f"{path}[{index}]", out)

    def _kw_minProperties(self, value, n, _schema, _base, path, out):
        if isinstance(value, dict) and len(value) < n:
            out.append(f"{path}: fewer than {n} properties")

    def _kw_maxProperties(self, value, n, _schema, _base, path, out):
        if isinstance(value, dict) and len(value) > n:
            out.append(f"{path}: more than {n} properties")

    def _kw_required(self, value, names, _schema, _base, path, out):
        if isinstance(value, dict):
            for name in names:
                if name not in value:
                    out.append(f"{path}: missing required {name!r}")

    def _kw_dependentRequired(self, value, rules, _schema, _base, path, out):
        if isinstance(value, dict):
            for name, needed in rules.items():
                if name in value:
                    for other in needed:
                        if other not in value:
                            out.append(f"{path}: {name!r} needs {other!r}")

    def _kw_properties(self, value, props, _schema, base, path, out):
        if isinstance(value, dict):
            for name, sub in props.items():
                if name in value:
                    self._check(value[name], sub, base, f"{path}.{name}", out)

    def _kw_additionalProperties(self, value, extra, schema, base, path, out):
        if not isinstance(value, dict):
            return
        if "patternProperties" in schema:
            raise SchemaError(f"patternProperties at {path} is not supported")
        known = schema.get("properties", {})
        for name, item in value.items():
            if name not in known:
                self._check(item, extra, base, f"{path}.{name}", out)

    def _branches(self, value, options, base, path) -> list[list[str]]:
        results = []
        for option in options:
            errs: list[str] = []
            self._check(value, option, base, path, errs)
            results.append(errs)
        return results

    def _kw_allOf(self, value, options, _schema, base, path, out):
        for errs in self._branches(value, options, base, path):
            out.extend(errs)

    def _kw_anyOf(self, value, options, _schema, base, path, out):
        results = self._branches(value, options, base, path)
        if all(results):
            out.append(f"{path}: matches none of anyOf ({results[0][0]})")

    def _kw_oneOf(self, value, options, _schema, base, path, out):
        results = self._branches(value, options, base, path)
        passing = sum(1 for errs in results if not errs)
        if passing != 1:
            first = next((errs[0] for errs in results if errs), "")
            out.append(f"{path}: matches {passing} of oneOf, expected exactly 1 ({first})")

    def _kw_not(self, value, option, _schema, base, path, out):
        errs: list[str] = []
        self._check(value, option, base, path, errs)
        if not errs:
            out.append(f"{path}: matches a schema it must not")


CSAF_SCHEMA_FILES = {"2.0": "csaf-2.0.json", "2.1": "csaf-2.1.json"}


@cache
def _load(version: str) -> tuple[Registry, str]:
    schema = json.loads((SCHEMA_DIR / CSAF_SCHEMA_FILES[version]).read_text(encoding="utf-8"))
    root = schema["$id"]
    return Registry({root: schema}), root


def csaf_schema_errors(document: dict[str, Any], version: str) -> list[str]:
    if version not in CSAF_SCHEMA_FILES:
        raise SchemaError(f"no vendored CSAF schema for version {version!r}")
    registry, root = _load(version)
    return Validator(registry, root).errors(document)


def csaf_vex_profile_errors(document: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if document.get("document", {}).get("category") != "csaf_vex":
        errors.append("document.category is not csaf_vex")
    tree = document.get("product_tree")
    if not tree:
        errors.append("a VEX document needs a product_tree")
    vulnerabilities = document.get("vulnerabilities") or []
    if not vulnerabilities:
        errors.append("a VEX document needs vulnerabilities")

    defined: list[str] = []

    def collect(node: Any) -> None:
        if isinstance(node, dict):
            for key in ("full_product_name", "product"):
                if isinstance(node.get(key), dict) and "product_id" in node[key]:
                    defined.append(node[key]["product_id"])
            for item in node.values():
                collect(item)
        elif isinstance(node, list):
            for item in node:
                collect(item)

    collect(tree or {})
    for entry in (tree or {}).get("full_product_names", []):
        defined.append(entry["product_id"])
    duplicates = sorted({p for p in defined if defined.count(p) > 1})
    if duplicates:
        errors.append(f"product ids defined more than once: {duplicates}")
    known = set(defined)

    for index, vulnerability in enumerate(vulnerabilities):
        where = f"vulnerabilities[{index}]"
        if not vulnerability.get("cve") and not vulnerability.get("ids"):
            errors.append(f"{where}: needs a cve or ids")
        if not vulnerability.get("notes"):
            errors.append(f"{where}: needs notes")
        status = vulnerability.get("product_status") or {}
        groups = {
            k: set(status.get(k, []))
            for k in ("fixed", "known_affected", "known_not_affected", "under_investigation")
        }
        if not any(groups.values()):
            errors.append(f"{where}: product_status lists no VEX status")
        listed = [p for ids in groups.values() for p in ids]
        if len(listed) != len(set(listed)):
            errors.append(f"{where}: a product has contradicting statuses")
        referenced = set(listed)
        for key in ("flags", "threats", "remediations"):
            for item in vulnerability.get(key, []):
                referenced |= set(item.get("product_ids", []))
        missing = sorted(referenced - known)
        if missing:
            errors.append(f"{where}: product ids not in the product tree: {missing}")
        explained = {p for f in vulnerability.get("flags", []) for p in f.get("product_ids", [])}
        explained |= {
            p
            for t in vulnerability.get("threats", [])
            if t.get("category") == "impact"
            for p in t.get("product_ids", [])
        }
        if groups["known_not_affected"] - explained:
            errors.append(f"{where}: known_not_affected without an impact statement")
        acted = {p for r in vulnerability.get("remediations", []) for p in r.get("product_ids", [])}
        if groups["known_affected"] - acted:
            errors.append(f"{where}: known_affected without an action statement")
    return errors


__all__ = [
    "CSAF_SCHEMA_FILES",
    "Registry",
    "SchemaError",
    "Validator",
    "csaf_schema_errors",
    "csaf_vex_profile_errors",
]
