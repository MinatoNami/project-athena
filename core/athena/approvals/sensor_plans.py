from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Mapping
from typing import Any

POLICY_APPLY = "sensor.policy_apply"
POLICY_REMOVE = "sensor.policy_remove"
SENSOR_ACTIONS: frozenset[str] = frozenset({POLICY_APPLY, POLICY_REMOVE})
VERBS = {
    POLICY_APPLY: ("tetragon.policy_add", "tetragon.policy_delete"),
    POLICY_REMOVE: ("tetragon.policy_delete", "tetragon.policy_add"),
}
OBSERVE = "observe"
ENFORCE = "enforce"
MODES = (OBSERVE, ENFORCE)
API_VERSION = "cilium.io/v1alpha1"
KIND = "TracingPolicy"
HOOKS = ("kprobes", "tracepoints", "uprobes", "lsmhooks")
ACTION_LISTS = ("matchActions", "matchReturnActions")
OBSERVE_ACTIONS = frozenset({"Post"})
ENFORCING = ("Sigkill", "Signal", "Override", "NotifyEnforcer", "Set")
ENFORCING_ACTIONS = frozenset(ENFORCING)
MAX_DOCUMENT_BYTES = 65536
PARAMETERS = frozenset(
    {
        "policy_id",
        "policy_name",
        "policy_version",
        "content_hash",
        "mode",
        "document",
        "replaces",
    }
)

NODE_TARGET = re.compile(r"^node:([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$")
NAME = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")


class SensorPlanError(ValueError):
    pass


def canonical_document(document: Any) -> bytes:
    return json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _action_name(entry: Any) -> str:
    name = entry.get("action") if isinstance(entry, Mapping) else None
    if not isinstance(name, str):
        raise SensorPlanError("every selector action names its action")
    return name


def policy_actions(spec: Mapping[str, Any]) -> tuple[set[str], set[str]]:
    found: set[str] = set()
    uprobe: set[str] = set()
    for hook_kind in HOOKS:
        hooks = spec.get(hook_kind) or []
        if not isinstance(hooks, list):
            raise SensorPlanError(f"spec.{hook_kind} must be a list")
        for hook in hooks:
            selectors = hook.get("selectors") if isinstance(hook, Mapping) else None
            for selector in selectors or []:
                if not isinstance(selector, Mapping):
                    raise SensorPlanError("a selector must be an object")
                for key in ACTION_LISTS:
                    for entry in selector.get(key) or []:
                        name = _action_name(entry)
                        found.add(name)
                        if hook_kind == "uprobes":
                            uprobe.add(name)
    return found, uprobe


def _document(
    parameters: Mapping[str, Any],
) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
    document = parameters["document"]
    if not isinstance(document, Mapping):
        raise SensorPlanError("document must be a TracingPolicy object")
    try:
        encoded = canonical_document(document)
    except (TypeError, ValueError):
        raise SensorPlanError("document is not plain JSON") from None
    if len(encoded) > MAX_DOCUMENT_BYTES:
        raise SensorPlanError(f"document is larger than {MAX_DOCUMENT_BYTES} bytes")
    if hashlib.sha256(encoded).hexdigest() != parameters["content_hash"]:
        raise SensorPlanError("content_hash is not the digest of the document")
    if document.get("apiVersion") != API_VERSION:
        raise SensorPlanError(f"apiVersion must be {API_VERSION}")
    if document.get("kind") != KIND:
        raise SensorPlanError("only a cluster-scoped TracingPolicy goes to a node")
    metadata = document.get("metadata")
    name = metadata.get("name") if isinstance(metadata, Mapping) else None
    if name != parameters["policy_name"]:
        raise SensorPlanError("metadata.name must be the policy name")
    spec = document.get("spec")
    if not isinstance(spec, Mapping):
        raise SensorPlanError("document has no spec")
    return document, spec


def _mode_actions(mode: str, spec: Mapping[str, Any]) -> list[str]:
    found, uprobe = policy_actions(spec)
    unknown = found - OBSERVE_ACTIONS - ENFORCING_ACTIONS
    if unknown:
        raise SensorPlanError(f"unsupported actions: {', '.join(sorted(unknown))}")
    if "Override" in uprobe:
        raise SensorPlanError("uprobe Override is always refused")
    enforcing = found & ENFORCING_ACTIONS
    if mode == OBSERVE and (enforcing or spec.get("enforcers")):
        raise SensorPlanError("an observe-mode policy emits only Post")
    if mode == ENFORCE and not (enforcing or spec.get("enforcers")):
        raise SensorPlanError("an enforce-mode policy carries an enforcing action")
    return sorted(found)


def sensor_node(target: str) -> uuid.UUID:
    match = NODE_TARGET.fullmatch(target or "")
    if match is None:
        raise SensorPlanError("a sensor policy action targets node:<uuid>")
    return uuid.UUID(match.group(1))


def sensor_plan(action: str, target: str, parameters: Mapping[str, Any]) -> dict:
    if action not in VERBS:
        raise SensorPlanError(f"{action} is not a sensor policy action")
    node = sensor_node(target)
    if set(parameters) != PARAMETERS:
        raise SensorPlanError(f"parameters must be exactly {sorted(PARAMETERS)}")
    policy_id = parameters["policy_id"]
    try:
        parsed = uuid.UUID(policy_id) if isinstance(policy_id, str) else None
    except ValueError:
        parsed = None
    if parsed is None or str(parsed) != policy_id:
        raise SensorPlanError("policy_id is not a UUID")
    name = parameters["policy_name"]
    if not isinstance(name, str) or len(name) > 253 or not NAME.fullmatch(name):
        raise SensorPlanError("policy_name is not a DNS-1123 name")
    version = parameters["policy_version"]
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise SensorPlanError("policy_version must be a positive integer")
    digest = parameters["content_hash"]
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise SensorPlanError("content_hash must be a lowercase sha256 hex digest")
    replaces = parameters["replaces"]
    if replaces is not None:
        if action != POLICY_APPLY:
            raise SensorPlanError("only an apply replaces a deployed policy")
        if not isinstance(replaces, str) or not DIGEST.fullmatch(replaces):
            raise SensorPlanError("replaces must be a lowercase sha256 hex digest or null")
    mode = parameters["mode"]
    if mode not in MODES:
        raise SensorPlanError(f"mode is one of {', '.join(MODES)}")
    _, spec = _document(parameters)
    actions = _mode_actions(mode, spec)
    verb, inverse = VERBS[action]
    return {
        "action": action,
        "target": f"node:{node}",
        "runs_via": "node_helper",
        "verb": verb,
        "inverse": inverse,
        "snapshot": "policy_file",
        "change": {
            "policy_id": policy_id,
            "policy_name": name,
            "policy_version": version,
            "content_hash": digest,
            "replaces": replaces,
            "mode": mode,
            "kind": KIND,
            "actions": actions,
            "hooks": {kind: len(spec[kind]) for kind in HOOKS if spec.get(kind)},
            "enforcers": bool(spec.get("enforcers")),
        },
    }
