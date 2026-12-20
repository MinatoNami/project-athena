from __future__ import annotations

import copy
import json
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from athena.config import Settings
from athena.runtime import (
    BlockExec,
    DenyConnect,
    PolicyRefused,
    ProtectFile,
    SyscallKprobe,
    UprobeHook,
    generate,
    parse_spec,
    validate_policy,
    yamltext,
)
from athena.runtime import tetragon as t
from athena.runtime.enforcement import (
    EnforcementUnavailable,
    VirtualPatchEnforcer,
    VirtualPatchRequest,
    VirtualPatchResult,
    build_request,
)
from athena.runtime.shield import (
    ShieldEnforcer,
    ShieldRequest,
    ShieldResult,
    ShirudoGateClosed,
    prepare_shield_request,
    require_shirudo_lab,
    shirudo_allowed,
)

FIXTURES = Path(__file__).parent / "fixtures" / "tracing_policies"


def _fixture(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _actions(document) -> list[str]:
    names = []
    for key in t.HOOK_KEYS:
        for hook in document["spec"].get(key, []):
            for selector in hook.get("selectors", []):
                names.extend(a["action"] for a in selector.get("matchActions", []))
    return names


def test_block_exec_matches_the_golden_document():
    generated = generate(BlockExec(path="/usr/bin/nc", name="block-netcat"))
    assert generated.to_yaml() == (FIXTURES / "golden_block_exec.yaml").read_text()
    assert generated.content_hash == (
        "b0cbd9f458e81d36b50d9da162060e6403d1c5c3c0f9abab4276249d0b505c81"
    )
    hook = generated.document["spec"]["kprobes"][0]
    assert hook["call"] == "security_bprm_creds_for_exec"
    assert hook["selectors"][0]["matchArgs"][0]["values"] == ["/usr/bin/nc"]
    assert generated.kind == "TracingPolicy"
    assert generated.document["apiVersion"] == "cilium.io/v1alpha1"


def test_deny_connect_by_address_is_namespaced_and_golden():
    generated = generate(DenyConnect(address="203.0.113.7", namespace="payments"))
    assert generated.to_yaml() == (FIXTURES / "golden_deny_connect.yaml").read_text()
    assert generated.kind == "TracingPolicyNamespaced"
    assert generated.document["metadata"]["namespace"] == "payments"
    assert generated.name == "athena-deny-connect-1ae57f6fba2c"


def test_deny_connect_by_port():
    generated = generate(DenyConnect(port=4444))
    match = generated.document["spec"]["kprobes"][0]["selectors"][0]["matchArgs"][0]
    assert match == {"index": 0, "operator": "DPort", "values": ["4444"]}


@pytest.mark.parametrize(
    "raw",
    [
        {"type": "deny_connect"},
        {"type": "deny_connect", "address": "10.0.0.1", "port": 22},
        {"type": "deny_connect", "address": "not-an-address"},
        {"type": "deny_connect", "port": 70000},
    ],
)
def test_deny_connect_needs_exactly_one_valid_target(raw):
    with pytest.raises(ValidationError):
        parse_spec(raw)


def test_protect_file_watches_writes_by_path_or_prefix():
    exact = generate(ProtectFile(path="/etc/shadow")).document
    args = exact["spec"]["kprobes"][0]["selectors"][0]["matchArgs"]
    assert args == [
        {"index": 0, "operator": "Equal", "values": ["/etc/shadow"]},
        {"index": 1, "operator": "Equal", "values": ["2"]},
    ]
    prefixed = generate(ProtectFile(path="/etc/ssh/", prefix=True)).document
    assert prefixed["spec"]["kprobes"][0]["selectors"][0]["matchArgs"][0]["operator"] == "Prefix"


def test_syscall_kprobe_carries_every_match_kind():
    spec = parse_spec(
        {
            "type": "kprobe",
            "call": "sys_ptrace",
            "args": [{"index": 0, "type": "int"}],
            "match_args": [{"index": 0, "operator": "Equal", "values": ["16"]}],
            "match_binaries": [{"operator": "NotIn", "values": ["/usr/bin/gdb"]}],
            "match_namespaces": [{"namespace": "Pid", "operator": "NotIn", "values": ["1"]}],
        }
    )
    selector = generate(spec).document["spec"]["kprobes"][0]["selectors"][0]
    assert selector == {
        "matchArgs": [{"index": 0, "operator": "Equal", "values": ["16"]}],
        "matchBinaries": [{"operator": "NotIn", "values": ["/usr/bin/gdb"]}],
        "matchNamespaces": [{"namespace": "Pid", "operator": "NotIn", "values": ["1"]}],
        "matchActions": [{"action": "Post"}],
    }


def test_uprobe_is_generated_in_observe_mode():
    document = generate(UprobeHook(path="/usr/lib/libssl.so.3", symbols=["SSL_write"])).document
    assert document["spec"]["uprobes"][0]["symbols"] == ["SSL_write"]
    assert _actions(document) == ["Post"]


def test_generation_is_deterministic_and_the_hash_is_stable():
    first = generate(ProtectFile(path="/etc/passwd"))
    second = generate(parse_spec({"path": "/etc/passwd", "type": "protect_file"}))
    assert first.document == second.document
    assert first.to_yaml() == second.to_yaml()
    assert first.to_json() == second.to_json()
    assert first.content_hash == second.content_hash
    reordered = json.loads(json.dumps(first.document, sort_keys=True))
    assert t.content_hash(reordered) == first.content_hash
    assert validate_policy(reordered).content_hash == first.content_hash


def test_a_different_spec_gets_a_different_name_and_hash():
    a = generate(ProtectFile(path="/etc/passwd"))
    b = generate(ProtectFile(path="/etc/group"))
    assert a.name != b.name
    assert a.content_hash != b.content_hash


@pytest.mark.parametrize(
    "spec",
    [
        BlockExec(path="/usr/bin/nc"),
        DenyConnect(port=22),
        ProtectFile(path="/etc/shadow"),
    ],
)
def test_typed_specs_only_post_in_observe_mode(spec):
    document = generate(spec).document
    assert _actions(document) == ["Post"]
    assert document["metadata"]["labels"]["athena.io/mode"] == "observe"


@pytest.mark.parametrize("action", ["Sigkill", "Signal", "Override", "NotifyEnforcer"])
def test_enforcing_actions_are_refused_without_the_enforcement_flag(action):
    spec = SyscallKprobe(call="sys_ptrace", actions=["Post", action])
    with pytest.raises(PolicyRefused, match="observe mode"):
        generate(spec)


def test_the_enforcement_flag_lets_the_generator_emit_enforcing_actions():
    enforced = generate(BlockExec(path="/usr/bin/nc"), enforce=True)
    assert _actions(enforced.document) == ["Sigkill"]
    assert enforced.document["metadata"]["labels"]["athena.io/mode"] == "enforce"
    assert not validate_policy(enforced.document).ok
    overridden = generate(SyscallKprobe(call="sys_ptrace", actions=["Override"]), enforce=True)
    hook = overridden.document["spec"]["kprobes"][0]
    assert hook["selectors"][0]["matchActions"] == [{"action": "Override", "argError": -1}]


@pytest.mark.parametrize("enforce", [False, True])
def test_uprobe_override_is_always_refused(enforce):
    spec = UprobeHook(path="/usr/lib/libssl.so.3", symbols=["SSL_write"], actions=["Override"])
    with pytest.raises(PolicyRefused, match="uprobe Override"):
        generate(spec, enforce=enforce)
    report = validate_policy(_fixture("invalid_uprobe_override.json"), enforce=enforce)
    assert report.errors == (
        "spec.uprobes[0].selectors[0].matchActions[0].action: uprobe Override is always refused",
    )


@pytest.mark.parametrize(
    "raw",
    [
        {"type": "block_exec", "path": "usr/bin/nc"},
        {"type": "block_exec", "path": "/usr/bin/*"},
        {"type": "block_exec", "path": "/"},
        {"type": "protect_file", "path": "/etc/[ab]"},
        {"type": "block_exec", "path": "/bin/x", "name": "Bad_Name"},
        {"type": "block_exec", "path": "/bin/x", "namespace": "a.b"},
        {"type": "kprobe", "call": "sys ptrace"},
        {"type": "kprobe", "call": "sys_ptrace", "args": [{"index": 0, "type": "banana"}]},
        {
            "type": "kprobe",
            "call": "x",
            "match_args": [{"index": 0, "operator": "Near", "values": ["1"]}],
        },
        {"type": "kprobe", "call": "x", "actions": ["GetUrl"]},
        {"type": "uprobe", "path": "/lib/x.so", "symbols": []},
        {"type": "nope"},
    ],
)
def test_malformed_specs_are_rejected(raw):
    with pytest.raises(ValidationError):
        parse_spec(raw)


def test_a_wildcard_binary_in_a_generic_spec_is_refused_by_the_validator():
    spec = SyscallKprobe(call="sys_ptrace", match_binaries=[{"values": ["/usr/bin/*"]}])
    with pytest.raises(PolicyRefused, match="wildcard"):
        generate(spec)


@pytest.mark.parametrize("name", ["valid_namespaced_kprobe.json", "valid_tracepoint_lsm.json"])
def test_valid_fixtures_pass(name):
    report = validate_policy(_fixture(name))
    assert report.ok, report.errors
    assert report.content_hash == t.content_hash(_fixture(name))
    assert report.as_dict()["ok"] is True


def test_sigkill_fixture_is_refused_in_observe_and_accepted_with_enforcement():
    document = _fixture("invalid_sigkill_in_observe.json")
    assert validate_policy(document).errors == (
        "spec.kprobes[0].selectors[0].matchActions[0].action: Sigkill is refused in observe mode",
    )
    assert validate_policy(document, enforce=True).ok


def test_wildcard_binary_fixture_is_refused():
    errors = validate_policy(_fixture("invalid_wildcard_binary.json")).errors
    assert errors == (
        "spec.kprobes[0].selectors[0].matchBinaries[0].values: "
        "wildcard binary '/usr/bin/*' is refused",
    )


def test_the_shape_fixture_reports_every_problem_in_a_stable_order():
    first = validate_policy(_fixture("invalid_shape.json"))
    second = validate_policy(_fixture("invalid_shape.json"))
    assert first.errors == second.errors
    joined = "\n".join(first.errors)
    for expected in (
        "apiVersion: must be cilium.io/v1alpha1",
        "metadata.name: must be a DNS-1123 subdomain",
        "metadata.namespace: must be a DNS-1123 label",
        "spec.enforcers: enforcers are refused in observe mode",
        "unknown argument type 'banana'",
        "unknown field 'matchEverything'",
        "unknown operator 'Roughly'",
        "matchArgs allow one entry per argument index",
        "at most 4 values for Equal",
        "argument 3 is not declared in args",
        "unknown namespace 'Galaxy'",
        "GetUrl is not supported by Athena",
    ):
        assert expected in joined


def _base():
    return copy.deepcopy(_fixture("valid_namespaced_kprobe.json"))


def _selector(document):
    return document["spec"]["kprobes"][0]["selectors"][0]


def _mutate_too_many_selectors(d):
    d["spec"]["kprobes"][0]["selectors"] = [_selector(d)] * 6


def _mutate_too_many_match_args(d):
    d["spec"]["kprobes"][0]["args"] = [{"index": i, "type": "int"} for i in range(6)]
    _selector(d)["matchArgs"] = [
        {"index": i, "operator": "Equal", "values": ["1"]} for i in range(6)
    ]


def _mutate_too_many_pids(d):
    _selector(d)["matchPIDs"] = [{"operator": "In", "values": [1, 2, 3, 4, 5]}]


def _mutate_too_many_namespace_values(d):
    _selector(d)["matchNamespaces"][0]["values"] = ["1", "2", "3", "4", "5"]


def _mutate_too_many_namespace_entries(d):
    _selector(d)["matchNamespaces"] = [{"namespace": "Pid", "operator": "In", "values": ["1"]}] * 11


def _mutate_long_prefix(d):
    d["spec"]["kprobes"][0]["args"] = [{"index": 0, "type": "file"}]
    _selector(d)["matchArgs"] = [{"index": 0, "operator": "Prefix", "values": ["/" + "a" * 256]}]


def _mutate_long_postfix(d):
    d["spec"]["kprobes"][0]["args"] = [{"index": 0, "type": "file"}]
    _selector(d)["matchArgs"] = [{"index": 0, "operator": "Postfix", "values": ["a" * 128]}]


def _mutate_prefix_everything(d):
    d["spec"]["kprobes"][0]["args"] = [{"index": 0, "type": "file"}]
    _selector(d)["matchArgs"] = [{"index": 0, "operator": "Prefix", "values": ["/"]}]


def _mutate_too_many_file_values(d):
    d["spec"]["kprobes"][0]["args"] = [{"index": 0, "type": "file"}]
    _selector(d)["matchArgs"] = [
        {"index": 0, "operator": "Equal", "values": [f"/f{i}" for i in range(9)]}
    ]


def _mutate_relative_binary(d):
    _selector(d)["matchBinaries"] = [{"operator": "In", "values": ["gdb"]}]


def _mutate_root_prefix_binary(d):
    _selector(d)["matchBinaries"] = [{"operator": "Prefix", "values": ["/"]}]


def _mutate_cluster_with_namespace(d):
    d["kind"] = "TracingPolicy"


def _mutate_no_hooks(d):
    d["spec"] = {"kprobes": []}


def _mutate_unknown_spec_key(d):
    d["spec"]["usdts"] = [{"path": "/bin/x"}]


def _mutate_bool_index(d):
    d["spec"]["kprobes"][0]["args"][0]["index"] = True


def _mutate_float_value(d):
    _selector(d)["matchArgs"][0]["values"] = [1.5]


def _mutate_bad_call(d):
    d["spec"]["kprobes"][0]["call"] = "sys_ptrace; rm"


def _mutate_unknown_action(d):
    _selector(d)["matchActions"] = [{"action": "Explode"}]


def _mutate_return_sigkill(d):
    _selector(d)["matchReturnActions"] = [{"action": "Sigkill"}]


def _mutate_name_too_long(d):
    d["metadata"]["name"] = "a" * 254


@pytest.mark.parametrize(
    "mutate,expected",
    [
        (_mutate_too_many_selectors, "at most 5 selectors"),
        (_mutate_too_many_match_args, "at most 5 matchArgs per selector"),
        (_mutate_too_many_pids, "at most 4 PIDs"),
        (_mutate_too_many_namespace_values, "at most 4 values"),
        (_mutate_too_many_namespace_entries, "at most 10 namespace entries"),
        (_mutate_long_prefix, "prefix longer than 256"),
        (_mutate_long_postfix, "postfix longer than 127"),
        (_mutate_prefix_everything, "must not match everything"),
        (_mutate_too_many_file_values, "at most 8 values for Equal"),
        (_mutate_relative_binary, "must be an absolute path"),
        (_mutate_root_prefix_binary, "wildcard binary '/'"),
        (_mutate_cluster_with_namespace, "only a TracingPolicyNamespaced has a namespace"),
        (_mutate_no_hooks, "declares no kprobes"),
        (_mutate_unknown_spec_key, "unknown field 'usdts'"),
        (_mutate_bool_index, "must be an integer from 0 to 31"),
        (_mutate_float_value, "must be a string or an integer"),
        (_mutate_bad_call, "must be a kernel symbol name"),
        (_mutate_unknown_action, "unknown action 'Explode'"),
        (_mutate_return_sigkill, "Sigkill is refused in observe mode"),
        (_mutate_name_too_long, "at most 253 characters"),
    ],
)
def test_validator_rejections(mutate, expected):
    document = _base()
    mutate(document)
    report = validate_policy(document)
    assert not report.ok
    assert any(expected in error for error in report.errors), report.errors


@pytest.mark.parametrize("document", [None, [], "TracingPolicy", {"apiVersion": 1}])
def test_non_documents_are_rejected_without_raising(document):
    assert not validate_policy(document).ok


def test_yaml_emitter_quotes_ambiguous_scalars_and_round_trips():
    yaml = pytest.importorskip("yaml")
    document = {
        "a": ["yes", "no", "2", "-1", "on", "x: y", "#c", "", "/usr/bin/nc"],
        "b": {"empty": {}, "list": [], "flag": True, "none": None, "n": 3},
        "c": [{"k": [{"deep": "v"}]}, [1, 2]],
    }
    text = yamltext.dump(document)
    assert yaml.safe_load(text) == document
    with pytest.raises(TypeError):
        yamltext.dump({"f": 1.5})


@pytest.mark.parametrize(
    "spec",
    [
        BlockExec(path="/usr/bin/nc"),
        DenyConnect(address="2001:db8::/32", namespace="ns"),
        ProtectFile(path="/etc/ssh/", prefix=True),
        SyscallKprobe(call="sys_ptrace", match_binaries=[{"values": ["/usr/bin/gdb"]}]),
        UprobeHook(path="/usr/lib/libssl.so.3", symbols=["SSL_write", "SSL_read"]),
    ],
)
def test_generated_yaml_parses_back_to_the_document(spec):
    yaml = pytest.importorskip("yaml")
    generated = generate(spec)
    assert yaml.safe_load(generated.to_yaml()) == generated.document
    assert json.loads(generated.to_json()) == generated.document


def test_shirudo_is_refused_by_default(monkeypatch):
    monkeypatch.delenv("ATHENA_SHIRUDO_LAB", raising=False)
    monkeypatch.delenv("ATHENA_ENVIRONMENT", raising=False)
    settings = Settings(_env_file=None)
    assert settings.shirudo_lab is False
    assert shirudo_allowed(settings) is False
    request = ShieldRequest(
        node_id=uuid.uuid4(), profile="lab-default", reason="pilot in the lab", requested_by="u:1"
    )
    with pytest.raises(ShirudoGateClosed, match="off"):
        prepare_shield_request(request, settings)


def test_shirudo_needs_the_flag_and_a_lab_deployment(monkeypatch):
    monkeypatch.delenv("ATHENA_ENVIRONMENT", raising=False)
    monkeypatch.setenv("ATHENA_SHIRUDO_LAB", "true")
    flagged = Settings(_env_file=None)
    assert flagged.shirudo_lab is True
    with pytest.raises(ShirudoGateClosed, match="lab"):
        require_shirudo_lab(flagged)
    monkeypatch.setenv("ATHENA_ENVIRONMENT", "lab")
    lab = Settings(_env_file=None)
    assert shirudo_allowed(lab) is True
    request = ShieldRequest(
        node_id=uuid.uuid4(), profile="lab-default", reason="pilot in the lab", requested_by="u:1"
    )
    assert prepare_shield_request(request, lab) is request
    monkeypatch.setenv("ATHENA_SHIRUDO_LAB", "false")
    assert shirudo_allowed(Settings(_env_file=None)) is False


def test_shield_request_is_strict():
    with pytest.raises(ValidationError):
        ShieldRequest(node_id=uuid.uuid4(), profile="Bad Profile", reason="x", requested_by="u")


def test_enforcer_protocols_describe_the_executor_interface():
    class FakeEnforcer:
        def apply(self, request: VirtualPatchRequest) -> VirtualPatchResult:
            return VirtualPatchResult(
                policy_id=request.policy_id,
                content_hash=request.content_hash,
                operation="apply",
                outcome="applied",
                observed_hash=request.content_hash,
            )

        def remove(self, request: VirtualPatchRequest) -> VirtualPatchResult:
            raise NotImplementedError

    class FakeShield:
        def shield(self, request: ShieldRequest) -> ShieldResult:
            return ShieldResult(node_id=request.node_id, outcome="refused")

    assert isinstance(FakeEnforcer(), VirtualPatchEnforcer)
    assert isinstance(FakeShield(), ShieldEnforcer)


def _record(status="validated", **overrides):
    generated = generate(ProtectFile(path="/etc/shadow"))
    values = {
        "id": uuid.uuid4(),
        "name": generated.name,
        "version": 1,
        "status": status,
        "document": generated.document,
        "content_hash": generated.content_hash,
        "finding_id": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_build_request_makes_an_observe_payload_for_the_executor():
    record = _record("observing")
    request = build_request(record, operation="apply", node_id=uuid.uuid4(), grant_id=uuid.uuid4())
    payload = request.payload()
    assert payload["action"] == "sensor.policy_apply"
    assert request.grant_parameters()["content_hash"] == record.content_hash
    assert payload["mode"] == "observe"
    assert payload["content_hash"] == record.content_hash
    assert VirtualPatchRequest.model_validate(payload) == request


def test_build_request_refuses_enforcement_drafts_and_tampering():
    ids = {"node_id": uuid.uuid4(), "grant_id": uuid.uuid4()}
    with pytest.raises(EnforcementUnavailable, match="observing on this node first"):
        build_request(_record(), operation="apply", mode="enforce", **ids)
    with pytest.raises(EnforcementUnavailable, match="observing on this node first"):
        build_request(_record("observing"), operation="apply", mode="enforce", **ids)
    with pytest.raises(EnforcementUnavailable, match="draft"):
        build_request(_record("draft"), operation="apply", **ids)
    with pytest.raises(EnforcementUnavailable, match="hash"):
        build_request(_record(content_hash="0" * 64), operation="apply", **ids)
    tampered = _record()
    tampered.document = copy.deepcopy(tampered.document)
    selector = tampered.document["spec"]["kprobes"][0]["selectors"][0]
    selector["matchActions"] = [{"action": "Sigkill"}]
    with pytest.raises(EnforcementUnavailable, match="no longer validates"):
        build_request(tampered, operation="apply", **ids)
