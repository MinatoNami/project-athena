from __future__ import annotations

import hashlib
import json
import re
from typing import Any

TETRAGON_VERSION = "1.8"
API_VERSION = "cilium.io/v1alpha1"
CLUSTER_KIND = "TracingPolicy"
NAMESPACED_KIND = "TracingPolicyNamespaced"
KINDS = (CLUSTER_KIND, NAMESPACED_KIND)

HOOK_KEYS = ("kprobes", "tracepoints", "uprobes", "lsmhooks")
SPEC_KEYS = frozenset(
    {*HOOK_KEYS, "lists", "options", "podSelector", "containerSelector", "enforcers"}
)

MAX_SELECTORS_PER_HOOK = 5
MAX_MATCH_ARGS_PER_SELECTOR = 5
MAX_MATCH_ARG_VALUES = 4
MAX_FILE_MATCH_VALUES = 8
MAX_PID_VALUES = 4
MAX_NAMESPACE_VALUES = 4
MAX_NAMESPACE_ENTRIES = 10
MAX_PREFIX_LENGTH = 256
MAX_POSTFIX_LENGTH = 127

ARG_TYPES = frozenset(
    {
        "int",
        "int8",
        "uint8",
        "int16",
        "uint16",
        "int32",
        "uint32",
        "int64",
        "uint64",
        "size_t",
        "char_buf",
        "char_iovec",
        "string",
        "skb",
        "sock",
        "sockaddr",
        "socket",
        "fd",
        "file",
        "filename",
        "path",
        "dentry",
        "nop",
        "bpf_attr",
        "bpf_cmd",
        "bpf_map",
        "bpf_prog",
        "perf_event",
        "user_namespace",
        "capability",
        "kernel_cap_t",
        "cap_inheritable",
        "cap_permitted",
        "cap_effective",
        "cred",
        "kiocb",
        "iov_iter",
        "load_info",
        "module",
        "syscall64",
        "linux_binprm",
        "net_device",
        "data_loc",
    }
)
FILE_ARG_TYPES = frozenset({"fd", "file", "path", "linux_binprm", "filename", "string", "char_buf"})

MATCH_ARG_OPERATORS = frozenset(
    {
        "Equal",
        "NotEqual",
        "Prefix",
        "NotPrefix",
        "Postfix",
        "NotPostfix",
        "Mask",
        "FileType",
        "NotFileType",
        "GreaterThan",
        "GT",
        "LessThan",
        "LT",
        "SPort",
        "NotSPort",
        "SPortPriv",
        "NotSPortPriv",
        "DPort",
        "NotDPort",
        "DPortPriv",
        "NotDPortPriv",
        "SAddr",
        "NotSAddr",
        "DAddr",
        "NotDAddr",
        "Protocol",
        "Family",
        "State",
        "InRange",
        "NotInRange",
        "SubString",
        "SubStringIgnoreCase",
        "InMap",
        "NotInMap",
    }
)
NUMERIC_OPERATORS = frozenset(
    {"GreaterThan", "GT", "LessThan", "LT", "Mask", "InRange", "NotInRange"}
)
PREFIX_OPERATORS = frozenset({"Prefix", "NotPrefix"})
POSTFIX_OPERATORS = frozenset({"Postfix", "NotPostfix"})
MAP_OPERATORS = frozenset({"InMap", "NotInMap"})

BINARY_OPERATORS = frozenset({"In", "NotIn", "Prefix", "NotPrefix", "Postfix", "NotPostfix"})
SET_OPERATORS = frozenset({"In", "NotIn"})
NAMESPACES = frozenset(
    {
        "Uts",
        "Ipc",
        "Mnt",
        "Pid",
        "PidForChildren",
        "Net",
        "Cgroup",
        "User",
        "Time",
        "TimeForChildren",
    }
)
CAPABILITY_TYPES = frozenset({"Effective", "Inheritable", "Permitted"})

OBSERVE_ACTIONS = frozenset({"Post"})
ENFORCING_ACTIONS = frozenset({"Sigkill", "Signal", "Override", "NotifyEnforcer", "Set"})
KNOWN_ACTIONS = frozenset(
    {
        *OBSERVE_ACTIONS,
        *ENFORCING_ACTIONS,
        "GetUrl",
        "DnsLookup",
        "NoPost",
        "TrackSock",
        "UntrackSock",
        "UpdateState",
    }
)

SELECTOR_KEYS = frozenset(
    {
        "matchArgs",
        "matchReturnArgs",
        "matchPIDs",
        "matchNamespaces",
        "matchNamespaceChanges",
        "matchCapabilities",
        "matchCapabilityChanges",
        "matchBinaries",
        "matchParentBinaries",
        "matchActions",
        "matchReturnActions",
    }
)

DNS1123_SUBDOMAIN = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$")
DNS1123_LABEL = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
KERNEL_SYMBOL = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,127}$")
WILDCARD = re.compile(r"[*?\[\]]")


YAML_KEY_ORDER = (
    "apiVersion",
    "kind",
    "metadata",
    "name",
    "namespace",
    "labels",
    "annotations",
    "spec",
    *HOOK_KEYS,
    "call",
    "subsystem",
    "event",
    "hook",
    "path",
    "symbols",
    "syscall",
    "return",
    "args",
    "index",
    "type",
    "operator",
    "values",
    "selectors",
    *sorted(SELECTOR_KEYS - {"matchActions", "matchReturnActions"}),
    "matchActions",
    "matchReturnActions",
    "action",
)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def content_hash(document: Any) -> str:
    return hashlib.sha256(canonical_json(document).encode("utf-8")).hexdigest()
