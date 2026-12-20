from __future__ import annotations

from typing import Any

from athena.telemetry.model import (
    FILE_SYSTEM_ACTIVITY,
    NETWORK_ACTIVITY,
    PROCESS_ACTIVITY,
    SEVERITY_INFORMATIONAL,
    OcsfEvent,
)
from athena.telemetry.normalise._common import (
    MalformedRecord,
    endpoint,
    integer,
    optional_dict,
    parse_time,
    require_dict,
    text,
)

PRODUCT = "Tetragon"
VENDOR = "Cilium"

PROCESS_LAUNCH = 1
PROCESS_TERMINATE = 2
FILE_READ = 2
FILE_UPDATE = 3
FILE_OPEN = 14
NETWORK_OPEN = 1
NETWORK_CLOSE = 2
NETWORK_TRAFFIC = 6

MAY_WRITE = 2
MAY_READ = 4

FILE_FUNCTIONS = frozenset(
    {"security_file_permission", "security_mmap_file", "security_path_truncate", "fd_install"}
)
OPEN_FUNCTIONS = frozenset({"fd_install", "sys_openat", "__x64_sys_openat", "do_sys_openat2"})
NETWORK_FUNCTIONS = {
    "tcp_connect": NETWORK_OPEN,
    "tcp_close": NETWORK_CLOSE,
    "tcp_sendmsg": NETWORK_TRAFFIC,
    "udp_sendmsg": NETWORK_TRAFFIC,
}


def _process(value: Any) -> dict[str, Any] | None:
    proc = optional_dict(value)
    if not proc:
        return None
    binary = text(proc.get("binary"))
    arguments = text(proc.get("arguments"))
    cmd_line = " ".join(part for part in (binary, arguments) if part) or None
    name = binary.rsplit("/", 1)[-1] if binary else None
    pod = optional_dict(proc.get("pod"))
    found = {
        "pid": integer(proc.get("pid")),
        "tid": integer(proc.get("tid")),
        "uid": text(proc.get("exec_id")),
        "name": name,
        "cmd_line": cmd_line,
        "file": {"path": binary, "name": name} if binary else None,
        "cwd": text(proc.get("cwd")),
        "created_time_dt": text(proc.get("start_time")),
        "user": {"uid": text(proc.get("uid"))} if proc.get("uid") is not None else None,
        "auid": integer(proc.get("auid")),
        "flags": text(proc.get("flags")),
        "container": _container(proc, pod),
    }
    return {k: v for k, v in found.items() if v is not None}


def _container(proc: dict[str, Any], pod: dict[str, Any]) -> dict[str, Any] | None:
    docker = text(proc.get("docker"))
    container = optional_dict(pod.get("container"))
    if not docker and not pod:
        return None
    found = {
        "uid": docker or text(container.get("id")),
        "name": text(container.get("name")),
        "image": {"name": text(optional_dict(container.get("image")).get("name"))},
        "pod_uuid": text(pod.get("uid")),
        "namespace": text(pod.get("namespace")),
        "pod_name": text(pod.get("name")),
    }
    return {k: v for k, v in found.items() if v not in (None, {"name": None})}


def _common(record: dict[str, Any], inner: dict[str, Any]) -> dict[str, Any]:
    process = _process(inner.get("process"))
    if process is None:
        raise MalformedRecord("tetragon event carries no process")
    parent = _process(inner.get("parent"))
    if parent is not None:
        process["parent_process"] = parent
    objects: dict[str, Any] = {"process": process}
    host = text(record.get("node_name"))
    if host:
        objects["device"] = {"hostname": host}
    user = process.get("user")
    if user:
        objects["actor"] = {"user": user}
    if process.get("container"):
        objects["container"] = process["container"]
    return objects


def _event(record: dict[str, Any], kind: str, **kwargs: Any) -> OcsfEvent:
    return OcsfEvent(
        product=PRODUCT,
        vendor=VENDOR,
        log_name=kind,
        time=parse_time(record.get("time")),
        severity_id=SEVERITY_INFORMATIONAL,
        raw=record,
        **kwargs,
    )


def _exec(record: dict[str, Any], inner: dict[str, Any]) -> OcsfEvent:
    objects = _common(record, inner)
    return _event(
        record,
        "process_exec",
        class_uid=PROCESS_ACTIVITY,
        activity_id=PROCESS_LAUNCH,
        objects=objects,
        message=objects["process"].get("cmd_line"),
    )


def _exit(record: dict[str, Any], inner: dict[str, Any]) -> OcsfEvent:
    objects = _common(record, inner)
    unmapped = {
        k: v
        for k, v in {
            "signal": text(inner.get("signal")),
            "status": integer(inner.get("status")),
        }.items()
        if v is not None
    }
    if unmapped.get("status") is not None:
        objects["process"]["exit_code"] = unmapped["status"]
    return _event(
        record,
        "process_exit",
        class_uid=PROCESS_ACTIVITY,
        activity_id=PROCESS_TERMINATE,
        objects=objects,
        unmapped=unmapped,
    )


def _args(inner: dict[str, Any]) -> list[dict[str, Any]]:
    args = inner.get("args")
    if args is None:
        return []
    if not isinstance(args, list):
        raise MalformedRecord("kprobe args is not a list")
    return [arg for arg in args if isinstance(arg, dict)]


def _kprobe(record: dict[str, Any], inner: dict[str, Any]) -> OcsfEvent:
    function = text(inner.get("function_name"))
    if function is None:
        raise MalformedRecord("kprobe has no function_name")
    objects = _common(record, inner)
    args = _args(inner)
    unmapped = {
        k: v
        for k, v in {
            "function_name": function,
            "policy_name": text(inner.get("policy_name")),
            "action": text(inner.get("action")),
            "return": inner.get("return") if isinstance(inner.get("return"), dict) else None,
        }.items()
        if v is not None
    }
    file_arg = next((optional_dict(a.get("file_arg")) for a in args if "file_arg" in a), None)
    path_arg = next((optional_dict(a.get("path_arg")) for a in args if "path_arg" in a), None)
    sock_arg = next((optional_dict(a.get("sock_arg")) for a in args if "sock_arg" in a), None)
    int_args = [integer(a.get("int_arg")) for a in args if "int_arg" in a]

    if function in NETWORK_FUNCTIONS and sock_arg is not None:
        objects["src_endpoint"] = endpoint(sock_arg.get("saddr"), sock_arg.get("sport"))
        objects["dst_endpoint"] = endpoint(sock_arg.get("daddr"), sock_arg.get("dport"))
        objects["connection_info"] = {
            "protocol_name": text(sock_arg.get("protocol")),
            "protocol_ver": text(sock_arg.get("family")),
        }
        return _event(
            record,
            "process_kprobe",
            class_uid=NETWORK_ACTIVITY,
            activity_id=NETWORK_FUNCTIONS[function],
            objects=objects,
            unmapped=unmapped,
        )

    target = file_arg or path_arg
    if target is not None and (function in FILE_FUNCTIONS or function in OPEN_FUNCTIONS):
        path = text(target.get("path"))
        objects["file"] = {
            "path": path,
            "name": path.rsplit("/", 1)[-1] if path else None,
            "mode": text(target.get("permission")),
        }
        mask = next((value for value in int_args if value is not None), None)
        if function in OPEN_FUNCTIONS:
            activity = FILE_OPEN
        elif mask is not None and mask & MAY_WRITE:
            activity = FILE_UPDATE
        elif mask is not None and mask & MAY_READ:
            activity = FILE_READ
        else:
            activity = 99
        return _event(
            record,
            "process_kprobe",
            class_uid=FILE_SYSTEM_ACTIVITY,
            activity_id=activity,
            objects=objects,
            unmapped=unmapped,
        )

    unmapped["args"] = args
    return _event(
        record,
        "process_kprobe",
        class_uid=PROCESS_ACTIVITY,
        activity_id=99,
        objects=objects,
        unmapped=unmapped,
    )


KINDS = {"process_exec": _exec, "process_exit": _exit, "process_kprobe": _kprobe}


def normalise(record: dict[str, Any], hint: str | None = None) -> list[OcsfEvent]:
    for kind, build in KINDS.items():
        if kind in record:
            return [build(record, require_dict(record[kind], kind))]
    raise MalformedRecord("unsupported tetragon event type")
