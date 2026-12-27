from __future__ import annotations

import hashlib
import uuid

import pytest
from sqlalchemy import select

from athena.nodes import host_state, integrity


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _host_and_node(session):
    from athena.db.models import Node
    from athena.inventory.identity import AssetKind
    from athena.inventory.service import register_asset

    host, _ = register_asset(
        session, kind=AssetKind.HOST, identity_key=f"host:{uuid.uuid4()}", display_name="box"
    )
    session.flush()
    node = Node(
        display_name="box",
        public_key=uuid.uuid4().bytes * 2,
        capabilities=[],
        asset_id=host.id,
    )
    session.add(node)
    session.flush()
    return host, node


def _file(path, content="x", **extra):
    return {
        "path": path,
        "type": "file",
        "sha256": _sha(content),
        "size": len(content),
        "mode": 0o644,
        "uid": 0,
        "gid": 0,
        "mtime": "2026-12-01T00:00:00Z",
        **extra,
    }


def _dir(path, **extra):
    return {"path": path, "type": "dir", "size": 0, "mode": 0o755, "uid": 0, "gid": 0, **extra}


def _collect(session, host, node, *entries, errors=None, truncated=False):
    from athena.inventory.service import start_scan

    outcome = host_state.file_integrity(
        session,
        asset=host,
        run=start_scan(session, asset=host, kind="host", tool="athena-node/test"),
        data={
            "roots": ["/etc"],
            "entries": list(entries),
            "errors": errors or [],
            "truncated": truncated,
        },
        node_id=node.id,
    )
    session.flush()
    return outcome


def _findings(session, host):
    from athena.db.models import Finding

    return {
        f.detail["path"]: f
        for f in session.execute(
            select(Finding).where(Finding.asset_id == host.id, Finding.kind == "misconfiguration"),
            execution_options={"populate_existing": True},
        ).scalars()
    }


def _audits(session, action):
    from athena.db.models import AuditEvent

    return session.execute(select(AuditEvent).where(AuditEvent.action == action)).scalars().all()


def _reviewed(entry):
    return {
        "file_type": entry["type"],
        **{k: entry[k] for k in ("sha256", "mode", "uid", "gid")},
    }


def _baseline(session, host, path):
    from athena.db.models import HostFile

    return session.execute(
        select(HostFile.baseline).where(HostFile.asset_id == host.id, HostFile.path == path)
    ).scalar_one()


def test_the_first_complete_run_sets_a_baseline_and_raises_nothing(session):
    host, node = _host_and_node(session)
    outcome = _collect(session, host, node, _file("/etc/passwd", "p"), _dir("/etc/sudoers.d"))
    assert outcome["integrity_changes"] == 0 and _findings(session, host) == {}
    assert _baseline(session, host, "/etc/passwd") == {
        "file_type": "file",
        "sha256": _sha("p"),
        "mode": 0o644,
        "uid": 0,
        "gid": 0,
    }


def test_a_changed_hash_raises_one_audited_finding_keyed_on_the_path(session):
    host, node = _host_and_node(session)
    _collect(session, host, node, _file("/etc/ssh/sshd_config", "a"))
    before = len(_audits(session, "FILE_INTEGRITY_CHANGED"))
    outcome = _collect(session, host, node, _file("/etc/ssh/sshd_config", "b"))
    again = _collect(session, host, node, _file("/etc/ssh/sshd_config", "b"))

    (finding,) = _findings(session, host).values()
    assert outcome["integrity_findings"] == {"created": 1}
    assert again["integrity_findings"] == {"refreshed": 1}
    assert finding.node_id == node.id and finding.state == "discovered"
    assert finding.class_uid == 2003 and finding.severity == "medium"
    assert finding.detail["change"] == "modified" and finding.detail["fields"] == ["sha256"]
    assert finding.detail["baseline"]["sha256"] == _sha("a")
    assert finding.detail["observed"]["sha256"] == _sha("b")
    assert len(_audits(session, "FILE_INTEGRITY_CHANGED")) == before + 1


def test_a_partial_run_neither_raises_nor_moves_the_baseline(session):
    host, node = _host_and_node(session)
    _collect(session, host, node, _file("/etc/passwd", "p"))
    partial = _collect(
        session,
        host,
        node,
        _file("/etc/passwd", "q"),
        errors=[{"path": "/etc/sudoers.d", "reason": "permission denied"}],
    )
    assert not partial["complete"] and "integrity_changes" not in partial
    assert _findings(session, host) == {}
    assert _baseline(session, host, "/etc/passwd")["sha256"] == _sha("p")

    complete = _collect(session, host, node, _file("/etc/passwd", "q"))
    assert complete["integrity_findings"] == {"created": 1}


def test_a_setuid_bit_or_world_write_is_high(session):
    host, node = _host_and_node(session)
    _collect(session, host, node, _file("/usr/bin/tool"), _file("/etc/cron.d/job"))
    _collect(
        session,
        host,
        node,
        _file("/usr/bin/tool", mode=0o4755),
        _file("/etc/cron.d/job", mode=0o666),
    )
    found = _findings(session, host)
    assert found["/usr/bin/tool"].severity == "high"
    assert found["/usr/bin/tool"].detail["fields"] == ["mode"]
    assert found["/etc/cron.d/job"].severity == "high"


def test_files_appearing_and_disappearing_in_a_watched_directory_raise(session):
    host, node = _host_and_node(session)
    _collect(session, host, node, _dir("/etc/sudoers.d"), _file("/etc/sudoers.d/ops"))
    _collect(
        session,
        host,
        node,
        _dir("/etc/sudoers.d"),
        _file("/etc/sudoers.d/evil"),
        _dir("/etc/sudoers.d/nested"),
        _file("/etc/sudoers.d/nested/deeper"),
    )
    found = _findings(session, host)
    assert {p: f.detail["change"] for p, f in found.items()} == {
        "/etc/sudoers.d/ops": "disappeared",
        "/etc/sudoers.d/evil": "appeared",
        "/etc/sudoers.d/nested": "appeared",
        "/etc/sudoers.d/nested/deeper": "appeared",
    }


def test_a_missing_watched_path_that_appears_raises(session):
    host, node = _host_and_node(session)
    _collect(session, host, node, {"path": "/etc/ld.so.preload", "type": "missing"})
    _collect(session, host, node, _file("/etc/ld.so.preload", "/opt/x.so"))
    (finding,) = _findings(session, host).values()
    assert finding.detail["change"] == "appeared"


def test_changing_the_watched_list_raises_nothing(session):
    host, node = _host_and_node(session)
    _collect(session, host, node, _file("/etc/passwd"), _dir("/etc/sudoers.d"))
    _collect(session, host, node, _file("/etc/passwd"), _file("/etc/group"))
    assert _findings(session, host) == {}


def test_accepting_a_change_makes_it_the_baseline_and_a_later_change_regresses(session):
    host, node = _host_and_node(session)
    _collect(session, host, node, _file("/etc/hosts", "a"))
    _collect(session, host, node, _file("/etc/hosts", "b"))

    accepted = integrity.accept_baseline(
        session, asset_id=host.id, path="/etc/hosts", actor="user:test", reason="planned edit",
        reviewed=_reviewed(_file("/etc/hosts", "b")),
    )
    session.flush()
    assert accepted["accepted"] and accepted["resolved"] == 1
    assert _baseline(session, host, "/etc/hosts")["sha256"] == _sha("b")
    assert _findings(session, host)["/etc/hosts"].state == "resolved"
    (audit,) = [
        a
        for a in _audits(session, "FILE_INTEGRITY_BASELINE_ACCEPTED")
        if a.subject == f"asset:{host.id}"
    ]
    assert audit.detail["reason"] == "planned edit"

    quiet = _collect(session, host, node, _file("/etc/hosts", "b"))
    assert quiet["integrity_changes"] == 0
    assert _findings(session, host)["/etc/hosts"].state == "resolved"

    _collect(session, host, node, _file("/etc/hosts", "c"))
    assert _findings(session, host)["/etc/hosts"].state == "regressed"


def test_accepting_a_state_that_changed_after_review_is_refused(session):
    host, node = _host_and_node(session)
    _collect(session, host, node, _file("/etc/hosts", "a"))
    _collect(session, host, node, _file("/etc/hosts", "b"))
    reviewed = _reviewed(_file("/etc/hosts", "b"))
    _collect(session, host, node, _file("/etc/hosts", "evil"))
    before = _baseline(session, host, "/etc/hosts")

    refused = integrity.accept_baseline(
        session, asset_id=host.id, path="/etc/hosts", actor="user:test", reason="planned edit",
        reviewed=reviewed,
    )
    unreviewed = integrity.accept_baseline(
        session, asset_id=host.id, path="/etc/hosts", actor="user:test", reason="planned edit",
        reviewed=None,
    )
    session.flush()
    assert refused == unreviewed == {"accepted": False, "conflict": True}
    assert _baseline(session, host, "/etc/hosts") == before
    assert _findings(session, host)["/etc/hosts"].state == "discovered"
    assert not [
        a
        for a in _audits(session, "FILE_INTEGRITY_BASELINE_ACCEPTED")
        if a.subject == f"asset:{host.id}"
    ]


def test_a_reverted_file_keeps_its_finding_open_until_someone_accepts_it(session):
    host, node = _host_and_node(session)
    _collect(session, host, node, _file("/etc/hosts", "a"))
    _collect(session, host, node, _file("/etc/hosts", "b"))
    reverted = _collect(session, host, node, _file("/etc/hosts", "a"))
    assert reverted["integrity_changes"] == 0
    assert _findings(session, host)["/etc/hosts"].state == "discovered"


def test_a_reverted_file_can_be_accepted_as_its_current_state(session):
    host, node = _host_and_node(session)
    _collect(session, host, node, _file("/etc/hosts", "a"))
    _collect(session, host, node, _file("/etc/hosts", "b"))
    _collect(session, host, node, _file("/etc/hosts", "a"))

    stale = integrity.accept_baseline(
        session, asset_id=host.id, path="/etc/hosts", actor="user:test", reason="planned",
        reviewed=_reviewed(_file("/etc/hosts", "b")),
    )
    assert stale == {"accepted": False, "conflict": True}
    accepted = integrity.accept_baseline(
        session, asset_id=host.id, path="/etc/hosts", actor="user:test", reason="planned",
        reviewed=_reviewed(_file("/etc/hosts", "a")),
    )
    assert accepted["accepted"] is True and accepted["resolved"] == 1


def test_collection_and_acceptance_serialize_on_the_asset_row(session, monkeypatch):
    host, node = _host_and_node(session)
    locked: list[str] = []
    real = integrity.lock_asset
    monkeypatch.setattr(
        integrity, "lock_asset", lambda s, asset_id: (locked.append("lock"), real(s, asset_id))
    )
    _collect(session, host, node, _file("/etc/hosts", "a"))
    integrity.accept_baseline(
        session, asset_id=host.id, path="/etc/hosts", actor="user:test", reason="x",
        reviewed=None,
    )
    assert locked == ["lock", "lock"]


def test_accepting_a_disappeared_file_resolves_its_finding(session):
    host, node = _host_and_node(session)
    _collect(session, host, node, _dir("/etc/cron.d"), _file("/etc/cron.d/job"))
    _collect(session, host, node, _dir("/etc/cron.d"))
    outcome = integrity.accept_baseline(
        session, asset_id=host.id, path="/etc/cron.d/job", actor="user:test", reason="removed",
        reviewed={"file_type": "missing"},
    )
    assert outcome == {"accepted": True, "baseline": None, "resolved": 1}
    nothing = integrity.accept_baseline(
        session, asset_id=host.id, path="/etc/never", actor="user:test", reason="x",
        reviewed=None,
    )
    assert nothing == {"accepted": False}


def test_accepting_a_file_that_was_reviewed_present_but_has_since_disappeared_is_refused(session):
    host, node = _host_and_node(session)
    _collect(session, host, node, _dir("/etc/cron.d"), _file("/etc/cron.d/job", "a"))
    _collect(session, host, node, _dir("/etc/cron.d"), _file("/etc/cron.d/job", "b"))
    reviewed = _reviewed(_file("/etc/cron.d/job", "b"))
    _collect(session, host, node, _dir("/etc/cron.d"))

    for stale in (reviewed, None):
        refused = integrity.accept_baseline(
            session, asset_id=host.id, path="/etc/cron.d/job", actor="user:test",
            reason="planned edit", reviewed=stale,
        )
        assert refused == {"accepted": False, "conflict": True}
    session.flush()
    assert _findings(session, host)["/etc/cron.d/job"].state != "resolved"
    assert not [
        a
        for a in _audits(session, "FILE_INTEGRITY_BASELINE_ACCEPTED")
        if a.subject == f"asset:{host.id}"
    ]


def test_findings_per_run_are_capped(session, monkeypatch):
    monkeypatch.setattr(integrity, "MAX_FINDINGS_PER_RUN", 2)
    host, node = _host_and_node(session)
    paths = [f"/etc/f{i}" for i in range(5)]
    _collect(session, host, node, *(_file(p, "a") for p in paths))
    outcome = _collect(session, host, node, *(_file(p, "b") for p in paths))
    assert outcome["integrity_changes"] == 5 and outcome["integrity_findings_capped"]
    assert len(_findings(session, host)) == 2


def _paths(session, host):
    from athena.db.models import HostFile

    return set(
        session.execute(select(HostFile.path).where(HostFile.asset_id == host.id)).scalars()
    )


def test_every_change_past_the_cap_is_reported_over_successive_scans(session):
    host, node = _host_and_node(session)
    cap = integrity.MAX_FINDINGS_PER_RUN
    kept = [f"/etc/d/f{i:03}" for i in range(cap + 1)]
    gone = ["/etc/d/y-gone", "/etc/d/z-gone"]
    root = _dir("/etc/d")
    _collect(session, host, node, root, *(_file(p, "a") for p in kept + gone))

    changed = [root, *(_file(p, "b") for p in kept)]
    first = _collect(session, host, node, *changed)
    assert first["integrity_changes"] == cap + 3 and first["integrity_findings_capped"]
    assert first["integrity_findings"] == {"created": cap}
    assert first["removed"] == 0
    assert _baseline(session, host, gone[0])["sha256"] == _sha("a")

    second = _collect(session, host, node, *changed)
    assert second["integrity_findings"] == {"created": 3, "refreshed": cap - 3}
    findings = _findings(session, host)
    assert set(findings) == {*kept, *gone}
    for path in gone:
        assert findings[path].detail["change"] == "disappeared"
        assert findings[path].detail["baseline"]["sha256"] == _sha("a")
    assert second["removed"] == 2 and _paths(session, host) == {"/etc/d", *kept}

    third = _collect(session, host, node, *changed)
    assert third["integrity_findings"] == {"refreshed": cap}


def test_a_held_missing_file_is_compared_with_its_baseline_when_it_returns(session, monkeypatch):
    monkeypatch.setattr(integrity, "MAX_FINDINGS_PER_RUN", 1)
    host, node = _host_and_node(session)
    root, a = _dir("/etc/d"), _file("/etc/d/a", "1")
    _collect(session, host, node, root, a, _file("/etc/d/x", "1"), _file("/etc/d/y", "1"))
    _collect(session, host, node, root, _file("/etc/d/a", "2"))
    assert {"/etc/d/x", "/etc/d/y"} <= _paths(session, host)

    outcome = _collect(session, host, node, root, a, _file("/etc/d/x", "1"),
                       _file("/etc/d/y", "2"))
    assert outcome["integrity_changes"] == 1
    finding = _findings(session, host)["/etc/d/y"]
    assert finding.detail["change"] == "modified"
    assert finding.detail["baseline"]["sha256"] == _sha("1")


def test_an_outdated_finding_past_the_cap_is_updated_and_can_be_accepted_as_missing(
    session, monkeypatch
):
    host, node = _host_and_node(session)
    root = _dir("/etc/d")
    names = ("/etc/d/a", "/etc/d/b", "/etc/d/c")
    _collect(session, host, node, root, *(_file(p, "1") for p in names))
    _collect(session, host, node, root, *(_file(p, "2") for p in names))
    monkeypatch.setattr(integrity, "MAX_FINDINGS_PER_RUN", 1)

    # a stays as recorded, b and c disappear: both updates outrank the refresh of a.
    _collect(session, host, node, root, _file("/etc/d/a", "2"))
    changes = {p: f.detail["change"] for p, f in _findings(session, host).items()}
    assert changes == {names[0]: "modified", names[1]: "disappeared", names[2]: "modified"}

    # c is held as missing, so that is the state an operator reviews and accepts.
    accepted = integrity.accept_baseline(
        session, asset_id=host.id, path=names[2], actor="user:x", reason="gone",
        reviewed={"file_type": "missing"},
    )
    assert accepted["accepted"] and accepted["resolved"] == 1
    session.flush()
    _collect(session, host, node, root, _file("/etc/d/a", "2"))
    assert _paths(session, host) == {"/etc/d", names[0]}
    assert _findings(session, host)[names[2]].state == "resolved"


def test_findings_that_keep_changing_do_not_starve_one_another(session, monkeypatch):
    host, node = _host_and_node(session)
    names = ("/etc/a", "/etc/b", "/etc/c")
    _collect(session, host, node, *(_file(p, "0") for p in names))
    _collect(session, host, node, *(_file(p, "1") for p in names))
    monkeypatch.setattr(integrity, "MAX_FINDINGS_PER_RUN", 1)
    for turn in "234":
        _collect(session, host, node, *(_file(p, turn) for p in names))
    recorded = {f.detail["observed"]["sha256"] for f in _findings(session, host).values()}
    assert recorded == {_sha(turn) for turn in "234"}


def test_ingest_raises_integrity_findings_against_the_reporting_node(session, monkeypatch):
    from contextlib import contextmanager
    from datetime import UTC, datetime, timedelta

    from athena.db.models import NodeTask
    from athena.workers import node_ingest

    @contextmanager
    def same_session():
        yield session
        session.flush()

    monkeypatch.setattr(node_ingest, "session_scope", same_session)
    host, node = _host_and_node(session)

    def ingest(content):
        task = NodeTask(
            node_id=node.id,
            capability="check_file_integrity",
            args={},
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
            nonce=uuid.uuid4().hex,
            succeeded=True,
            result={
                "capability": "check_file_integrity",
                "data": {
                    "roots": ["/etc/passwd"],
                    "entries": [_file("/etc/passwd", content)],
                    "errors": [],
                    "truncated": False,
                },
            },
        )
        session.add(task)
        session.flush()
        return node_ingest.ingest({"task_id": task.id})

    ingest("a")
    outcome = ingest("b")
    assert outcome["integrity_findings"] == {"created": 1}
    (finding,) = _findings(session, host).values()
    assert finding.node_id == node.id and finding.asset_id == host.id


def _accept(session, host, path, reviewed):
    return integrity.accept_baseline(
        session, asset_id=host.id, path=path, actor="user:test", reason="planned edit",
        reviewed=reviewed,
    )


def _unhashed(path, **extra):
    return _file(path, sha256="", **extra)


@pytest.mark.parametrize("hash_error", [{"hash_error": "permission denied"}, {}])
@pytest.mark.parametrize("metadata", [{}, {"mode": 0o600}])
def test_a_file_the_last_collection_could_not_hash_cannot_be_accepted(
    session, hash_error, metadata
):
    from athena.db.models import HostFile

    host, node = _host_and_node(session)
    _collect(session, host, node, _file("/etc/hosts", "a"))
    _collect(session, host, node, _file("/etc/hosts", "b"))
    before = _baseline(session, host, "/etc/hosts")
    _collect(session, host, node, _unhashed("/etc/hosts", **metadata, **hash_error))

    row = session.get(
        HostFile, (host.id, "integrity", "/etc/hosts"), populate_existing=True
    )
    assert row.sha256 == (None if metadata else _sha("b")), "carried forward unless it changed"
    for reviewed in (integrity.state_of(row), _reviewed(_file("/etc/hosts", "b")), None):
        refused = _accept(session, host, "/etc/hosts", reviewed)
        reason = hash_error.get("hash_error", "no hash was reported")
        assert refused == {"accepted": False, "unverified": reason}
    session.flush()
    assert _baseline(session, host, "/etc/hosts") == before
    assert _findings(session, host)["/etc/hosts"].state == "discovered"
    assert not [
        a
        for a in _audits(session, "FILE_INTEGRITY_BASELINE_ACCEPTED")
        if a.subject == f"asset:{host.id}"
    ]

    _collect(session, host, node, _file("/etc/hosts", "evil", **metadata))
    assert _baseline(session, host, "/etc/hosts") == before, "never filled from an unreviewed hash"
    assert _findings(session, host)["/etc/hosts"].state == "discovered"
    hashed = _reviewed(_file("/etc/hosts", "evil", **metadata))
    assert _accept(session, host, "/etc/hosts", hashed)["accepted"]


def test_a_change_that_leaves_no_file_content_can_still_be_accepted(session):
    host, node = _host_and_node(session)
    _collect(session, host, node, _file("/etc/link", "a"))
    link = {**_file("/etc/link"), "type": "symlink", "sha256": ""}
    _collect(session, host, node, link)
    reviewed = {k: v for k, v in _reviewed(link).items() if k != "sha256"}
    assert _accept(session, host, "/etc/link", reviewed)["accepted"]


def test_two_collections_that_both_started_a_scan_do_not_deadlock(engine):
    """Both transactions hold KEY SHARE on the asset from their scan run before either locks it."""
    from concurrent.futures import ThreadPoolExecutor

    from sqlalchemy import delete, text
    from sqlalchemy.orm import Session

    from athena.db.models import Asset, HostFile, Node, ScanRun
    from athena.inventory.service import finish_scan, start_scan

    with Session(engine) as setup:
        host, node = _host_and_node(setup)
        asset_id, node_id = host.id, node.id
        setup.commit()

    first, second = Session(engine), Session(engine)
    try:
        started = []
        for s in (first, second):
            s.execute(text("SET LOCAL deadlock_timeout = '200ms'"))
            s.execute(text("SET LOCAL lock_timeout = '20s'"))
            asset = s.get(Asset, asset_id)
            started.append(
                (s, asset, start_scan(s, asset=asset, kind="host", tool="athena-node/test"))
            )

        def collect(session, asset, run):
            outcome = host_state.file_integrity(
                session,
                asset=asset,
                run=run,
                data={"roots": ["/etc"], "entries": [_file("/etc/hosts")], "errors": []},
                node_id=node_id,
            )
            finish_scan(session, run, status="succeeded", stats={})
            session.commit()
            return outcome["complete"]

        with ThreadPoolExecutor(2) as pool:
            futures = [pool.submit(collect, *args) for args in started]
            assert [f.result(timeout=30) for f in futures] == [True, True]
    finally:
        first.close()
        second.close()
        with Session(engine) as cleanup:
            for model in (HostFile, ScanRun, Node):
                cleanup.execute(delete(model).where(model.asset_id == asset_id))
            cleanup.execute(delete(Asset).where(Asset.id == asset_id))
            cleanup.commit()


def test_a_collection_still_waits_for_a_baseline_acceptance(engine):
    from sqlalchemy import delete, text
    from sqlalchemy.exc import OperationalError
    from sqlalchemy.orm import Session

    from athena.db.models import Asset, Node

    with Session(engine) as setup:
        host, _ = _host_and_node(setup)
        asset_id = host.id
        setup.commit()
    try:
        with Session(engine) as holder, Session(engine) as waiter:
            integrity.lock_asset(holder, asset_id)
            waiter.execute(text("SET LOCAL lock_timeout = '100ms'"))
            with pytest.raises(OperationalError, match="lock timeout"):
                integrity.lock_asset(waiter, asset_id)
    finally:
        with Session(engine) as cleanup:
            cleanup.execute(delete(Node).where(Node.asset_id == asset_id))
            cleanup.execute(delete(Asset).where(Asset.id == asset_id))
            cleanup.commit()
