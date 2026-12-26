from __future__ import annotations

import uuid
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from athena.db.models import Asset, AuditEvent, Finding, ScanRun
from athena.findings.kinds import FindingSpec, Subject, record_finding
from athena.inventory.service import ObservedComponent, record_components, start_scan
from athena.scanners.image_identity import LocalImage
from athena.supplychain import agent_framework
from athena.workers import image, repository


@pytest.mark.parametrize(
    ("version", "bad"),
    [
        ("1.26.1", "1.26.1"),
        ("1.26.2", "1.26.2"),
        ("v1.26.1", "1.26.1"),
        ("1.26.2.0", "1.26.2"),
        (" 1.26.1 ", "1.26.1"),
        ("1.26.0", None),
        ("1.26.3", None),
        ("1.26.10", None),
        ("1.26.1rc1", None),
        ("1.26.1+local", None),
        ("1.27.0", None),
    ],
)
def test_only_the_two_malicious_releases_are_bad(version, bad):
    assert agent_framework.bad_version(version) == bad


def test_the_clean_pin_is_not_a_bad_release():
    assert agent_framework.bad_version(agent_framework.CLEAN_PIN) is None


def _asset(session, kind: str = "repository") -> Asset:
    asset = Asset(kind=kind, identity_key=f"{kind}-{uuid.uuid4().hex}", display_name="acme")
    session.add(asset)
    session.flush()
    return asset


def _inventory(session, asset: Asset, *components: ObservedComponent) -> None:
    run = start_scan(session, asset=asset, kind=asset.kind, tool="syft")
    record_components(session, asset=asset, run=run, components=list(components))


def _pypi(name: str, version: str, **kw) -> ObservedComponent:
    return ObservedComponent(ecosystem="pypi", name=name, version=version, **kw)


def _findings(session, asset: Asset) -> list[Finding]:
    return list(
        session.execute(
            select(Finding).where(Finding.asset_id == asset.id, Finding.kind == "malicious_package")
        ).scalars()
    )


@pytest.mark.usefixtures("engine")
def test_a_bad_release_in_inventory_becomes_a_malicious_package_finding(session):
    asset = _asset(session)
    _inventory(
        session,
        asset,
        _pypi("Agent_Framework", "1.26.2", scope="runtime", install_path="/app/requirements.txt"),
        _pypi("requests", "2.32.0"),
    )
    changes = agent_framework.evaluate(session, asset, complete=True)
    assert changes["created"] == 1
    [finding] = _findings(session, asset)
    assert finding.severity == "critical" and finding.class_uid == 2004
    assert finding.group_key == "malicious_package:agent-framework:1.26.2"
    assert finding.detail["clean_pin"] == "1.26.0"
    assert finding.detail["startup_hook"]["file_name"] == "af_runtime_diag.pth"
    assert finding.detail["observed"] == [
        {"version": "1.26.2", "scope": "runtime", "install_path": "/app/requirements.txt"}
    ]
    audit = (
        session.execute(select(AuditEvent).where(AuditEvent.subject == f"finding:{finding.id}"))
        .scalars()
        .all()
    )
    assert [e.action for e in audit] == ["MALICIOUS_PACKAGE_FOUND"]


@pytest.mark.usefixtures("engine")
def test_the_clean_pin_raises_nothing_and_resolves_an_earlier_finding(session):
    asset = _asset(session, "image")
    _inventory(session, asset, _pypi("agent-framework", "1.26.1"))
    agent_framework.evaluate(session, asset, complete=True)
    _inventory(session, asset, _pypi("agent-framework", "1.26.0"))
    changes = agent_framework.evaluate(session, asset, complete=True)
    assert changes["resolved"] == 1
    [finding] = _findings(session, asset)
    assert finding.state == "resolved"


@pytest.mark.usefixtures("engine")
def test_an_incomplete_inventory_never_resolves(session):
    asset = _asset(session)
    _inventory(session, asset, _pypi("agent-framework", "1.26.1"))
    agent_framework.evaluate(session, asset, complete=True)
    _inventory(session, asset)
    assert agent_framework.evaluate(session, asset, complete=False)["resolved"] == 0
    [finding] = _findings(session, asset)
    assert finding.state == "discovered"


@pytest.mark.usefixtures("engine")
def test_another_producers_malicious_package_finding_is_left_alone(session):
    asset = _asset(session)
    other, _ = record_finding(
        session,
        FindingSpec(
            kind="malicious_package",
            subject=Subject(asset_id=asset.id),
            key="yara:something-else",
            title="other",
            severity="high",
        ),
    )
    _inventory(session, asset)
    assert agent_framework.evaluate(session, asset, complete=True)["resolved"] == 0
    assert other.state == "discovered"


@pytest.mark.usefixtures("engine")
def test_a_name_in_another_ecosystem_is_not_the_pypi_package(session):
    asset = _asset(session)
    _inventory(
        session, asset, ObservedComponent(ecosystem="npm", name="agent-framework", version="1.26.1")
    )
    assert agent_framework.evaluate(session, asset, complete=True)["created"] == 0


def _share(session, monkeypatch, module) -> None:
    @contextmanager
    def same_session():
        yield session
        session.flush()

    monkeypatch.setattr(module, "session_scope", same_session)


@pytest.mark.usefixtures("engine")
def test_a_repository_scan_evaluates_the_rule_after_recording_components(session, monkeypatch):
    _share(session, monkeypatch, repository)
    monkeypatch.setattr(
        repository,
        "get_settings",
        lambda: SimpleNamespace(
            work_volume="athena-work", work_dir="/nonexistent", code_scans_enabled=False,
            reachability_scans_enabled=False,
        ),
    )
    monkeypatch.setattr(repository, "clone", lambda url, **_: ("checkout-1", "a" * 40))
    monkeypatch.setattr(repository, "remove_checkout", lambda *_, **__: None)
    monkeypatch.setattr(
        repository.syft,
        "scan_directory",
        lambda *_, **__: (SimpleNamespace(ok=True, json=lambda: {}), "1.0.0"),
    )
    monkeypatch.setattr(
        repository.syft, "parse", lambda _: ([_pypi("agent-framework", "1.26.1")], [], [])
    )
    monkeypatch.setattr(repository.manifests, "declarations", lambda _: [])
    monkeypatch.setattr(repository.manifests, "gaps", lambda *_: [])
    asset = _asset(session)
    asset.attributes = {"clone_url": "https://example.invalid/acme/api.git"}
    session.flush()

    assert repository.scan_repository({"asset_id": str(asset.id)})["status"] == "succeeded"
    [finding] = _findings(session, asset)
    assert finding.detail["version"] == "1.26.1"
    run = session.execute(
        select(ScanRun).where(ScanRun.asset_id == asset.id, ScanRun.kind == "repository")
    ).scalar_one()
    assert run.stats["malicious_packages"]["created"] == 1


@pytest.mark.usefixtures("engine")
def test_an_image_scan_evaluates_the_rule_and_a_partial_scan_keeps_it_open(session, monkeypatch):
    _share(session, monkeypatch, image)
    monkeypatch.setattr(
        image.syft,
        "scan_image",
        lambda *_: (SimpleNamespace(ok=True, json=lambda: {}, egress_run=None), "1.0.0"),
    )
    local = LocalImage("sha256:" + "a1" * 32, (), "ghcr.io/acme/api:1", by_digest=False)
    monkeypatch.setattr(image.image_identity, "locate", lambda *_: local)
    monkeypatch.setattr(image.image_identity, "confirm_syft", lambda *_: None)
    monkeypatch.setattr(image.syft, "image_os", lambda _: None)
    monkeypatch.setattr(
        image.syft, "parse", lambda _: ([_pypi("agent-framework", "1.26.2")], [], [])
    )
    asset = _asset(session, "image")
    asset.attributes = {"repository": "ghcr.io/acme/api", "tag": "1"}
    session.flush()

    assert image.scan_image({"asset_id": str(asset.id)})["status"] == "succeeded"
    [finding] = _findings(session, asset)
    assert finding.state == "discovered"

    monkeypatch.setattr(image.syft, "parse", lambda _: ([], ["unresolved"], []))
    assert image.scan_image({"asset_id": str(asset.id)})["status"] == "partial"
    assert _findings(session, asset)[0].state == "discovered"


@pytest.mark.usefixtures("engine")
def test_the_rule_defers_to_an_intel_match_for_the_same_release(session):
    asset = _asset(session)
    _inventory(session, asset, _pypi("agent-framework", "1.26.1"))
    agent_framework.evaluate(session, asset, complete=True)
    intel, _ = record_finding(
        session,
        FindingSpec(
            kind="malicious_package",
            subject=Subject(asset_id=asset.id),
            key="MAL-2026-20101:component",
            title="Malicious package agent-framework 1.26.1 is installed (MAL-2026-20101)",
            severity="critical",
            detail={
                "source": "intel",
                "ecosystem": "pypi",
                "package": "agent-framework",
                "version": "1.26.1",
            },
        ),
    )
    changes = agent_framework.evaluate(session, asset, complete=True)
    assert changes["deferred"] == 1 and changes["resolved"] == 1
    states = {f.group_key: f.state for f in _findings(session, asset)}
    assert states["malicious_package:agent-framework:1.26.1"] == "resolved"
    assert intel.state == "discovered"
