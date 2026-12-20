from __future__ import annotations

import uuid
from contextlib import contextmanager
from datetime import UTC, datetime

import pytest

from athena.db.models import Asset, AssetComponent, AuditEvent, Component, Finding, ScanRun
from athena.findings.kinds import Subject, fingerprint
from athena.findings.malicious import key_for, sync_malicious_packages
from athena.intel.ingest import upsert_advisory
from athena.intel.osv import parse
from athena.workers import intel_jobs

pytestmark = pytest.mark.usefixtures("engine")


def _advisory(record_id: str, package: str, **extra) -> dict:
    return {
        "id": record_id,
        "summary": "Malicious code in package",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": package},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
            }
        ],
        "modified": "2026-11-01T00:00:00Z",
        **extra,
    }


def _installed(session, package: str) -> tuple[Asset, Component]:
    asset = Asset(kind="host", identity_key=f"h-{uuid.uuid4().hex}", display_name="build-01")
    component = Component(ecosystem="npm", name=package, version="1.0.0")
    session.add_all([asset, component])
    session.flush()
    run = ScanRun(
        asset_id=asset.id,
        kind="host",
        tool="test",
        status="succeeded",
        finished_at=datetime.now(UTC),
    )
    session.add(run)
    session.flush()
    session.add(
        AssetComponent(
            asset_id=asset.id,
            component_id=component.id,
            scope="direct",
            observed_at=datetime.now(UTC),
            scan_run_id=run.id,
        )
    )
    session.flush()
    return asset, component


def _same_session(session, monkeypatch):
    @contextmanager
    def same_session():
        yield session
        session.flush()

    monkeypatch.setattr(intel_jobs, "session_scope", same_session)


def _malicious(session, asset):
    return session.query(Finding).filter_by(kind="malicious_package", asset_id=asset.id).all()


def _setup(session, *, malicious=True):
    record_id = f"{'MAL' if malicious else 'GHSA'}-2026-{uuid.uuid4().int % 10**8}"
    package = f"pkg-{uuid.uuid4().hex[:8]}"
    upsert_advisory(session, parse(_advisory(record_id, package)))
    asset, component = _installed(session, package)
    return record_id, package, asset, component


def test_a_malicious_advisory_match_raises_a_malicious_package_finding_alongside(
    session, monkeypatch
):
    _same_session(session, monkeypatch)
    mal_id, package, asset, component = _setup(session)

    result = intel_jobs.correlate_one_advisory({"vulnerability_id": mal_id})

    assert result["created"] == 1 and result["malicious_packages"] == {"raised": 1}
    vulnerability = session.query(Finding).filter_by(vulnerability_id=mal_id).one()
    [finding] = _malicious(session, asset)
    assert finding.class_uid == 2004 and finding.severity == "critical"
    assert finding.fingerprint == fingerprint(
        "malicious_package", Subject(asset_id=asset.id), key_for(mal_id, component.id)
    )
    assert finding.detail["vulnerability_finding_id"] == str(vulnerability.id)
    assert finding.detail["package"] == package and finding.detail["source"] == "intel"
    assert (
        session.query(AuditEvent)
        .filter_by(action="MALICIOUS_PACKAGE_RAISED", subject=f"advisory:{mal_id}")
        .count()
        == 1
    )

    again = intel_jobs.correlate_one_advisory({"vulnerability_id": mal_id})
    assert "malicious_packages" not in again
    assert len(_malicious(session, asset)) == 1


def test_an_ordinary_vulnerability_raises_no_malicious_package(session, monkeypatch):
    _same_session(session, monkeypatch)
    vuln_id, _, asset, _ = _setup(session, malicious=False)
    result = intel_jobs.correlate_one_advisory({"vulnerability_id": vuln_id})
    assert result["created"] == 1 and "malicious_packages" not in result
    assert _malicious(session, asset) == []


def test_the_asset_path_raises_it_too(session, monkeypatch):
    _same_session(session, monkeypatch)
    _, _, asset, _ = _setup(session)
    result = intel_jobs.correlate_one_asset({"asset_id": str(asset.id)})
    assert result["malicious_packages"] == {"raised": 1}


def test_removing_the_package_resolves_it_and_reinstalling_regresses_it(session, monkeypatch):
    _same_session(session, monkeypatch)
    mal_id, _, asset, component = _setup(session)
    intel_jobs.correlate_one_advisory({"vulnerability_id": mal_id})
    link = session.query(AssetComponent).filter_by(asset_id=asset.id).one()
    run_id = link.scan_run_id
    session.delete(link)
    session.flush()

    assert sync_malicious_packages(session, asset_id=asset.id)["resolved"] == 1
    [finding] = _malicious(session, asset)
    assert finding.state == "resolved"
    assert (
        session.query(AuditEvent)
        .filter_by(action="FINDING_RESOLVED", subject=f"finding:{finding.id}")
        .count()
        == 1
    )

    session.add(
        AssetComponent(
            asset_id=asset.id,
            component_id=component.id,
            scope="direct",
            observed_at=datetime.now(UTC),
            scan_run_id=run_id,
        )
    )
    session.flush()
    assert sync_malicious_packages(session, asset_id=asset.id)["regressed"] == 1
    assert finding.state == "regressed"


def test_a_withdrawn_malicious_advisory_resolves_it(session, monkeypatch):
    _same_session(session, monkeypatch)
    mal_id, package, asset, _ = _setup(session)
    intel_jobs.correlate_one_advisory({"vulnerability_id": mal_id})
    upsert_advisory(
        session,
        parse(
            _advisory(
                mal_id,
                package,
                modified="2026-11-02T00:00:00Z",
                withdrawn="2026-11-02T00:00:00Z",
            )
        ),
    )
    result = intel_jobs.correlate_one_advisory({"vulnerability_id": mal_id})
    assert result["malicious_packages"] == {"resolved": 1}
    assert _malicious(session, asset)[0].state == "resolved"


def test_a_sync_needs_a_scope(session):
    with pytest.raises(ValueError):
        sync_malicious_packages(session)
