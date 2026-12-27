from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from athena.db.models import Asset
from athena.inventory.purl import build_purl, parse_purl
from athena.workers.node_ingest import (
    PACKAGE_ECOSYSTEM,
    _distro_release,
    _process_name,
    _system_info,
)

MACOS_INFO = {
    "hostname": "mac-01",
    "os": "darwin",
    "os_version": "macOS 27.2.1",
    "os_id": "macos",
    "os_version_id": "27.2.1",
    "os_build": "26B131",
    "kernel": "27.2.0",
    "arch": "arm64",
}


def test_a_mac_reports_macos_and_its_product_version():
    assert _distro_release(MACOS_INFO) == ("macos", "27.2.1")
    assert _distro_release({"os": "darwin", "os_version": "macOS 27.2.1"}) == ("macos", "27.2")


def test_system_info_populates_the_host_attributes_for_a_mac():
    asset = Asset(kind="host", identity_key="k", display_name="old", attributes={"keep": 1})
    summary = _system_info(None, asset=asset, data=dict(MACOS_INFO))
    assert asset.attributes == {
        "keep": 1,
        "os": "darwin",
        "os_version": "macOS 27.2.1",
        "distro": "macos",
        "distro_release": "27.2.1",
        "kernel": "27.2.0",
        "os_build": "26B131",
        "arch": "arm64",
        "hostname": "mac-01",
    }
    assert asset.display_name == "mac-01"
    assert summary == {"os": "macOS 27.2.1", "distro_release": "27.2.1"}


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("com.docker.backend", "com.docker.backend"),
        ("python3.14", "python3.14"),
        ("rapportd", "rapportd"),
        ("Google\\x20Chrome\\x20Helper", None),
        ("a b", None),
    ],
)
def test_process_names_reported_by_lsof_are_kept(raw, expected):
    assert _process_name(raw) == expected


@pytest.mark.parametrize(
    ("source", "name", "version", "purl"),
    [
        ("brew", "openssl@3", "3.5.9", "pkg:brew/openssl%403@3.5.9"),
        ("brew", "docker-desktop", "4.83.0,234302", "pkg:brew/docker-desktop@4.83.0%2C234302"),
        ("pypi", "Requests_OAuthlib", "2.0.0", "pkg:pypi/requests-oauthlib@2.0.0"),
        ("npm", "@anthropic-ai/claude-code", "2.1.0", "pkg:npm/@anthropic-ai/claude-code@2.1.0"),
    ],
)
def test_mac_package_sources_map_to_ecosystems_and_purls(source, name, version, purl):
    ecosystem = PACKAGE_ECOSYSTEM[source]
    assert ecosystem == source
    assert build_purl(ecosystem, name, version) == purl
    assert parse_purl(purl)["ecosystem"] == ecosystem


def test_a_linux_source_is_still_mapped_the_same_way():
    assert {k: PACKAGE_ECOSYSTEM[k] for k in ("deb", "rpm", "apk")} == {
        "deb": "deb", "rpm": "rpm", "apk": "apk",
    }
    assert PACKAGE_ECOSYSTEM.get("snap", "generic") == "generic"


def _advisory(session, ecosystem: str, package: str, fixed: str) -> str:
    from athena.intel.ingest import upsert_advisory
    from athena.intel.osv import parse

    vuln_id = f"GHSA-{uuid.uuid4().hex[:4]}-{uuid.uuid4().hex[:4]}-{uuid.uuid4().hex[:4]}"
    upsert_advisory(
        session,
        parse(
            {
                "id": vuln_id,
                "affected": [
                    {
                        "package": {"ecosystem": ecosystem, "name": package},
                        "ranges": [
                            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}
                        ],
                    }
                ],
                "modified": "2026-11-01T00:00:00Z",
            }
        ),
    )
    return vuln_id


def _mac(session) -> Asset:
    from athena.inventory.identity import AssetKind
    from athena.inventory.service import register_asset

    host, _ = register_asset(
        session, kind=AssetKind.HOST, identity_key=f"host:{uuid.uuid4()}", display_name="mac",
    )
    host.attributes = {**(host.attributes or {}), "distro": "macos", "distro_release": "27.2.1"}
    session.flush()
    return host


def test_mac_packages_are_stored_and_pypi_and_npm_are_correlated_against_osv(session):
    from athena.correlation.engine import correlate_asset
    from athena.db.models import AssetComponent, Component, Finding
    from athena.inventory.service import start_scan
    from athena.workers.node_ingest import _packages

    suffix = uuid.uuid4().hex[:8]
    py_name, npm_name, brew_name = f"Py_Lib-{suffix}", f"@acme/cli-{suffix}", f"openssl@{suffix}"
    py_vuln = _advisory(session, "PyPI", f"py-lib-{suffix}", "2.0.0")
    npm_vuln = _advisory(session, "npm", npm_name, "3.0.0")
    _advisory(session, "npm", f"@acme/fixed-{suffix}", "1.0.0")

    host = _mac(session)
    run = start_scan(session, asset=host, kind="host", tool="athena-node/list_packages")
    stats = _packages(
        session,
        asset=host,
        run=run,
        data=[
            {"name": brew_name, "version": "3.5.9", "source": "brew"},
            {"name": py_name, "version": "1.4.0", "source": "pypi"},
            {"name": npm_name, "version": "2.9.1", "source": "npm"},
            {"name": f"@acme/fixed-{suffix}", "version": "1.0.0", "source": "npm"},
        ],
    )
    session.flush()
    assert stats["packages"] == 4

    rows = session.execute(
        select(Component.ecosystem, Component.name, Component.purl, AssetComponent.scope)
        .join(AssetComponent, AssetComponent.component_id == Component.id)
        .where(AssetComponent.asset_id == host.id)
    ).all()
    assert sorted((r.ecosystem, r.purl) for r in rows) == sorted(
        [
            ("brew", f"pkg:brew/openssl%40{suffix}@3.5.9"),
            ("pypi", f"pkg:pypi/py-lib-{suffix}@1.4.0"),
            ("npm", f"pkg:npm/@acme/cli-{suffix}@2.9.1"),
            ("npm", f"pkg:npm/@acme/fixed-{suffix}@1.0.0"),
        ]
    )
    assert {r.scope for r in rows} == {"os"}

    result = correlate_asset(session, host)
    session.flush()
    findings = session.execute(
        select(Finding.vulnerability_id, Component.ecosystem)
        .join(Component, Component.id == Finding.component_id)
        .where(Finding.asset_id == host.id)
    ).all()
    assert sorted(findings) == sorted([(npm_vuln, "npm"), (py_vuln, "pypi")])
    assert result["matched"] == 2


def test_a_brew_component_is_kept_but_never_matched(session):
    from athena.correlation.engine import correlate_asset
    from athena.db.models import Finding
    from athena.inventory.service import start_scan
    from athena.workers.node_ingest import _packages

    name = f"zlib-{uuid.uuid4().hex[:8]}"
    _advisory(session, "PyPI", name, "9.0.0")
    _advisory(session, "npm", name, "9.0.0")
    host = _mac(session)
    run = start_scan(session, asset=host, kind="host", tool="athena-node/list_packages")
    _packages(
        session, asset=host, run=run, data=[{"name": name, "version": "1.0", "source": "brew"}]
    )
    session.flush()

    result = correlate_asset(session, host)
    assert result["components"] == 1
    assert result["matched"] == 0
    assert session.execute(select(Finding).where(Finding.asset_id == host.id)).first() is None
