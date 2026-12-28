from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from athena.db.models import (
    AffectedRange,
    Asset,
    AssetComponent,
    Component,
    Finding,
    IntelSource,
    Job,
    ScanRun,
    Suppression,
    Vulnerability,
)
from athena.findings import FindingQuery, query_findings
from athena.findings.software import software
from athena.intel.nvd import CPE_ECOSYSTEM, cpe_package

pytestmark = pytest.mark.usefixtures("engine")


@pytest.fixture(autouse=True)
def empty(session):
    session.query(Finding).delete()
    session.query(AssetComponent).delete()
    session.query(IntelSource).delete()
    session.flush()


def _feed(session, name, *, ok=True):
    session.add(IntelSource(name=name, last_success_at=datetime.now(UTC) if ok else None))
    session.flush()


def _device(session, name="mac", **attributes):
    asset = Asset(
        kind="host", identity_key=f"sw:{name}:{uuid.uuid4()}", display_name=name,
        attributes=attributes,
    )
    session.add(asset)
    session.flush()
    return asset


def _install(session, asset, ecosystem, name, version="1.0.0"):
    component = (
        session.query(Component).filter_by(ecosystem=ecosystem, name=name, version=version)
        .one_or_none()
    )
    if component is None:
        component = Component(ecosystem=ecosystem, name=name, version=version)
        session.add(component)
        session.flush()
    run = ScanRun(asset_id=asset.id, kind="packages", tool="test", tool_version="1",
                  status="succeeded")
    session.add(run)
    session.flush()
    session.add(AssetComponent(
        asset_id=asset.id, component_id=component.id, scope="os", scan_run_id=run.id,
    ))
    session.flush()
    return component


def _job(session, kind, payload, *, at=None, succeeded=True):
    """A job that ran at `at`, or one still waiting when `succeeded` is None."""
    at = at or datetime.now(UTC) + timedelta(minutes=5)
    session.add(Job(
        kind=kind, key=f"sw-{uuid.uuid4()}", payload=payload, succeeded=succeeded,
        started_at=None if succeeded is None else at,
        finished_at=None if succeeded is None else at,
    ))
    session.flush()


def _match(session, *assets, **how):
    for asset in assets:
        _job(session, "correlate.asset", {"asset_id": str(asset.id)}, **how)


def _advisory(session, cve, name, *, stored, ecosystem="pypi", withdrawn=None):
    session.add(Vulnerability(
        id=cve, content_hash=cve, first_ingested_at=stored, withdrawn_at=withdrawn,
    ))
    session.flush()
    session.add(AffectedRange(
        vulnerability_id=cve, ecosystem=ecosystem, package=name, source="osv", authority=1,
    ))
    session.flush()


def _problem(session, asset, component, cve, *, fix="2.0.0", cvss=7.5, kev=False,
             malicious=False, band=None, reviewed=True):
    if session.get(Vulnerability, cve) is None:
        session.add(Vulnerability(
            id=cve, summary=f"summary for {cve}", cvss_score=cvss, kev=kev,
            malicious=malicious, content_hash=cve,
        ))
        session.flush()
    session.add(Finding(
        group_key=cve, vulnerability_id=cve, asset_id=asset.id, component_id=component.id,
        state="discovered" if fix else "no_fix_available", match_method="purl_exact",
        match_confidence=0.95, fixed_version=fix, risk_band=band, advisory_revision=1,
        investigation_id=uuid.uuid4() if band and reviewed else None,
    ))
    session.flush()


def test_a_program_is_counted_once_and_updates_to_the_highest_fix(session):
    _feed(session, "osv:pypi")
    mac, server = _device(session), _device(session, "server")
    old = _install(session, mac, "pypi", "sw-pip", "21.2.4")
    older = _install(session, server, "pypi", "sw-pip", "9.0.0")
    _problem(session, mac, old, "CVE-SW-1", fix="9.3")
    _problem(session, mac, old, "CVE-SW-2", fix="26.1.2", cvss=5.0)
    _problem(session, server, older, "CVE-SW-1", fix="9.3")

    out = software(session)

    assert out["total"] == 1
    assert out["counts"]["needs_update"] == 1
    assert out["problems"] == 2
    assert out["levels"] == {"critical": 0, "high": 1, "medium": 1, "low": 0, "unrated": 0}
    (program,) = out["programs"]
    assert program["name"] == "sw-pip"
    assert program["problems"] == 2
    assert program["update_to"] == "26.1.2"
    assert program["versions"] == ["21.2.4", "9.0.0"]
    assert program["devices"] == 2


def test_no_feed_for_a_kind_of_software_is_not_checked_rather_than_clear(session):
    _feed(session, "osv:pypi")
    _feed(session, "osv:npm", ok=False)
    mac = _device(session)
    _install(session, mac, "pypi", "sw-six")
    _install(session, mac, "npm", "sw-corepack")
    _install(session, mac, "brew", "sw-wget")
    _install(session, mac, "brew", "sw-jq")
    _match(session, mac)

    out = software(session)

    assert out["counts"]["clear"] == 1
    assert out["counts"]["not_checked"] == 3
    assert out["not_checked"] == [
        {"ecosystem": "brew", "programs": 2}, {"ecosystem": "npm", "programs": 1},
    ]


def test_a_distribution_is_checked_only_by_its_own_feed_and_a_known_release(session):
    _feed(session, "osv:debian")
    known = _device(session, distro="debian", distro_release="12")
    other = _device(session, distro="ubuntu", distro_release="24.04")
    vague = _device(session, distro="debian")
    for device, name in ((known, "sw-a"), (other, "sw-b"), (vague, "sw-c")):
        _install(session, device, "deb", name)
    _match(session, known, other, vague)

    counts = software(session)["counts"]

    assert (counts["clear"], counts["not_checked"]) == (1, 2)


def test_unchecked_on_one_device_is_not_clear(session):
    _feed(session, "osv:debian")
    debian = _device(session, distro="debian", distro_release="12")
    kali = _device(session, distro="kali", distro_release="2026.1")
    for device in (debian, kali):
        _install(session, device, "deb", "sw-ssl")
    _match(session, debian, kali)

    assert software(session)["counts"]["not_checked"] == 1


def test_problems_held_out_of_the_list_never_read_as_clear(session):
    _feed(session, "osv:pypi")
    mac = _device(session)
    mac.baseline_at = datetime.now(UTC) + timedelta(days=1)
    _problem(session, mac, _install(session, mac, "pypi", "sw-old"), "CVE-SW-3")

    out = software(session)

    assert out["counts"]["set_aside"] == 1
    assert out["counts"]["clear"] == 0
    assert out["programs"] == []


def test_a_problem_without_a_fix_is_shown_as_one(session):
    _feed(session, "osv:pypi")
    mac = _device(session)
    _problem(session, mac, _install(session, mac, "pypi", "sw-stuck"), "CVE-SW-4", fix=None)

    out = software(session)

    assert out["counts"]["no_fix"] == 1
    assert out["programs"][0]["update_to"] is None
    assert out["programs"][0]["without_fix"] == 1


def test_malware_leads_and_has_no_version_to_update_to(session):
    _feed(session, "osv:npm")
    mac = _device(session)
    _problem(session, mac, _install(session, mac, "npm", "sw-a-bad"), "CVE-SW-5", cvss=9.9,
             kev=True)
    _problem(session, mac, _install(session, mac, "npm", "sw-z-evil"), "MAL-SW-1", cvss=None,
             malicious=True)

    out = software(session)

    assert [p["name"] for p in out["programs"]] == ["sw-z-evil", "sw-a-bad"]
    assert out["programs"][0]["update_to"] is None
    assert (out["malicious"], out["known_exploited"]) == (1, 1)


def test_an_assessed_band_replaces_the_published_severity(session):
    mac = _device(session)
    _problem(session, mac, _install(session, mac, "pypi", "sw-low"), "CVE-SW-6", cvss=9.8,
             band="informational")

    assert software(session)["levels"]["low"] == 1


def test_removed_devices_do_not_count(session):
    _feed(session, "osv:pypi")
    gone = _device(session)
    _problem(session, gone, _install(session, gone, "pypi", "sw-gone"), "CVE-SW-7")
    gone.tombstoned_at = datetime.now(UTC)
    session.flush()

    assert software(session)["total"] == 0


def test_findings_can_be_narrowed_to_one_program_or_searched_by_its_name(session):
    mac = _device(session)
    _problem(session, mac, _install(session, mac, "pypi", "sw-one"), "CVE-SW-8")
    _problem(session, mac, _install(session, mac, "npm", "sw-one"), "CVE-SW-9")
    _problem(session, mac, _install(session, mac, "pypi", "sw-two"), "CVE-SW-10")

    def ids(**query):
        page = query_findings(session, FindingQuery(**query))
        return {g["vulnerability_id"] for g in page.groups}

    assert ids(program="pypi:sw-one") == {"CVE-SW-8"}
    assert ids(q="SW-ONE") == {"CVE-SW-8", "CVE-SW-9"}
    assert ids(program="nonsense") == set()


def test_history_counts_a_problem_fixed_only_once_its_program_is_gone(session):
    mac = _device(session)
    now = datetime.now(UTC)
    for name, cve, state, removed in (
        ("open", "CVE-H-1", "discovered", False),
        ("updated", "CVE-H-2", "unmatched", True),
        ("withdrawn", "CVE-H-3", "unmatched", False),
    ):
        component = _install(session, mac, "pypi", name)
        _problem(session, mac, component, cve)
        finding = session.query(Finding).filter_by(vulnerability_id=cve).one()
        finding.first_seen = now - timedelta(days=3, hours=1)
        finding.state, finding.state_changed_at = state, now - timedelta(hours=1)
        if removed:
            session.query(AssetComponent).filter_by(component_id=component.id).delete()
    session.flush()

    history = software(session)["history"]
    assert history["found"] == [0] * 10 + [3, 0, 0, 0]
    assert history["fixed"] == [0] * 13 + [1]


def test_an_update_that_still_has_the_problem_is_neither_new_nor_fixed(session):
    mac = _device(session)
    now = datetime.now(UTC)
    old = _install(session, mac, "pypi", "pip", "1.0.0")
    _problem(session, mac, old, "CVE-H-4")
    finding = session.query(Finding).one()
    finding.first_seen, finding.state = now - timedelta(days=30), "unmatched"
    session.query(AssetComponent).filter_by(component_id=old.id).delete()
    _problem(session, mac, _install(session, mac, "pypi", "pip", "1.1.0"), "CVE-H-4")

    history = software(session)["history"]
    assert sum(history["found"]) == sum(history["fixed"]) == 0


def test_programs_inside_images_are_told_apart_from_devices(session):
    image = Asset(kind="image", identity_key=f"sw:{uuid.uuid4()}", display_name="web:1")
    session.add(image)
    session.flush()
    _problem(session, image, _install(session, image, "npm", "left-pad"), "CVE-H-5")
    program = software(session)["programs"][0]
    assert (program["devices"], program["images"]) == (0, 1)


def test_more_serious_problems_rank_before_more_problems(session):
    mac = _device(session)
    many, few = _install(session, mac, "pypi", "many"), _install(session, mac, "pypi", "few")
    _problem(session, mac, many, "CVE-R-1", cvss=7.5)
    for n in range(3):
        _problem(session, mac, many, f"CVE-R-1{n}", cvss=5.0)
    _problem(session, mac, few, "CVE-R-2", cvss=7.5)
    _problem(session, mac, few, "CVE-R-3", cvss=8.0)
    assert [p["name"] for p in software(session)["programs"]] == ["few", "many"]


def test_a_fixed_problem_leaves_the_list_and_the_count(session):
    mac = _device(session)
    _problem(session, mac, _install(session, mac, "pypi", "pip"), "CVE-G-1")
    session.query(Finding).one().state = "resolved"
    session.flush()
    assert software(session)["problems"] == 0
    assert query_findings(session, FindingQuery()).groups == []
    assert len(query_findings(session, FindingQuery(state="resolved")).groups) == 1


def test_a_baseline_band_does_not_replace_the_published_severity(session):
    mac = _device(session)
    pkg = _install(session, mac, "pypi", "sw-base")
    _problem(session, mac, pkg, "CVE-BASE-1", cvss=8.8, band="low", reviewed=False)
    _problem(session, mac, pkg, "CVE-BASE-2", cvss=4.6, band="medium", reviewed=False)

    assert software(session)["levels"]["high"] == 1
    page = query_findings(session, FindingQuery(sort="level"))
    assert [(g["group_key"], g["level"]) for g in page.groups] == [
        ("CVE-BASE-1", "high"), ("CVE-BASE-2", "medium"),
    ]
    first = query_findings(session, FindingQuery(sort="level", limit=1))
    rest = query_findings(session, FindingQuery(sort="level", limit=1, cursor=first.next_cursor))
    assert [g["group_key"] for g in rest.groups] == ["CVE-BASE-2"]


def _status(session):
    return next(status for status, n in software(session)["counts"].items() if n)


def test_a_feed_alone_does_not_clear_what_was_never_matched(session):
    _feed(session, "osv:pypi")
    mac, server = _device(session), _device(session, "server")
    for device in (mac, server):
        _install(session, device, "pypi", "sw-six")
    assert _status(session) == "not_checked"

    _match(session, mac, server, succeeded=None)
    _match(session, mac, server, succeeded=False)
    _match(session, mac, server, at=datetime.now(UTC) - timedelta(hours=1))
    assert _status(session) == "not_checked"

    _match(session, mac)
    assert _status(session) == "not_checked"
    _match(session, server)
    assert _status(session) == "clear"


def test_a_new_advisory_must_be_matched_before_its_program_is_clear_again(session):
    _feed(session, "osv:pypi")
    mac = _device(session)
    _install(session, mac, "pypi", "sw-six")
    matched = datetime.now(UTC) + timedelta(hours=1)
    _match(session, mac, at=matched)
    stored = matched + timedelta(hours=1)
    _advisory(session, "CVE-N-1", "sw-other", stored=stored)
    _advisory(session, "CVE-N-2", "sw-six", stored=stored, withdrawn=stored)
    assert _status(session) == "clear"

    _advisory(session, "CVE-N-3", "sw-six", stored=stored)
    about = {"vulnerability_id": "CVE-N-3"}
    assert _status(session) == "not_checked"
    _job(session, "correlate.advisory", about, at=stored + timedelta(hours=1), succeeded=False)
    assert _status(session) == "not_checked"
    _job(session, "correlate.advisory", about, at=stored + timedelta(hours=2))
    assert _status(session) == "clear"

    _job(session, "correlate.advisory", about, succeeded=None)
    assert _status(session) == "not_checked"


def test_matching_the_whole_device_again_also_covers_a_new_advisory(session):
    _feed(session, "osv:pypi")
    mac = _device(session)
    _install(session, mac, "pypi", "sw-six")
    stored = datetime.now(UTC) + timedelta(hours=1)
    _match(session, mac, at=stored + timedelta(seconds=2))
    _advisory(session, "CVE-N-4", "sw-six", stored=stored)
    assert _status(session) == "not_checked"
    _match(session, mac, at=stored + timedelta(minutes=2))
    assert _status(session) == "clear"


def test_an_advisory_that_names_the_program_by_cpe_counts_too(session):
    _feed(session, "osv:pypi")
    mac = _device(session)
    _install(session, mac, "pypi", "sw-six").cpe = "cpe:2.3:a:acme:six:1.0.0:*:*:*:*:*:*:*"
    _match(session, mac)
    assert _status(session) == "clear"
    _advisory(session, "CVE-N-5", cpe_package("cpe:2.3:a:acme:six:1.0.0:*:*:*:*:*:*:*"),
              ecosystem=CPE_ECOSYSTEM, stored=datetime.now(UTC) + timedelta(hours=1))
    assert _status(session) == "not_checked"


def test_a_hidden_problem_lends_nothing_to_the_one_still_shown(session):
    mac, server = _device(session), _device(session, "server")
    pkg = _install(session, mac, "pypi", "sw-mixed")
    session.add(AssetComponent(
        asset_id=server.id, component_id=pkg.id, scope="os", scan_run_id=uuid.uuid4(),
    ))
    _problem(session, mac, pkg, "CVE-M-1", fix=None, cvss=5.0)
    _problem(session, server, pkg, "CVE-M-1", fix="3.0.0", band="critical")

    (both,) = software(session)["programs"]
    assert (both["status"], both["update_to"]) == ("needs_update", "3.0.0")
    assert (both["problems"], both["without_fix"]) == (1, 1)

    session.add(Suppression(
        vulnerability_id="CVE-M-1", asset_id=server.id, reason_code="accepted_risk",
        reason="accepted on this server for the test", created_by="t",
    ))
    session.flush()
    (left,) = software(session)["programs"]
    assert (left["status"], left["update_to"]) == ("no_fix", None)
    assert left["levels"]["critical"] == 0 and left["levels"]["medium"] == 1
