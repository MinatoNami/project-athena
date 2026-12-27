from __future__ import annotations

import copy
import json
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from athena.config import Settings
from athena.correlation.engine import correlate_advisory
from athena.db.models import (
    AffectedRange,
    Asset,
    AssetComponent,
    Component,
    Evidence,
    Finding,
    IntelSource,
    Job,
    ScanRun,
    Vulnerability,
)
from athena.intel import csaf, feeds
from athena.intel.authority import Authority
from athena.versions import in_affected_range
from athena.workers import intel_jobs, scheduler

FIXTURES = Path(__file__).parent / "fixtures" / "csaf"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def _by_package(advisory) -> dict[tuple[str, str | None, str], object]:
    return {(r.package, r.distro_release, r.channel): r for r in advisory.ranges}


def test_a_csaf_2_0_red_hat_advisory_becomes_rpm_ranges_per_stream():
    parsed = csaf.parse(_load("rhsa-2099_0001.json"))

    assert parsed.source_record == "csaf:RHSA-2099:0001"
    assert parsed.withdrawn_at is None
    advisories = {a.id: a for a in parsed.advisories}
    assert set(advisories) == {"CVE-2099-10001", "CVE-2099-10002"}
    assert parsed.unmapped == ["CVE-2099-10003"]

    smuggling = advisories["CVE-2099-10001"]
    assert smuggling.aliases == ["RHSA-2099:0001"]
    assert smuggling.source_record == "csaf:RHSA-2099:0001"
    assert smuggling.severity == "high"
    assert smuggling.cwe == ["CWE-444"]
    assert smuggling.scoring_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    assert smuggling.published_at == datetime(2099, 1, 5, tzinfo=UTC)

    ranges = _by_package(smuggling)
    assert set(ranges) == {
        ("httpd", "9", "standard"),
        ("mod_ssl", "9", "standard"),
        ("httpd", "9.2", "eus"),
    }
    main = ranges[("httpd", "9", "standard")]
    assert (main.ecosystem, main.introduced, main.fixed) == ("rpm", "0", "2.4.62-1.el9")
    assert (main.source, main.distro, main.authority) == (
        "redhat",
        "redhat",
        Authority.DISTRO_TRACKER,
    )
    assert ranges[("mod_ssl", "9", "standard")].fixed == "1:2.4.62-1.el9"
    assert ranges[("httpd", "9.2", "eus")].fixed == "2.4.53-11.el9_2.5"


def test_csaf_fixed_versions_order_with_the_rpm_comparator():
    ranges = _by_package(csaf.parse(_load("rhsa-2099_0001.json")).advisories[0])
    main = ranges[("httpd", "9", "standard")]
    eus = ranges[("httpd", "9.2", "eus")]
    mod_ssl = ranges[("mod_ssl", "9", "standard")]

    assert in_affected_range("rpm", "2.4.57-8.el9", introduced=main.introduced, fixed=main.fixed)
    assert not in_affected_range("rpm", "2.4.62-1.el9", introduced="0", fixed=main.fixed)
    assert not in_affected_range("rpm", "2.4.62-1.el9_5.1", introduced="0", fixed=main.fixed)
    assert in_affected_range("rpm", "2.4.53-11.el9_2.4", introduced="0", fixed=eus.fixed)
    assert not in_affected_range("rpm", "2.4.53-11.el9_2.10", introduced="0", fixed=eus.fixed)
    assert in_affected_range("rpm", "1:2.4.57-8.el9", introduced="0", fixed=mod_ssl.fixed)
    assert not in_affected_range("rpm", "1:2.4.62-1.el9", introduced="0", fixed=mod_ssl.fixed)


def test_a_csaf_2_1_document_reads_purls_metrics_and_cwes():
    parsed = csaf.parse(_load("alsa-2099_0007.json"))

    [advisory] = parsed.advisories
    assert advisory.id == "CVE-2099-20001"
    assert advisory.aliases == ["ALSA-2099:0007"]
    assert advisory.cwe == ["CWE-787"]
    assert advisory.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    assert advisory.scoring_vector == advisory.cvss_vector
    assert advisory.published_at == datetime(2099, 1, 30, tzinfo=UTC)
    assert advisory.modified_at == datetime(2099, 2, 3, tzinfo=UTC)

    ranges = _by_package(advisory)
    assert set(ranges) == {("openssl", "9", "standard"), ("openssl-libs", "9", "standard")}
    for r in ranges.values():
        assert (r.fixed, r.source, r.distro) == ("1:3.2.2-6.el9_5.1", "alma", "alma")
        assert r.authority == Authority.DISTRO_TRACKER


def test_a_withdrawn_csaf_2_1_document_carries_only_its_withdrawal():
    parsed = csaf.parse(_load("alsa-2099_0007-withdrawn.json"))

    assert parsed.source_record == "csaf:ALSA-2099:0007"
    assert parsed.withdrawn_at == datetime(2099, 2, 5, tzinfo=UTC)
    assert parsed.advisories == []


def test_a_superseded_document_is_withdrawn_like_a_withdrawn_one():
    document = _load("alsa-2099_0007.json")
    document["document"]["category"] = "csaf_superseded"

    assert csaf.parse(document).withdrawn_at == datetime(2099, 2, 3, tzinfo=UTC)


def test_an_unversioned_known_affected_package_is_affected_without_a_fix_on_its_release():
    [advisory] = csaf.parse(_load("rhsa-vex-2099_30001.json")).advisories

    ranges = _by_package(advisory)
    assert set(ranges) == {("openssl", "8", "standard"), ("openssl", "9", "standard")}
    unfixed = ranges[("openssl", "8", "standard")]
    assert (unfixed.introduced, unfixed.fixed, unfixed.last_affected) == ("0", None, None)
    assert ranges[("openssl", "9", "standard")].fixed == "1:3.2.2-7.el9"
    assert advisory.aliases == []
    assert advisory.severity == "low"


def test_a_versioned_known_affected_package_is_that_exact_version():
    document = _load("rhsa-2099_0001.json")
    status = document["vulnerabilities"][1]["product_status"]
    status["known_affected"] = status.pop("fixed")

    [mod_ssl] = csaf.parse(document).advisories[1].ranges
    assert (mod_ssl.introduced, mod_ssl.last_affected, mod_ssl.fixed) == (
        "1:2.4.62-1.el9",
        "1:2.4.62-1.el9",
        None,
    )


def test_a_publisher_that_is_not_the_distribution_cannot_speak_for_it():
    document = _load("rhsa-2099_0001.json")
    document["document"]["publisher"]["namespace"] = "https://example.com"

    for advisory in csaf.parse(document).advisories:
        for r in advisory.ranges:
            assert r.source == "csaf"
            assert r.distro == "redhat"
            assert r.authority == Authority.VENDOR_BULLETIN


def test_a_fix_for_one_distribution_does_not_erase_another_distributions_open_range():
    products = {
        "rhel-fixed": csaf._Product(purl="pkg:rpm/redhat/openssl@3.0.7-2.el9?distro=rhel-9"),
        "rocky-open": csaf._Product(purl="pkg:rpm/rocky/openssl?distro=rocky-9"),
    }
    status = {"fixed": ["rhel-fixed"], "known_affected": ["rocky-open"]}

    ranges = csaf._ranges(status, products, {}, trusted_distro=None)

    by_distro = {r.distro: r for r in ranges}
    assert set(by_distro) == {"redhat", "rocky"}
    assert by_distro["redhat"].fixed == "3.0.7-2.el9"
    assert (by_distro["rocky"].introduced, by_distro["rocky"].fixed) == ("0", None)


def test_a_platform_that_is_not_an_rpm_distribution_yields_no_range():
    document = _load("rhsa-2099_0001.json")
    for branch in document["product_tree"]["branches"][0]["branches"][0]["branches"]:
        branch["product"]["product_identification_helper"]["cpe"] = (
            "cpe:/a:redhat:openshift:4.16::el9"
        )

    parsed = csaf.parse(document)
    assert parsed.advisories == []
    assert parsed.unmapped == ["CVE-2099-10001", "CVE-2099-10002", "CVE-2099-10003"]


@pytest.mark.parametrize(
    "document",
    [
        {},
        {"document": {"csaf_version": "1.2", "tracking": {"id": "X"}}},
        {"document": {"csaf_version": "2.0", "tracking": {}}},
        [],
    ],
)
def test_something_that_is_not_a_supported_csaf_document_is_refused(document):
    with pytest.raises(csaf.CsafError):
        csaf.parse(document)


def test_rolie_entries_resolve_relative_links_and_drop_other_hosts():
    feed_url = "https://csaf.example.test/rolie/feed.json"
    feed = {
        "feed": {
            "entry": [
                {"updated": "2099-01-02T00:00:00Z", "content": {"src": "../2099/a.json"}},
                {
                    "updated": "2099-01-01T00:00:00Z",
                    "link": [{"rel": "self", "href": "https://csaf.example.test/2099/b.json"}],
                },
                {"updated": "2099-01-03T00:00:00Z", "content": {"src": "https://evil.test/c.json"}},
                {
                    "updated": "2099-01-03T00:00:00Z",
                    "content": {"src": "http://csaf.example.test/d.json"},
                },
                {"content": {"src": "e.json"}},
            ]
        }
    }

    entries = csaf.merge_index(csaf.rolie_entries(feed, feed_url))
    assert [e.url for e in entries] == [
        "https://csaf.example.test/2099/b.json",
        "https://csaf.example.test/2099/a.json",
    ]


def test_changes_csv_lists_documents_under_the_directory_only():
    body = (
        '"2099/a.json","2099-01-02T00:00:00Z"\n'
        '"../outside.json","2099-01-02T00:00:00Z"\n'
        '"2099/b.txt","2099-01-02T00:00:00Z"\n'
        '"2099/c.json","not a date"\n'
    )
    entries = csaf.changes_entries(body, "https://csaf.example.test/data")
    assert [e.url for e in entries] == ["https://csaf.example.test/data/2099/a.json"]


def test_the_cursor_skips_documents_already_read_including_ties():
    stamp = datetime(2099, 1, 1, tzinfo=UTC)
    a = csaf.IndexEntry(updated=stamp, url="https://x.test/a.json")
    b = csaf.IndexEntry(updated=stamp, url="https://x.test/b.json")
    later = csaf.IndexEntry(updated=datetime(2099, 1, 2, tzinfo=UTC), url="https://x.test/0.json")

    assert [e for e in (a, b, later) if csaf.after_cursor(e, a.cursor)] == [b, later]
    assert csaf.after_cursor(a, None)


def test_only_public_rolie_feeds_are_read():
    metadata = {
        "distributions": [
            {
                "rolie": {
                    "feeds": [
                        {"tlp_label": "WHITE", "url": "https://x.test/white.json"},
                        {"tlp_label": "CLEAR", "url": "https://x.test/clear.json"},
                        {"tlp_label": "AMBER", "url": "https://x.test/amber.json"},
                    ]
                }
            },
            {"directory_url": "https://x.test/dir/"},
        ]
    }
    assert csaf.public_rolie_feeds(metadata) == [
        "https://x.test/white.json",
        "https://x.test/clear.json",
    ]
    assert csaf.directory_urls(metadata) == ["https://x.test/dir/"]


def test_security_txt_names_only_https_csaf_locations():
    body = (
        "Contact: mailto:psirt@example.test\n"
        "CSAF: https://example.test/csaf/provider-metadata.json\n"
        "CSAF: http://example.test/insecure.json\n"
    )
    assert csaf.security_txt_urls(body) == ["https://example.test/csaf/provider-metadata.json"]


def test_a_configured_provider_is_scheduled_hourly(monkeypatch):
    monkeypatch.setattr(
        "athena.config._settings",
        Settings(csaf_providers="redhat.example.test, https://alma.example.test/p.json"),
    )
    assert scheduler.csaf_schedule() == [
        (
            "intel-csaf-redhat.example.test",
            scheduler.HOUR,
            "intel.poll.csaf",
            {"provider": "redhat.example.test"},
        ),
        (
            "intel-csaf-alma.example.test",
            scheduler.HOUR,
            "intel.poll.csaf",
            {"provider": "https://alma.example.test/p.json"},
        ),
    ]


def test_no_csaf_provider_is_configured_by_default():
    assert Settings().csaf_provider_list == []


def _host(session, package: str, version: str, release: str) -> Asset:
    asset = Asset(
        kind="host",
        identity_key=f"h-{uuid.uuid4().hex}",
        display_name="h",
        attributes={"distro": "rhel", "distro_release": release},
    )
    component = Component(ecosystem="rpm", name=package, version=version)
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
    return asset


def _findings(session, cve: str, asset: Asset) -> list[Finding]:
    return session.query(Finding).filter_by(vulnerability_id=cve, asset_id=asset.id).all()


@pytest.mark.usefixtures("engine")
def test_an_ingested_red_hat_advisory_finds_an_unpatched_rhel_minor_release(session):
    outcomes = csaf.ingest_document(session, _load("rhsa-2099_0001.json"))
    assert outcomes == {"CVE-2099-10001": "new", "CVE-2099-10002": "new"}

    old = _host(session, "httpd", "2.4.57-8.el9", "9.4")
    patched = _host(session, "httpd", "2.4.62-1.el9", "9.4")
    other_release = _host(session, "httpd", "2.4.37-65.el8", "8.10")
    correlate_advisory(session, "CVE-2099-10001")

    [finding] = _findings(session, "CVE-2099-10001", old)
    assert finding.match_method == "distro_advisory"
    assert finding.fixed_version == "2.4.62-1.el9"
    assert _findings(session, "CVE-2099-10001", patched) == []
    assert _findings(session, "CVE-2099-10001", other_release) == []

    stored = session.get(Vulnerability, "CVE-2099-10001")
    assert "RHSA-2099:0001" in stored.aliases
    assert csaf.ingest_document(session, _load("rhsa-2099_0001.json")) == {
        "CVE-2099-10001": "unchanged",
        "CVE-2099-10002": "unchanged",
    }


@pytest.mark.usefixtures("engine")
def test_a_withdrawn_document_retracts_its_ranges_and_unmatches_findings(session):
    csaf.ingest_document(session, _load("alsa-2099_0007.json"))
    host = _host(session, "openssl", "1:3.2.2-5.el9", "9.5")
    correlate_advisory(session, "CVE-2099-20001")
    [finding] = _findings(session, "CVE-2099-20001", host)
    revision = session.get(Vulnerability, "CVE-2099-20001").revision

    outcomes = csaf.ingest_document(session, _load("alsa-2099_0007-withdrawn.json"))
    assert outcomes == {"CVE-2099-20001": "revised"}

    vulnerability = session.get(Vulnerability, "CVE-2099-20001")
    session.refresh(vulnerability)
    assert vulnerability.withdrawn_at is None, "the document was withdrawn, not the CVE"
    assert vulnerability.revision == revision + 1
    assert (
        session.query(AffectedRange)
        .filter_by(vulnerability_id="CVE-2099-20001", source_record="csaf:ALSA-2099:0007")
        .count()
        == 0
    )
    correlate_advisory(session, "CVE-2099-20001")
    session.refresh(finding)
    assert finding.state == "unmatched"
    assert csaf.ingest_document(session, _load("alsa-2099_0007-withdrawn.json")) == {}


@pytest.mark.usefixtures("engine")
def test_a_revision_that_drops_a_cve_retracts_only_that_cve(session):
    csaf.ingest_document(session, _load("rhsa-2099_0001.json"))
    revised = _load("rhsa-2099_0001.json")
    revised["document"]["tracking"]["current_release_date"] = "2099-01-20T00:00:00+00:00"
    del revised["vulnerabilities"][1]

    outcomes = csaf.ingest_document(session, revised)
    assert outcomes["CVE-2099-10002"] == "revised"
    remaining = {
        r.vulnerability_id
        for r in session.query(AffectedRange).filter_by(source_record="csaf:RHSA-2099:0001")
    }
    assert remaining == {"CVE-2099-10001"}


PROVIDER = "csaf.example.test"
METADATA_URL = f"https://{PROVIDER}/.well-known/csaf/provider-metadata.json"


def _provider_site(documents: dict[str, dict], *, failing: set[str] = frozenset()):
    metadata = {
        "canonical_url": METADATA_URL,
        "distributions": [
            {"directory_url": f"https://{PROVIDER}/csaf/"},
            {
                "rolie": {
                    "feeds": [
                        {"tlp_label": "CLEAR", "url": f"https://{PROVIDER}/rolie/clear.json"},
                        {"tlp_label": "RED", "url": f"https://{PROVIDER}/rolie/red.json"},
                    ]
                }
            },
        ],
    }
    changes = "".join(
        f'"{name}","2099-01-0{i + 1}T00:00:00Z"\n'
        for i, name in enumerate(sorted(documents))
        if name.startswith("2099/")
    )
    rolie = {
        "feed": {
            "entry": [
                {"updated": "2099-02-01T00:00:00Z", "content": {"src": f"../csaf/{name}"}}
                for name in sorted(documents)
                if name.startswith("rolie/")
            ]
        }
    }
    requested: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested.append(url)
        path = request.url.path
        if url == METADATA_URL:
            return httpx.Response(200, json=metadata)
        if path == "/csaf/changes.csv":
            return httpx.Response(200, text=changes)
        if path == "/rolie/clear.json":
            return httpx.Response(200, json=rolie)
        name = path.removeprefix("/csaf/")
        if name in failing:
            return httpx.Response(503)
        if name in documents:
            return httpx.Response(200, json=documents[name])
        return httpx.Response(404)

    return handle, requested


@pytest.fixture
def csaf_job(session, monkeypatch):
    @contextmanager
    def same_session():
        yield session
        session.flush()

    monkeypatch.setattr(intel_jobs, "session_scope", same_session)
    provider = f"{uuid.uuid4().hex[:8]}.{PROVIDER}"
    monkeypatch.setattr(intel_jobs, "get_settings", lambda: Settings(csaf_providers=provider))

    def run(handle, **payload):
        monkeypatch.setattr(
            feeds,
            "http_client",
            lambda timeout=None: httpx.Client(transport=httpx.MockTransport(handle)),
        )
        return intel_jobs.poll_csaf({"provider": provider, **payload})

    run.source = f"csaf:{provider}"
    run.provider = provider
    return run


def _site_for(provider: str, documents, **kwargs):
    handle, requested = _provider_site(documents, **kwargs)

    def rehost(request: httpx.Request) -> httpx.Response:
        return handle(httpx.Request(request.method, request.url.copy_with(host=PROVIDER)))

    return rehost, requested


@pytest.mark.usefixtures("engine")
def test_the_poll_reads_directory_and_rolie_documents_once(session, csaf_job):
    documents = {
        "2099/rhsa-2099_0001.json": _load("rhsa-2099_0001.json"),
        "rolie/alsa-2099_0007.json": _load("alsa-2099_0007.json"),
    }
    handle, requested = _site_for(csaf_job.provider, documents)

    result = csaf_job(handle)
    assert result["status"] == "ok"
    assert (result["documents"], result["new"], result["skipped"]) == (2, 3, 0)
    assert not any("red.json" in url for url in requested)

    source = session.get(IntelSource, csaf_job.source)
    assert source.last_error is None
    assert source.cursor.endswith("/csaf/rolie/alsa-2099_0007.json")
    queued = {j.key for j in session.query(Job).filter(Job.kind == "correlate.advisory")}
    assert {"CVE-2099-10001", "CVE-2099-10002", "CVE-2099-20001"} <= queued

    again = csaf_job(handle)
    assert (again["status"], again["documents"]) == ("ok", 0)


@pytest.mark.usefixtures("engine")
def test_a_failed_document_keeps_the_cursor_at_the_last_one_read(session, csaf_job):
    documents = {
        "2099/rhsa-2099_0001.json": _load("rhsa-2099_0001.json"),
        "2099/rhsa-vex-2099_30001.json": _load("rhsa-vex-2099_30001.json"),
    }
    handle, _ = _site_for(csaf_job.provider, documents, failing={"2099/rhsa-vex-2099_30001.json"})

    result = csaf_job(handle)
    assert result["status"] == "failed"
    assert result["documents"] == 1
    source = session.get(IntelSource, csaf_job.source)
    assert source.last_success_at is None
    assert "503" in source.last_error
    assert source.cursor.endswith("/csaf/2099/rhsa-2099_0001.json")

    healed, _ = _site_for(csaf_job.provider, documents)
    retried = csaf_job(healed)
    assert (retried["status"], retried["documents"]) == ("ok", 1)


@pytest.mark.usefixtures("engine")
def test_the_poll_reads_at_most_its_limit_and_resumes(session, csaf_job):
    documents = {
        "2099/rhsa-2099_0001.json": _load("rhsa-2099_0001.json"),
        "2099/rhsa-vex-2099_30001.json": _load("rhsa-vex-2099_30001.json"),
    }
    handle, _ = _site_for(csaf_job.provider, documents)

    assert csaf_job(handle, limit=1)["documents"] == 1
    assert csaf_job(handle, limit=1)["documents"] == 1
    assert csaf_job(handle, limit=1)["documents"] == 0


@pytest.mark.usefixtures("engine")
def test_an_unreadable_document_is_skipped_and_reported(session, csaf_job):
    broken = copy.deepcopy(_load("rhsa-2099_0001.json"))
    broken["document"]["csaf_version"] = "3.0"
    handle, _ = _site_for(csaf_job.provider, {"2099/broken.json": broken})

    result = csaf_job(handle)
    assert (result["status"], result["skipped"]) == ("ok", 1)
    source = session.get(IntelSource, csaf_job.source)
    assert "could not be read" in source.last_error


def test_a_provider_that_is_not_configured_is_refused(monkeypatch):
    monkeypatch.setattr(intel_jobs, "get_settings", lambda: Settings(csaf_providers=""))
    result = intel_jobs.poll_csaf({"provider": "attacker.test"})
    assert result["status"] == "refused"


def test_a_plain_http_provider_url_is_refused():
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200))) as client:
        with pytest.raises(feeds.FeedError):
            feeds.discover_csaf_provider(client, "http://csaf.example.test/p.json")


@pytest.mark.parametrize(
    ("status", "bounds"),
    [
        ("first_affected", ("1:2.4.62-1.el9", None, None)),
        ("last_affected", ("0", None, "1:2.4.62-1.el9")),
        ("first_fixed", ("0", "1:2.4.62-1.el9", None)),
    ],
)
def test_first_and_last_statuses_bound_the_range_on_their_side(status, bounds):
    document = _load("rhsa-2099_0001.json")
    product_status = document["vulnerabilities"][1]["product_status"]
    product_status[status] = product_status.pop("fixed")

    [mod_ssl] = csaf.parse(document).advisories[1].ranges
    assert (mod_ssl.introduced, mod_ssl.fixed, mod_ssl.last_affected) == bounds


@pytest.mark.usefixtures("engine")
def test_an_eus_host_is_cleared_by_its_stream_fix_and_flagged_without_it(session):
    csaf.ingest_document(session, _load("rhsa-2099_0001.json"))
    eus_patched = _host(session, "httpd", "2.4.53-11.el9_2.10", "9.2")
    eus_behind = _host(session, "httpd", "2.4.53-11.el9_2.4", "9.2")
    mainline_behind = _host(session, "httpd", "2.4.57-8.el9", "9.2")
    correlate_advisory(session, "CVE-2099-10001")

    assert _findings(session, "CVE-2099-10001", eus_patched) == []
    [behind] = _findings(session, "CVE-2099-10001", eus_behind)
    assert (behind.fix_channel, behind.fixed_version) == ("eus", "2.4.53-11.el9_2.5")
    note = (
        session.query(Evidence)
        .filter_by(finding_id=behind.id, kind="fix_availability")
        .one()
        .claim
    )
    assert "EUS subscription" in note and "Ubuntu" not in note
    [mainline] = _findings(session, "CVE-2099-10001", mainline_behind)
    assert (mainline.fix_channel, mainline.fixed_version) == ("standard", "2.4.62-1.el9")
