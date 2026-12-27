from __future__ import annotations

import json
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from athena.config import Settings
from athena.correlation import evaluate
from athena.db.models import (
    AffectedRange,
    Asset,
    AssetComponent,
    Component,
    Finding,
    IntelSource,
    Job,
    ScanRun,
    Vulnerability,
)
from athena.intel import feeds, nvd
from athena.intel.authority import Authority, authority_for, is_partial
from athena.workers import intel_jobs

FIXTURES = Path(__file__).parent / "fixtures" / "nvd"


def _page() -> dict:
    return json.loads((FIXTURES / "cves_page.json").read_text())


def test_nvd_is_a_partial_source():
    assert authority_for("nvd") == Authority.NVD_CPE
    assert is_partial(Authority.NVD_CPE)
    assert not is_partial(Authority.UPSTREAM_ADVISORY)
    assert not is_partial(Authority.DISTRO_TRACKER)


def test_the_recorded_page_parses_to_normalised_advisories():
    advisories, skipped = nvd.parse_page(_page())
    assert skipped == 0
    log4j, v4, rejected = advisories

    assert log4j.id == "CVE-2021-44228"
    assert log4j.source == "nvd" and log4j.source_record == "NVD:CVE-2021-44228"
    assert log4j.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert log4j.cvss_score is None, "a v3 vector is scored locally"
    assert log4j.severity == "critical"
    assert log4j.cwe == ["CWE-20", "CWE-502", "CWE-917"]
    assert log4j.details.startswith("Apache Log4j2 JNDI")
    assert log4j.published_at == datetime(2021, 12, 10, 10, 15, 9, 143000, tzinfo=UTC)
    assert len(log4j.references) == 2

    ranges = {(r.package, r.introduced, r.fixed, r.last_affected) for r in log4j.ranges}
    assert ranges == {
        ("siemens:6bk1602-0aa12-0tp0_firmware", "0", "2.7.0", None),
        ("apache:log4j", "2.0.1", "2.3.1", None),
        ("apache:log4j", "2.13.0", "2.15.0", None),
        ("apache:log4j", "2.0", None, "2.0"),
        ("cisco:unified_sip_proxy", "010.002(0)", None, "010.002(0)"),
    }
    assert all(r.ecosystem == "cpe" and r.source == "nvd" for r in log4j.ranges)
    assert all(r.authority == Authority.NVD_CPE for r in log4j.ranges)

    assert v4.cvss_vector.startswith("CVSS:4.0/")
    assert v4.cvss_score == 8.7, "NVD's score stands where a v4 vector cannot be scored here"
    assert v4.ranges == []

    assert rejected.source_withdrawn_at is not None
    assert rejected.withdrawn_at is None, "NVD alone never withdraws a vulnerability"


def test_cpe_products_respect_escapes_and_wildcards():
    assert nvd.cpe_package("cpe:2.3:a:apache:log4j:2.0:beta9:*:*:*:*:*:*") == "apache:log4j"
    assert nvd.cpe_package(r"cpe:2.3:a:node\:js:node\:js:*:*:*:*:*:*:*:*") == r"node\:js:node\:js"
    assert nvd.cpe_package("cpe:2.3:a:*:log4j:*:*:*:*:*:*:*:*") is None
    assert nvd.cpe_package("cpe:/a:apache:log4j:2.0") is None
    assert nvd.cpe_package(None) is None


def test_windows_never_exceed_the_api_limit():
    start = datetime(2026, 1, 1, tzinfo=UTC)
    end = start + timedelta(days=300)
    spans = list(nvd.windows(start, end, size=timedelta(days=200), limit=10))
    assert all(w.end - w.start <= nvd.MAX_WINDOW for w in spans)
    assert spans[0].start == start and spans[-1].end == end
    assert len(list(nvd.windows(start, end, size=timedelta(days=7), limit=3))) == 3
    assert spans[0].params() == {
        "lastModStartDate": "2026-01-01T00:00:00.000Z",
        "lastModEndDate": "2026-05-01T00:00:00.000Z",
    }


def _paged(total: int, seen: list[httpx.Request], status: list[int] | None = None):
    statuses = list(status or [])

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if statuses:
            return httpx.Response(statuses.pop(0), headers={"Retry-After": "1"})
        start = int(request.url.params["startIndex"])
        size = int(request.url.params["resultsPerPage"])
        ids = range(start, min(start + size, total))
        return httpx.Response(
            200,
            json={
                "totalResults": total,
                "startIndex": start,
                "vulnerabilities": [{"cve": {"id": f"CVE-2099-{9000 + i}"}} for i in ids],
            },
        )

    return handle


def test_the_client_pages_and_paces_itself_without_a_key():
    seen: list[httpx.Request] = []
    sleeps: list[float] = []
    with httpx.Client(transport=httpx.MockTransport(_paged(5, seen))) as http:
        client = feeds.NvdClient(http, sleep=sleeps.append, clock=lambda: 0.0)
        pages = list(client.window({"lastModStartDate": "a", "lastModEndDate": "b"}, page_size=2))
    assert [len(p["vulnerabilities"]) for p in pages] == [2, 2, 1]
    assert [r.url.params["startIndex"] for r in seen] == ["0", "2", "4"]
    assert "apiKey" not in seen[0].headers
    assert sleeps == [feeds.NVD_DELAY_WITHOUT_KEY] * 2


def test_the_client_sends_a_key_and_paces_faster_with_one():
    seen: list[httpx.Request] = []
    sleeps: list[float] = []
    with httpx.Client(transport=httpx.MockTransport(_paged(3, seen))) as http:
        client = feeds.NvdClient(http, api_key="k-test", sleep=sleeps.append, clock=lambda: 0.0)
        list(client.window({}, page_size=1))
    assert seen[0].headers["apiKey"] == "k-test"
    assert sleeps == [feeds.NVD_DELAY_WITH_KEY] * 2


def test_the_client_backs_off_when_throttled_then_gives_up():
    seen: list[httpx.Request] = []
    sleeps: list[float] = []
    with httpx.Client(transport=httpx.MockTransport(_paged(1, seen, [429]))) as http:
        client = feeds.NvdClient(http, sleep=sleeps.append, clock=lambda: 0.0)
        assert len(list(client.window({}))) == 1
    assert 1.0 in sleeps

    with httpx.Client(transport=httpx.MockTransport(_paged(1, [], [503, 503, 503]))) as http:
        client = feeds.NvdClient(http, sleep=lambda _: None, clock=lambda: 0.0)
        with pytest.raises(feeds.FeedError, match="HTTP 503"):
            list(client.window({}))


class R:
    def __init__(self, source, authority, introduced=None, fixed=None, last_affected=None):
        self.id = 1
        self.source = source
        self.authority = int(authority)
        self.introduced = introduced
        self.fixed = fixed
        self.last_affected = last_affected
        self.distro_release = None


def test_nvd_never_overrides_an_ecosystem_source():
    ranges = [
        R("nvd", Authority.NVD_CPE, introduced="0", fixed="3.0.0"),
        R("osv", Authority.UPSTREAM_ADVISORY, introduced="0", fixed="2.0.0"),
    ]
    affected, method, _, _, _, conflicts = evaluate(
        ecosystem="pypi", package="thing", version="2.5.0", ranges=ranges
    )
    assert affected is False and method == "none"
    assert conflicts[0]["source"] == "nvd" and conflicts[0]["says"] == "affected"


def test_nvd_alone_cannot_clear_a_component():
    affected, method, _, _, _, conflicts = evaluate(
        ecosystem="pypi",
        package="thing",
        version="3.5.0",
        ranges=[R("nvd", Authority.NVD_CPE, introduced="0", fixed="3.0.0")],
    )
    assert affected is False
    assert any(c["says"] == "unknown" and c["source"] == "nvd" for c in conflicts)


@pytest.fixture
def nvd_job(session, monkeypatch):
    @contextmanager
    def same_session():
        yield session
        session.flush()

    monkeypatch.setattr(intel_jobs, "session_scope", same_session)
    settings = Settings(nvd_window_days=60, nvd_backfill_days=100, nvd_windows_per_poll=5)
    monkeypatch.setattr(intel_jobs, "get_settings", lambda: settings)
    monkeypatch.setattr(
        intel_jobs,
        "nvd_client",
        lambda http: feeds.NvdClient(http, sleep=lambda _: None, clock=lambda: 0.0),
    )
    existing = session.get(IntelSource, "nvd")
    if existing is not None:
        session.delete(existing)
        session.flush()

    def run(handle, **payload):
        monkeypatch.setattr(
            feeds,
            "http_client",
            lambda timeout=None: httpx.Client(transport=httpx.MockTransport(handle)),
        )
        return intel_jobs.poll_nvd(payload)

    run.settings = settings
    return run


def _with_ids(page: dict, suffix: str) -> tuple[dict, list[str]]:
    ids = []
    for n, item in enumerate(page["vulnerabilities"]):
        item["cve"]["id"] = f"CVE-2099-{suffix}{n}"
        ids.append(item["cve"]["id"])
    return page, ids


@pytest.mark.usefixtures("engine")
def test_the_poll_ingests_windows_and_keeps_its_cursor(session, nvd_job):
    page, ids = _with_ids(_page(), str(uuid.uuid4().int % 10**6))
    seen: list[httpx.Request] = []

    def handle(request):
        seen.append(request)
        return httpx.Response(200, json=page if len(seen) == 1 else {"totalResults": 0})

    result = nvd_job(handle)
    assert result["status"] == "ok"
    assert result["windows"] == 2, "100 days in windows of 60"
    assert (result["new"], result["revised"]) == (2, 0)

    log4j = session.get(Vulnerability, ids[0])
    assert log4j.cvss_score == 10.0 and log4j.severity == "critical"
    assert session.get(Vulnerability, ids[2]) is None, "a rejected CVE that is new is not created"
    stored = session.query(AffectedRange).filter_by(vulnerability_id=ids[0]).all()
    assert {r.ecosystem for r in stored} == {"cpe"}

    source = session.get(IntelSource, "nvd")
    assert source.last_error is None
    assert nvd.parse_cursor(source.cursor) > datetime.now(UTC) - timedelta(minutes=5)
    queued = {j.key for j in session.query(Job).filter(Job.kind == "correlate.advisory")}
    assert {ids[0], ids[1]} <= queued


@pytest.mark.usefixtures("engine")
def test_a_failed_window_keeps_the_progress_already_made(session, nvd_job):
    calls = []

    def handle(request):
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(200, json={"totalResults": 0})
        return httpx.Response(500)

    result = nvd_job(handle)
    assert result["status"] == "failed"
    source = session.get(IntelSource, "nvd")
    assert source.last_error == "NVD: HTTP 500"
    assert source.last_success_at is None
    reached = nvd.parse_cursor(source.cursor)
    assert reached is not None
    assert datetime.now(UTC) - reached > timedelta(days=39)

    resumed = []

    def resume(request):
        resumed.append(request.url.params["lastModStartDate"])
        return httpx.Response(200, json={"totalResults": 0})

    assert nvd_job(resume)["status"] == "ok"
    assert resumed[0] == nvd.stamp(reached)


@pytest.mark.usefixtures("engine")
def test_an_empty_page_before_the_reported_total_fails_and_keeps_the_cursor(session, nvd_job):
    calls = []

    def handle(request):
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(200, json={"totalResults": 0})
        if len(calls) == 2:
            body = {"totalResults": 3, "vulnerabilities": [{"cve": {"id": "CVE-2099-9001"}}]}
            return httpx.Response(200, json=body)
        return httpx.Response(200, json={"totalResults": 3, "vulnerabilities": []})

    result = nvd_job(handle)
    assert result["status"] == "failed" and "empty page" in result["error"]
    reached = nvd.parse_cursor(session.get(IntelSource, "nvd").cursor)
    assert reached is not None
    assert datetime.now(UTC) - reached > timedelta(days=39)

    resumed = []

    def resume(request):
        resumed.append(request.url.params["lastModStartDate"])
        return httpx.Response(200, json={"totalResults": 0})

    assert nvd_job(resume)["status"] == "ok"
    assert resumed[0] == nvd.stamp(reached)


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize("later", [{"vulnerabilities": []}, {"totalResults": "3"}])
def test_a_later_page_without_a_total_fails_and_keeps_the_cursor(session, nvd_job, later):
    calls = []

    def handle(request):
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(200, json={"totalResults": 0})
        if len(calls) == 2:
            body = {"totalResults": 3, "vulnerabilities": [{"cve": {"id": "CVE-2099-9002"}}]}
            return httpx.Response(200, json=body)
        return httpx.Response(200, json=later)

    result = nvd_job(handle)
    assert result["status"] == "failed" and "totalResults" in result["error"]
    reached = nvd.parse_cursor(session.get(IntelSource, "nvd").cursor)
    assert reached is not None
    assert datetime.now(UTC) - reached > timedelta(days=39)


@pytest.mark.usefixtures("engine")
def test_a_total_that_shrinks_within_a_window_fails_and_keeps_the_cursor(session, nvd_job):
    calls = []

    def handle(request):
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(200, json={"totalResults": 0})
        if len(calls) == 2:
            body = {"totalResults": 3, "vulnerabilities": [{"cve": {"id": "CVE-2099-9003"}}]}
            return httpx.Response(200, json=body)
        return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})

    result = nvd_job(handle)
    assert result["status"] == "failed" and "totalResults changed" in result["error"]
    reached = nvd.parse_cursor(session.get(IntelSource, "nvd").cursor)
    assert reached is not None
    assert datetime.now(UTC) - reached > timedelta(days=39)


def _cves(*numbers: int) -> list[dict]:
    return [{"cve": {"id": f"CVE-2099-{n}"}} for n in numbers]


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize(
    ("later", "reason"),
    [
        ({"totalResults": 3, "vulnerabilities": _cves(9002, 9003)}, "repeated"),
        ({"totalResults": 3, "startIndex": 0, "vulnerabilities": _cves(9003)}, "another page"),
        ({"totalResults": 3, "vulnerabilities": _cves(9003, 9004)}, "more results"),
    ],
)
def test_pages_that_shift_within_a_window_fail_and_keep_the_cursor(
    session, nvd_job, later, reason
):
    calls = []

    def handle(request):
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(200, json={"totalResults": 0})
        if len(calls) == 2:
            body = {"totalResults": 3, "startIndex": 0, "vulnerabilities": _cves(9001, 9002)}
            if reason == "repeated":
                body["vulnerabilities"] = _cves(9002)
            return httpx.Response(200, json=body)
        return httpx.Response(200, json=later)

    result = nvd_job(handle)
    assert result["status"] == "failed" and reason in result["error"]
    reached = nvd.parse_cursor(session.get(IntelSource, "nvd").cursor)
    assert datetime.now(UTC) - reached > timedelta(days=39)


@pytest.mark.usefixtures("engine")
def test_a_disabled_feed_fetches_nothing(nvd_job):
    nvd_job.settings.nvd_enabled = False
    assert nvd_job(lambda r: pytest.fail("fetched"))["status"] == "disabled"


def _installed(session, *, ecosystem, name, version, cpe):
    asset = Asset(kind="host", identity_key=f"h-{uuid.uuid4().hex}", display_name="h")
    component = Component(ecosystem=ecosystem, name=name, version=version, cpe=cpe)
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
            asset_id=asset.id, component_id=component.id, scope="direct", scan_run_id=run.id
        )
    )
    session.flush()
    return asset, component


@pytest.mark.usefixtures("engine")
def test_cpe_ranges_match_a_component_with_no_ecosystem_advisory(session):
    from athena.correlation import correlate_advisory
    from athena.intel.ingest import upsert_advisory

    tag = uuid.uuid4().hex[:8]
    vid = f"CVE-2099-{uuid.uuid4().int % 10**7}"
    page = _page()
    item = page["vulnerabilities"][0]
    item["cve"]["id"] = vid
    for match in item["cve"]["configurations"][1]["nodes"][0]["cpeMatch"]:
        match["criteria"] = match["criteria"].replace("apache:log4j", f"apache:log4j_{tag}")
    (advisory,), _ = nvd.parse_page({"vulnerabilities": [item]})
    upsert_advisory(session, advisory)
    session.flush()

    cpe = f"cpe:2.3:a:apache:log4j_{tag}:2.14.1:*:*:*:*:*:*:*"
    _, vulnerable = _installed(
        session,
        ecosystem="maven",
        name=f"org.apache.logging.log4j:log4j-core-{tag}",
        version="2.14.1",
        cpe=cpe,
    )
    _, patched = _installed(
        session,
        ecosystem="maven",
        name=f"org.apache.logging.log4j:log4j-core-{tag}x",
        version="2.17.1",
        cpe=cpe.replace("2.14.1", "2.17.1"),
    )
    _, wildcard = _installed(
        session,
        ecosystem="maven",
        name=f"other-{tag}",
        version="2.14.1",
        cpe=cpe.replace(f"log4j_{tag}", f"log4jX{tag}"),
    )
    result = correlate_advisory(session, vid)
    assert result["matched"] == 1

    finding = session.query(Finding).filter_by(vulnerability_id=vid).one()
    assert finding.component_id == vulnerable.id
    assert finding.match_method == "cpe_range" and finding.matched_source == "nvd"


@pytest.mark.usefixtures("engine")
def test_cpe_ranges_stand_aside_for_the_components_own_ecosystem(session):
    from athena.correlation import correlate_advisory
    from athena.intel.ingest import upsert_advisory
    from athena.intel.model import NormalisedAdvisory, NormalisedRange

    tag = uuid.uuid4().hex[:8]
    vid = f"CVE-2099-{uuid.uuid4().int % 10**7}"
    package = f"pkg-{tag}"
    upsert_advisory(
        session,
        NormalisedAdvisory(
            id=vid,
            source="osv",
            source_record=f"GHSA-{tag}",
            ranges=[
                NormalisedRange(
                    ecosystem="pypi",
                    package=package,
                    introduced="0",
                    fixed="2.0.0",
                    source="ghsa",
                    authority=Authority.UPSTREAM_ADVISORY,
                )
            ],
        ),
    )
    upsert_advisory(
        session,
        NormalisedAdvisory(
            id=vid,
            source="nvd",
            source_record=f"NVD:{vid}",
            ranges=[
                NormalisedRange(
                    ecosystem="cpe",
                    package=f"acme:{package}",
                    introduced="0",
                    fixed="9.0.0",
                    source="nvd",
                    authority=Authority.NVD_CPE,
                )
            ],
        ),
    )
    session.flush()
    _installed(
        session,
        ecosystem="pypi",
        name=package,
        version="2.5.0",
        cpe=f"cpe:2.3:a:acme:{package}:2.5.0:*:*:*:*:*:*:*",
    )

    result = correlate_advisory(session, vid)
    assert result["matched"] == 0, "the ecosystem advisory says 2.5.0 is fixed"
    assert session.query(Finding).filter_by(vulnerability_id=vid).count() == 0
