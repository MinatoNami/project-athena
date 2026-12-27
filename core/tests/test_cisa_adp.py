from __future__ import annotations

import json
import uuid
from contextlib import contextmanager
from datetime import UTC, date, datetime
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from athena.config import Settings
from athena.db.models import Asset, Component, Finding, IntelSource, Job, Vulnerability
from athena.intel import adp, feeds
from athena.workers import intel_jobs

FIXTURES = Path(__file__).parent / "fixtures" / "cve_services"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def _blank(**overrides):
    values = dict(
        exploit_public=False,
        ssvc_cisa=None,
        ssvc_checked_at=None,
        kev=False,
        kev_added_at=None,
        kev_date_added=None,
        cwe=[],
        cvss_vector=None,
        cvss_score=None,
        cvss_scoring_vector=None,
        severity=None,
    )
    values.update(overrides)
    return SimpleNamespace(**values)


def test_the_cisa_container_yields_ssvc_and_kev():
    parsed = adp.parse(_load("CVE-2024-3400.json"))
    assert parsed.ssvc["exploitation"] == "active"
    assert parsed.ssvc["technical_impact"] == "total"
    assert parsed.kev and parsed.kev_date_added == date(2024, 4, 12)
    assert parsed.cwe == [], "the CNA's CWE is not CISA's"
    assert parsed.cvss_vectors == [], "the CNA's score is not CISA's"


def test_the_cisa_container_yields_cvss_and_cwe():
    parsed = adp.parse(_load("adp_scored.json"))
    assert parsed.cvss_vectors == ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"]
    assert parsed.cwe == ["CWE-125"]
    assert parsed.ssvc["exploitation"] == "poc"
    assert not parsed.kev


def test_records_without_a_cisa_container_yield_nothing():
    record = _load("CVE-2024-3400.json")
    record["containers"]["adp"] = record["containers"]["adp"][1:]
    assert adp.parse(record) is None
    assert adp.parse({}) is None
    assert adp.parse(None) is None


def test_apply_fills_gaps_and_never_overwrites():
    vulnerability = _blank()
    changed = adp.apply(vulnerability, adp.parse(_load("adp_scored.json")))
    assert changed == {"exploit_public", "cwe", "cvss"}
    assert vulnerability.cvss_score == 6.5 and vulnerability.severity == "medium"
    assert vulnerability.cvss_scoring_vector == vulnerability.cvss_vector
    assert vulnerability.ssvc_checked_at is not None

    scored = _blank(
        cvss_vector="CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", cvss_score=1.8, cwe=["CWE-79"]
    )
    adp.apply(scored, adp.parse(_load("adp_scored.json")))
    assert scored.cvss_score == 1.8 and scored.cwe == ["CWE-79"]


def test_apply_marks_kev_without_clearing_it():
    vulnerability = _blank()
    assert "kev" in adp.apply(vulnerability, adp.parse(_load("CVE-2024-3400.json")))
    assert vulnerability.kev and vulnerability.kev_date_added == date(2024, 4, 12)

    listed = _blank(kev=True, kev_date_added=date(2024, 4, 11))
    assert "kev" not in adp.apply(listed, adp.parse(_load("adp_scored.json")))
    assert listed.kev and listed.kev_date_added == date(2024, 4, 11)


def test_an_absent_record_clears_only_the_stored_assessment():
    vulnerability = _blank(exploit_public=True, ssvc_cisa={"exploitation": "active"})
    assert adp.apply(vulnerability, None) == set()
    assert vulnerability.ssvc_cisa is None and vulnerability.exploit_public is True


def test_cve_services_lookups_use_the_record_endpoint():
    seen = []

    def handle(request):
        seen.append(str(request.url))
        if request.url.path.endswith("CVE-2099-0404"):
            return httpx.Response(404, json={"error": "CVE_RECORD_DNE"})
        if request.url.path.endswith("CVE-2099-0500"):
            return httpx.Response(500)
        return httpx.Response(200, json=_load("CVE-2024-3400.json"))

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        assert feeds.fetch_cve_record(client, "CVE-2024-3400")["dataType"] == "CVE_RECORD"
        assert feeds.fetch_cve_record(client, "CVE-2099-0404") is None
        assert feeds.fetch_cve_record(client, "GHSA-aaaa-bbbb-cccc") is None
        with pytest.raises(feeds.FeedError, match="HTTP 500"):
            feeds.fetch_cve_record(client, "CVE-2099-0500")
    assert seen[0] == "https://cveawg.mitre.org/api/cve/CVE-2024-3400"


@pytest.mark.usefixtures("engine")
def test_the_enrichment_job_reads_cve_services(session, monkeypatch):
    @contextmanager
    def same_session():
        yield session
        session.flush()

    monkeypatch.setattr(intel_jobs, "session_scope", same_session)
    monkeypatch.setattr(intel_jobs, "get_settings", lambda: Settings())
    now = datetime.now(UTC)
    asset = Asset(kind="host", identity_key=f"h-{uuid.uuid4().hex}", display_name="h")
    component = Component(ecosystem="pypi", name=f"p-{uuid.uuid4().hex[:8]}", version="1.0")
    session.add_all([asset, component])
    session.flush()
    ids = [f"CVE-2099-{uuid.uuid4().int % 10**9}" for _ in range(3)]
    for vid in ids:
        session.add(Vulnerability(id=vid, content_hash=f"h{vid}"))
        session.flush()
        session.add(
            Finding(
                group_key=vid,
                vulnerability_id=vid,
                asset_id=asset.id,
                component_id=component.id,
                state="discovered",
                match_method="purl_exact_range",
                match_confidence=0.95,
                advisory_revision=1,
                first_seen=now,
                state_changed_at=now,
            )
        )
    session.flush()
    existing = session.get(IntelSource, "cisa-adp")
    if existing is not None:
        session.delete(existing)
        session.flush()

    records = {ids[0]: _load("CVE-2024-3400.json"), ids[1]: _load("adp_scored.json")}
    hosts = set()

    def handle(request):
        hosts.add(request.url.host)
        record = records.get(request.url.path.rsplit("/", 1)[-1])
        return httpx.Response(200, json=record) if record else httpx.Response(404)

    monkeypatch.setattr(
        feeds,
        "http_client",
        lambda timeout=None: httpx.Client(transport=httpx.MockTransport(handle)),
    )
    result = intel_jobs.enrich_cisa_adp({"limit": 100_000})
    assert hosts == {"cveawg.mitre.org"}
    assert result["failed"] == 0 and result["found"] >= 2

    first, second, third = (session.get(Vulnerability, vid) for vid in ids)
    assert first.kev and first.exploit_public
    assert second.cvss_score == 6.5 and second.cwe == ["CWE-125"]
    assert third.ssvc_cisa is None and third.ssvc_checked_at is not None
    assert session.get(IntelSource, "cisa-adp").last_success_at is not None
    assert session.query(Job).filter(Job.kind == "rescore.findings").count() >= 1
