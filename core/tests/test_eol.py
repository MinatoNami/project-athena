from __future__ import annotations

import json
import uuid
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from athena.db.models import Asset, AuditEvent, Finding, IntelSource
from athena.findings.kinds import FindingSpec, Subject, record_finding
from athena.intel import eol, feeds
from athena.scanners import syft
from athena.workers import intel_jobs, scheduler

FIXTURES = Path(__file__).parent / "fixtures" / "eol"
TODAY = date(2026, 12, 21)


def _product(name: str) -> dict[str, eol.Cycle]:
    return eol.parse_product(json.loads((FIXTURES / f"{name}.json").read_text()))


def test_an_endoflife_date_product_becomes_release_cycles():
    cycles = _product("ubuntu")
    assert set(cycles) == {"24.04", "22.04", "20.04", "16.04"}
    focal = cycles["20.04"]
    assert focal.is_eol and focal.eol_from == date(2025, 5, 29)
    assert focal.extended_until == date(2030, 4, 23)
    assert focal.label == "20.04 'Focal Fossa' (LTS)"
    assert _product("alpine-linux")["3.19"].extended_until is None


@pytest.mark.parametrize(
    "body",
    [[], {}, {"result": {}}, {"result": {"releases": "x"}}, {"result": {"releases": [{}]}}],
)
def test_something_that_is_not_a_product_is_refused(body):
    with pytest.raises(eol.EolError):
        eol.parse_product(body)


@pytest.mark.parametrize(
    ("product", "release", "cycle"),
    [
        ("ubuntu", "22.04", "22.04"),
        ("ubuntu", "22.04.5", "22.04"),
        ("alpine-linux", "3.19.1", "3.19"),
        ("alpine-linux", "3.18.4", None),
        ("ubuntu", "22", None),
    ],
)
def test_a_release_matches_its_cycle_or_the_nearest_shorter_one(product, release, cycle):
    found = eol.match_cycle(_product(product), release)
    assert (found.name if found else None) == cycle


@pytest.mark.parametrize(
    ("distro", "release", "state"),
    [
        ("ubuntu", "20.04", eol.EOL),
        ("ubuntu", "24.04", eol.SUPPORTED),
        ("alpine", "3.19.4", eol.EOL),
        ("alpine", "3.18.4", eol.UNKNOWN),
        ("arch", "rolling", eol.UNKNOWN),
        ("ubuntu", None, eol.UNKNOWN),
        (None, "22.04", eol.UNKNOWN),
        ("debian", "12", eol.UNKNOWN),
    ],
)
def test_os_releases_are_evaluated_and_unknowns_are_never_supported(distro, release, state):
    products = {"ubuntu": _product("ubuntu"), "alpine-linux": _product("alpine-linux")}
    products["debian"] = None
    assert eol.evaluate(distro, release, products, TODAY).state == state


def test_a_release_close_to_its_end_of_life_is_approaching():
    products = {"ubuntu": _product("ubuntu")}
    assert eol.evaluate("ubuntu", "22.04", products, TODAY).state == eol.SUPPORTED
    near = date(2027, 6, 1) - timedelta(days=eol.WARNING_DAYS)
    assert eol.evaluate("ubuntu", "22.04", products, near).state == eol.APPROACHING
    assert eol.evaluate("ubuntu", "22.04", products, date(2027, 6, 1)).state == eol.EOL


def test_extended_support_lowers_but_never_clears_the_severity():
    products = {"ubuntu": _product("ubuntu")}
    subject = Subject(asset_id=uuid.uuid4())
    focal = eol.spec(subject, eol.evaluate("ubuntu", "20.04", products, TODAY), TODAY)
    xenial = eol.spec(subject, eol.evaluate("ubuntu", "16.04", products, TODAY), TODAY)
    assert (focal.kind, focal.severity, focal.key) == ("exposure", "medium", "eol:ubuntu:20.04")
    assert focal.detail["extended_support_until"] == "2030-04-23"
    assert "reached end of life on 2025-05-29" in focal.title
    assert xenial.severity == "high"


def test_an_image_reports_its_os_from_the_syft_document():
    document = {"distro": {"id": "alpine", "versionID": "3.19.1", "prettyName": "Alpine"}}
    assert syft.image_os(document) == {"id": "alpine", "version_id": "3.19.1"}
    assert syft.image_os({"distro": {}}) is None
    assert syft.image_os({}) is None
    image = Asset(kind="image", identity_key="i", display_name="i", attributes={})
    image.attributes = {"image_os": syft.image_os(document), "distro_release": "ignored"}
    assert eol.os_of(image) == ("alpine", "3.19.1")


def test_end_of_life_is_polled_daily():
    assert ("intel-eol", scheduler.DAY, "intel.poll.eol", {}) in scheduler.SCHEDULE


def test_a_product_name_outside_the_pattern_is_refused():
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200))) as client:
        with pytest.raises(feeds.FeedError):
            feeds.fetch_eol_product(client, "../ubuntu")


def _relative_product(name: str, cycles: dict[str, int]) -> dict:
    today = datetime.now(UTC).date()
    return {
        "schema_version": "1.2.0",
        "result": {
            "name": name,
            "releases": [
                {
                    "name": cycle,
                    "label": f"{name} {cycle}",
                    "isEol": offset <= 0,
                    "eolFrom": (today + timedelta(days=offset)).isoformat(),
                }
                for cycle, offset in cycles.items()
            ],
        },
    }


@pytest.fixture
def poll(session, monkeypatch):
    @contextmanager
    def same_session():
        yield session
        session.flush()

    monkeypatch.setattr(intel_jobs, "session_scope", same_session)
    session.execute(
        Asset.__table__.update()
        .where(Asset.tombstoned_at.is_(None), Asset.kind.in_(eol.TARGET_KINDS))
        .values(tombstoned_at=datetime.now(UTC))
    )
    site = {
        "ubuntu": _relative_product("ubuntu", {"20.04": -400, "22.04": 30, "24.04": 900}),
        "alpine-linux": _relative_product("alpine-linux", {"3.19": -10}),
    }
    requested: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        product = request.url.path.rsplit("/", 1)[-1]
        requested.append(product)
        body = site.get(product)
        return httpx.Response(200, json=body) if body else httpx.Response(503)

    monkeypatch.setattr(
        feeds,
        "http_client",
        lambda timeout=None: httpx.Client(transport=httpx.MockTransport(handle)),
    )

    def run():
        return intel_jobs.poll_eol({})

    run.site = site
    run.requested = requested
    return run


def _asset(session, kind: str, **attributes) -> Asset:
    asset = Asset(
        kind=kind,
        identity_key=f"{kind}-{uuid.uuid4().hex}",
        display_name=kind,
        attributes=attributes,
    )
    session.add(asset)
    session.flush()
    return asset


def _open(session, asset: Asset) -> dict[str, Finding]:
    session.expire_all()
    rows = session.execute(
        select(Finding).where(Finding.asset_id == asset.id, Finding.kind == "exposure")
    ).scalars()
    return {f.detail.get("cycle", f.group_key): f for f in rows}


@pytest.mark.usefixtures("engine")
def test_end_of_life_hosts_and_images_become_exposure_findings(session, poll):
    old = _asset(session, "host", distro="ubuntu", distro_release="20.04")
    soon = _asset(session, "host", distro="ubuntu", distro_release="22.04")
    current = _asset(session, "host", distro="ubuntu", distro_release="24.04")
    image = _asset(session, "image", image_os={"id": "alpine", "version_id": "3.19.1"})
    unknown = _asset(session, "host", distro="arch", distro_release="rolling")
    unseen = _asset(session, "image")

    result = poll()
    assert result["status"] == "ok"
    assert result["states"] == {"eol": 2, "approaching": 1, "supported": 1, "unknown": 2}
    assert result["created"] == 3
    assert sorted(poll.requested) == ["alpine-linux", "ubuntu"]

    [finding] = _open(session, old).values()
    assert (finding.severity, finding.state, finding.node_id) == ("high", "discovered", None)
    assert finding.detail["product"] == "ubuntu"
    assert _open(session, soon)["22.04"].severity == "low"
    assert _open(session, image)["3.19"].severity == "high"
    assert _open(session, current) == _open(session, unknown) == _open(session, unseen) == {}

    [audit] = session.execute(
        select(AuditEvent).where(AuditEvent.action == "EOL_EVALUATED")
    ).scalars()
    assert audit.detail["created"] == 3
    assert session.get(IntelSource, "eol").last_error is None

    again = poll()
    assert (again["created"], again["resolved"]) == (0, 0)


@pytest.mark.usefixtures("engine")
def test_an_upgrade_resolves_the_finding_but_leaves_other_exposures(session, poll):
    host = _asset(session, "host", distro="ubuntu", distro_release="20.04")
    other, _ = record_finding(
        session,
        FindingSpec(
            kind="exposure",
            subject=Subject(asset_id=host.id),
            key="port:tcp/22",
            title="ssh is reachable",
            severity="medium",
        ),
    )
    poll()
    host.attributes = {**host.attributes, "distro_release": "24.04"}
    session.flush()

    assert poll()["resolved"] == 1
    findings = _open(session, host)
    assert findings["20.04"].state == "resolved"
    session.refresh(other)
    assert other.state == "discovered"


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize("change", ["unknown release", "feed down", "not observed"])
def test_an_evaluation_that_cannot_complete_never_resolves(session, poll, change):
    host = _asset(session, "host", distro="ubuntu", distro_release="20.04")
    poll()

    if change == "unknown release":
        host.attributes = {**host.attributes, "distro_release": "25.10"}
    elif change == "not observed":
        host.attributes = {"distro": "ubuntu"}
    else:
        del poll.site["ubuntu"]
    session.flush()

    result = poll()
    assert result["resolved"] == 0
    assert _open(session, host)["20.04"].state == "discovered"
    if change == "feed down":
        assert result["status"] == "failed"
        assert "ubuntu" in session.get(IntelSource, "eol").last_error
