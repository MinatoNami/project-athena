from __future__ import annotations

import json
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from athena.codefindings.reachability import NOT_REACHABLE, REACHABLE, UNKNOWN
from athena.config import get_settings
from athena.db.models import Asset, AuditEvent, Component, Evidence, Finding, Job, Vulnerability
from athena.scanners import osv, sandbox
from athena.scanners.egress import Destination
from athena.scanners.sandbox import SandboxError, SandboxResult, run_sandboxed
from athena.workers import repository

FIXTURE = Path(__file__).parent / "fixtures" / "osv_scanner" / "scan_source_v2.json"
CHECKOUT = "checkout-0123456789ab"
OSV_HOSTS = "github.com,api.osv.dev,proxy.golang.org,sum.golang.org"


class MemoryLedger:
    def __init__(self) -> None:
        self.runs: dict[uuid.UUID, dict] = {}

    def open_run(self, allowlist, *, image, timeout):
        run_id = uuid.uuid4()
        self.runs[run_id] = {"allowlist": allowlist, "image": image, "outcome": None}
        return run_id

    def close_run(self, run_id, *, exit_code, outcome):
        self.runs[run_id].update(exit_code=exit_code, outcome=outcome)


def _report() -> str:
    return FIXTURE.read_text()


@pytest.fixture
def docker(monkeypatch):
    calls: list[list[str]] = []
    reply = {"returncode": osv.VULNERABILITIES_FOUND, "stdout": _report().encode(), "stderr": b""}

    def fake_run(args, **_kwargs):
        calls.append(list(args))
        if args[:2] == ["docker", "run"]:
            return SimpleNamespace(**reply)
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    return SimpleNamespace(calls=calls, reply=reply)


@pytest.fixture
def ledger(monkeypatch):
    monkeypatch.setattr(get_settings(), "sandbox_egress_allow", OSV_HOSTS, raising=False)
    memory = MemoryLedger()
    monkeypatch.setattr(osv, "run_sandboxed", lambda spec: run_sandboxed(spec, ledger=memory))
    return memory


def _run(calls) -> list[str]:
    (args,) = [call for call in calls if call[:2] == ["docker", "run"]]
    return args


def _flag(args, name) -> str:
    return args[args.index(name) + 1]


def _env(args) -> dict[str, str]:
    return dict(args[i + 1].split("=", 1) for i, arg in enumerate(args) if arg == "-e")


def _scan() -> osv.ReachabilityScan:
    return osv.scan(CHECKOUT, work_volume="athena-work", subject="asset:test")


def test_the_scan_runs_the_pinned_image_locked_down_over_a_read_only_checkout(docker, ledger):
    _scan()
    args = _run(docker.calls)
    image = get_settings().osv_scanner_image
    assert image.startswith("ghcr.io/google/osv-scanner:v2.")
    assert "@sha256:" in image
    assert args[args.index(image) + 1 :] == [
        "scan",
        "source",
        "--recursive",
        "--format=json",
        "--call-analysis=go",
        "--no-resolve",
        "--verbosity=error",
        f"/scan/{CHECKOUT}",
    ]
    assert _flag(args, "-v") == "athena-work:/scan:ro"
    assert _flag(args, "--cap-drop") == "ALL"
    assert _flag(args, "--user") == "10001:10001"
    assert _flag(args, "--security-opt") == "no-new-privileges"
    assert "--read-only" in args
    assert _flag(args, "--network") == get_settings().sandbox_network


def test_the_scan_declares_exactly_the_osv_api_and_go_module_hosts(docker, ledger):
    _scan()
    (run,) = ledger.runs.values()
    assert run["allowlist"].purpose == osv.PURPOSE
    assert run["allowlist"].subject == "asset:test"
    assert run["allowlist"].destinations == (
        Destination("api.osv.dev", 443),
        Destination("proxy.golang.org", 443),
        Destination("sum.golang.org", 443),
    )
    assert run["image"] == get_settings().osv_scanner_image


def test_go_never_fetches_a_toolchain_or_goes_direct_to_a_vcs(docker, ledger):
    _scan()
    env = _env(_run(docker.calls))
    assert env["GOTOOLCHAIN"] == "local"
    assert env["GOPROXY"] == "https://proxy.golang.org"
    assert env["GOVCS"] == "*:off"
    assert env["GOMODCACHE"].startswith(f"{osv.SCRATCH}/")
    assert env["HTTPS_PROXY"].endswith(get_settings().sandbox_egress_proxy)


def test_hosts_the_operator_has_not_allowed_never_start_and_stay_unknown(docker, monkeypatch):
    memory = MemoryLedger()
    monkeypatch.setattr(osv, "run_sandboxed", lambda spec: run_sandboxed(spec, ledger=memory))
    scan = _scan()
    assert scan.status == osv.FAILED
    assert scan.observations == ()
    assert "api.osv.dev:443 is not in ATHENA_SANDBOX_EGRESS_ALLOW" in scan.error
    assert [c for c in docker.calls if c[:2] == ["docker", "run"]] == []
    assert memory.runs == {}


def test_call_analysis_is_parsed_into_observations_with_paths_inside_the_checkout(docker, ledger):
    scan = _scan()
    assert scan.complete
    assert scan.tool_version == "v2.8.0"
    seen = {(o.package, o.ids[0]): o for o in scan.observations}
    called = seen[("golang.org/x/net", "GO-2023-1571")]
    assert called.status == REACHABLE
    assert called.source_path == "go.mod"
    assert "CVE-2022-41723" in called.ids
    assert seen[("golang.org/x/net", "GO-2023-1988")].status == NOT_REACHABLE
    lodash = seen[("lodash", "GHSA-35jh-r3h4-6jhm")]
    assert lodash.status == UNKNOWN
    assert lodash.source_path == "web/package-lock.json"
    assert {o.package for o in osv.analysed(scan.observations)} == {"golang.org/x/net"}


def test_observations_survive_the_job_payload(docker, ledger):
    observations = osv.analysed(_scan().observations)
    payload = json.loads(json.dumps(osv.to_payload(observations)))
    assert osv.from_payload(payload) == observations


def test_a_tampered_status_in_the_payload_reads_as_unknown():
    (observation,) = osv.from_payload(
        [
            {
                "ecosystem": "golang",
                "package": "x",
                "version": "1",
                "ids": ["GO-1"],
                "status": "safe",
                "source": "osv-scanner",
                "analysed": ["GO-1"],
            }
        ]
    )
    assert observation.status == UNKNOWN


def test_no_packages_is_complete_with_nothing_to_record(docker, ledger):
    docker.reply.update(returncode=osv.NO_PACKAGES, stdout=b"")
    scan = _scan()
    assert scan.complete
    assert scan.observations == ()


@pytest.mark.parametrize(
    ("reply", "status"),
    [
        ({"returncode": 127, "stdout": b""}, osv.FAILED),
        ({"returncode": 129, "stdout": b""}, osv.FAILED),
        ({"returncode": 130, "stdout": b""}, osv.FAILED),
        ({"returncode": 137, "stdout": b""}, osv.FAILED),
        ({"returncode": 1, "stdout": b"not json"}, osv.FAILED),
        ({"returncode": 1, "stdout": b"[]"}, osv.FAILED),
        (
            {
                "returncode": 1,
                "stderr": b"Failed to run code analysis (govulncheck) on '/scan/x/go.mod'",
            },
            osv.PARTIAL,
        ),
    ],
)
def test_a_failed_or_partial_run_yields_nothing(docker, ledger, reply, status):
    docker.reply.update(reply)
    scan = _scan()
    assert scan.status == status
    assert not scan.complete
    assert scan.observations == ()
    assert scan.error


def test_a_timeout_or_oversized_output_yields_nothing(monkeypatch):
    for result in (
        SandboxResult(exit_code=-1, stdout="", stderr="", timed_out=True),
        SandboxResult(exit_code=1, stdout=_report(), stderr="", truncated=True),
    ):
        monkeypatch.setattr(osv, "run_sandboxed", lambda _spec, result=result: result)
        scan = _scan()
        assert not scan.complete
        assert scan.observations == ()


def test_too_many_results_is_partial(docker, ledger, monkeypatch):
    monkeypatch.setattr(osv, "MAX_OBSERVATIONS", 2)
    assert _scan().status == osv.PARTIAL


def test_a_sandbox_that_cannot_start_yields_nothing(monkeypatch):
    def refuse(_spec):
        raise SandboxError("docker is not available")

    monkeypatch.setattr(osv, "run_sandboxed", refuse)
    scan = _scan()
    assert scan.status == osv.FAILED
    assert scan.observations == ()


def _share(session, monkeypatch, *modules) -> None:
    @contextmanager
    def same_session():
        yield session
        session.flush()

    for module in modules:
        monkeypatch.setattr(module, "session_scope", same_session)


def _complete_scan() -> osv.ReachabilityScan:
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            osv,
            "run_sandboxed",
            lambda _spec: SandboxResult(exit_code=1, stdout=_report(), stderr=""),
        )
        scan = _scan()
    assert scan.complete
    return scan


@pytest.fixture
def scanned_repository(session, monkeypatch):
    _share(session, monkeypatch, repository)
    settings = SimpleNamespace(
        work_volume="athena-work",
        work_dir="/nonexistent",
        code_scans_enabled=False,
        reachability_scans_enabled=True,
    )
    monkeypatch.setattr(repository, "get_settings", lambda: settings)
    monkeypatch.setattr(repository, "clone", lambda url, **_: (CHECKOUT, "b" * 40))
    monkeypatch.setattr(repository, "remove_checkout", lambda *_, **__: None)
    monkeypatch.setattr(
        repository.syft,
        "scan_directory",
        lambda *_, **__: (SimpleNamespace(ok=True, json=lambda: {}), "1.0.0"),
    )
    monkeypatch.setattr(repository.syft, "parse", lambda _: ([], [], []))
    monkeypatch.setattr(repository.manifests, "declarations", lambda _: [])
    monkeypatch.setattr(repository.manifests, "gaps", lambda *_: [])
    asset = Asset(
        kind="repository",
        identity_key=f"r-{uuid.uuid4().hex}",
        display_name="acme/api",
        attributes={"clone_url": "https://example.invalid/acme/api.git"},
    )
    session.add(asset)
    session.flush()
    return SimpleNamespace(asset=asset, settings=settings)


def _reachability_jobs(session, asset) -> list[Job]:
    return (
        session.query(Job)
        .filter(Job.kind == "reachability.record", Job.payload["asset_id"].astext == str(asset.id))
        .all()
    )


@pytest.mark.usefixtures("engine")
def test_a_complete_scan_queues_its_analysed_results_after_the_components(
    session, monkeypatch, scanned_repository
):
    seen = []
    complete = _complete_scan()

    def fake_scan(checkout, **kwargs):
        seen.append((checkout, kwargs))
        return complete

    monkeypatch.setattr(repository.osv, "scan", fake_scan)
    asset = scanned_repository.asset
    result = repository.scan_repository({"asset_id": str(asset.id)})

    assert result["status"] == "succeeded"
    assert seen == [(CHECKOUT, {"work_volume": "athena-work", "subject": f"asset:{asset.id}"})]
    (job,) = _reachability_jobs(session, asset)
    assert job.priority > 4
    assert job.payload["tool_version"] == "v2.8.0"
    assert {o["package"] for o in job.payload["observations"]} == {"golang.org/x/net"}
    audit = (
        session.query(AuditEvent)
        .filter_by(action="REPOSITORY_SCANNED", subject=f"asset:{asset.id}")
        .one()
    )
    assert audit.detail["reachability"] == osv.SUCCEEDED


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize("status", [osv.FAILED, osv.PARTIAL, osv.TIMEOUT_STATUS])
def test_a_failed_or_partial_scan_queues_nothing(session, monkeypatch, scanned_repository, status):
    observations = _complete_scan().observations
    monkeypatch.setattr(
        repository.osv,
        "scan",
        lambda *_, **__: osv.ReachabilityScan(status, observations, error="broken"),
    )
    asset = scanned_repository.asset
    result = repository.scan_repository({"asset_id": str(asset.id)})
    assert result["status"] == "succeeded"
    assert _reachability_jobs(session, asset) == []


@pytest.mark.usefixtures("engine")
def test_a_scanner_crash_does_not_fail_the_repository_scan(
    session, monkeypatch, scanned_repository
):
    def crash(*_, **__):
        raise RuntimeError("boom")

    monkeypatch.setattr(repository.osv, "scan", crash)
    asset = scanned_repository.asset
    assert repository.scan_repository({"asset_id": str(asset.id)})["status"] == "succeeded"
    assert _reachability_jobs(session, asset) == []


@pytest.mark.usefixtures("engine")
def test_reachability_scans_are_opt_in(session, monkeypatch, scanned_repository):
    scanned_repository.settings.reachability_scans_enabled = False

    def never(*_, **__):
        raise AssertionError("osv-scanner ran while disabled")

    monkeypatch.setattr(repository.osv, "scan", never)
    asset = scanned_repository.asset
    assert repository.scan_repository({"asset_id": str(asset.id)})["status"] == "succeeded"
    assert _reachability_jobs(session, asset) == []
    assert get_settings().__class__.model_fields["reachability_scans_enabled"].default is False


def _estate(session):
    tag = uuid.uuid4().hex[:8]
    vid = "CVE-2022-41723"
    asset = Asset(kind="repository", identity_key=f"osv:{tag}", display_name="acme/api")
    identity = {"ecosystem": "golang", "name": "golang.org/x/net", "version": "0.7.0"}
    component = session.query(Component).filter_by(**identity).one_or_none() or Component(
        **identity
    )
    session.add(asset)
    if session.get(Vulnerability, vid) is None:
        session.add(
            Vulnerability(
                id=vid, aliases=["GO-2023-1571"], content_hash="h", revision=1, cvss_score=7.5
            )
        )
    session.add(component)
    session.flush()
    now = datetime.now(UTC)
    finding = Finding(
        group_key=vid,
        vulnerability_id=vid,
        asset_id=asset.id,
        component_id=component.id,
        state="discovered",
        match_method="purl",
        match_confidence=1.0,
        advisory_revision=1,
        first_seen=now,
        state_changed_at=now,
    )
    session.add(finding)
    session.flush()
    return asset, finding


@pytest.mark.usefixtures("engine")
def test_the_record_job_correlates_first_then_stores_the_evidence(session, monkeypatch):
    _share(session, monkeypatch, repository)
    asset, finding = _estate(session)
    order = []

    def correlate(payload):
        order.append(("correlate", payload["asset_id"]))
        return {"created": 0}

    monkeypatch.setattr(repository, "correlate_one_asset", correlate)
    observations = osv.analysed(_complete_scan().observations)
    result = repository.record_repository_reachability(
        {
            "asset_id": str(asset.id),
            "tool_version": "v2.8.0",
            "observations": json.loads(json.dumps(osv.to_payload(observations))),
        }
    )
    assert order == [("correlate", str(asset.id))]
    assert result["status"] == "recorded"
    assert result["matched"] == 1
    evidence = session.query(Evidence).filter_by(finding_id=finding.id, kind="reachability").one()
    assert evidence.value["status"] == REACHABLE
    assert evidence.value["tool_version"] == "v2.8.0"
    assert evidence.value["source_path"] == "go.mod"


@pytest.mark.usefixtures("engine")
def test_the_record_job_for_a_deleted_asset_records_nothing(session, monkeypatch):
    _share(session, monkeypatch, repository)
    monkeypatch.setattr(repository, "correlate_one_asset", lambda _: {"status": "unknown_asset"})
    result = repository.record_repository_reachability(
        {"asset_id": str(uuid.uuid4()), "observations": []}
    )
    assert result == {"status": "unknown_asset"}


def test_the_record_job_has_a_handler():
    from athena.queue import known_kinds
    from athena.workers import worker  # noqa: F401

    assert "reachability.record" in known_kinds()
