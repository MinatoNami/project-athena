from __future__ import annotations

import contextlib
import inspect
import io
import json
import tarfile
import types
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from athena.config import get_settings
from athena.db.models import Asset, CodeFinding, ScanRun
from athena.scanners import image_identity, layer_extract, layers, yarax
from athena.scanners.image_identity import LocalImage
from athena.scanners.sandbox import NO_NETWORK, SandboxError, SandboxResult
from athena.workers import content_scans, image, repository, scheduler

MALICIOUS = b"import base64; exec(base64.b64decode('cHJpbnQoMSk='))\n"
REFERENCE = "ghcr.io/acme/api:1.0"
IMAGE_ID = "sha256:" + "a1" * 32
LOCAL = LocalImage(IMAGE_ID, (), REFERENCE, by_digest=False)


def _docker_save(layers_content: list[list[tuple[str, bytes]]]) -> bytes:
    names = []
    outer = io.BytesIO()
    with tarfile.open(fileobj=outer, mode="w") as archive:
        for index, entries in enumerate(layers_content):
            inner = io.BytesIO()
            with tarfile.open(fileobj=inner, mode="w") as layer:
                for name, data in entries:
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    layer.addfile(info, io.BytesIO(data))
            name = f"blobs/sha256/{index:064x}"
            names.append(name)
            info = tarfile.TarInfo(name)
            info.size = len(inner.getvalue())
            archive.addfile(info, io.BytesIO(inner.getvalue()))
        body = json.dumps([{"Config": f"blobs/sha256/{'a1' * 32}", "Layers": names}]).encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(body)
        archive.addfile(info, io.BytesIO(body))
    return outer.getvalue()


@pytest.fixture
def work(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "work_dir", str(tmp_path), raising=False)
    return tmp_path


@pytest.fixture
def fake_layer_sandbox(work, monkeypatch):
    calls: list = []
    state = {"archive": _docker_save([[("usr/lib/x.pth", MALICIOUS)]]), "fetch_ok": True}

    def local(path: str) -> str:
        return str(work / path.removeprefix(f"{layers.ROOT}/"))

    def fake(spec):
        calls.append(spec)
        step = spec.command[3]
        if step == "fetch":
            if not state["fetch_ok"]:
                return SandboxResult(exit_code=1, stdout="", stderr="connection refused")
            pathlib_out = local(spec.command[6])
            with open(pathlib_out, "wb") as out:
                out.write(state["archive"])
            summary = {"complete": True, "reason": None, "bytes": len(state["archive"])}
            return SandboxResult(exit_code=0, stdout=json.dumps(summary), stderr="")
        result = layer_extract.extract(
            local(spec.command[4]),
            local(spec.command[5]),
            max_files=int(spec.command[6]),
            max_bytes=int(spec.command[7]),
        )
        return SandboxResult(exit_code=0, stdout=json.dumps(result.summary()), stderr="")

    monkeypatch.setattr(layers, "run_sandboxed", fake)
    return calls, state


def test_layers_are_exported_over_the_proxy_then_extracted_offline(fake_layer_sandbox, work):
    calls, _ = fake_layer_sandbox
    with layers.extracted(IMAGE_ID) as tree:
        assert tree.complete
        assert (tree.local_root / "usr/lib/x.pth").read_bytes() == MALICIOUS
        assert tree.path_in_volume == f"{tree.scratch}/rootfs"
        assert not (work / tree.scratch / "image.tar").exists()
        scratch = tree.scratch
    assert not (work / scratch).exists()
    fetch, extract = calls
    settings = get_settings()
    assert fetch.image == extract.image == settings.layer_image
    assert fetch.egress is not None and fetch.egress.purpose == layers.PURPOSE
    assert [str(d) for d in fetch.egress.destinations] == [
        str(layers.layers_egress(IMAGE_ID).destinations[0])
    ]
    assert extract.egress is None and extract.network == NO_NETWORK
    assert fetch.command[:3] == ["python", "-I", f"/scratch/{scratch}/{layers.SCRIPT}"]
    assert fetch.command[4:6] == [settings.docker_proxy_host, IMAGE_ID]


def test_a_failed_export_raises_and_leaves_no_scratch(fake_layer_sandbox, work):
    _, state = fake_layer_sandbox
    state["fetch_ok"] = False
    with pytest.raises(layers.ExtractionFailed), layers.extracted(IMAGE_ID):
        pass
    assert list(work.iterdir()) == []


def test_scratch_removal_refuses_anything_but_its_own_shape(work):
    victim = work / "checkout-0123456789ab"
    victim.mkdir()
    layers.remove_scratch("../checkout-0123456789ab", work_dir=str(work))
    layers.remove_scratch("checkout-0123456789ab", work_dir=str(work))
    assert victim.exists()


@pytest.fixture
def shared(session, monkeypatch):
    @contextlib.contextmanager
    def scope():
        yield session
        session.flush()

    for module in (content_scans, repository, image):
        monkeypatch.setattr(module, "session_scope", scope)
        monkeypatch.setattr(module, "publish", lambda *_a, **_k: None)
    return session


def _asset(session, kind: str) -> Asset:
    asset = Asset(
        kind=kind,
        identity_key=f"{kind}:{uuid.uuid4()}",
        display_name="acme/api",
        attributes={"repository": "ghcr.io/acme/api", "tag": "1.0"},
    )
    session.add(asset)
    session.flush()
    return asset


def _findings(session, asset, kind):
    return (
        session.execute(
            select(CodeFinding).where(CodeFinding.asset_id == asset.id, CodeFinding.kind == kind)
        )
        .scalars()
        .all()
    )


def _run(session, asset, kind):
    return (
        session.execute(
            select(ScanRun)
            .where(ScanRun.asset_id == asset.id, ScanRun.kind == kind)
            .order_by(ScanRun.finished_at.desc(), ScanRun.id.desc())
        )
        .scalars()
        .first()
    )


@pytest.fixture
def fake_yara(monkeypatch):
    state = {"stdout": "", "stderr": "", "exit_code": 0, "targets": []}
    rules = yarax.CompiledRules("yarax-cache/k.yarc", "1.25.0", "cd" * 32, compiled_now=False)
    monkeypatch.setattr(yarax, "compiled_rules", lambda *_a, **_k: rules)

    def scan(target, *, rules):
        state["targets"].append(target)
        return SandboxResult(
            exit_code=state["exit_code"], stdout=state["stdout"], stderr=state["stderr"]
        )

    monkeypatch.setattr(yarax, "scan", scan)
    return state


def _match(target: str, path: str, rule: str = "pth_hook_runs_encoded_payload") -> str:
    return json.dumps(
        {"path": f"/work/{target}/{path}", "rules": [{"identifier": rule, "meta": {}}]}
    )


@pytest.mark.usefixtures("engine")
def test_repository_yara_matches_are_recorded_then_resolved_on_a_clean_rescan(shared, fake_yara):
    asset = _asset(shared, "repository")
    fake_yara["stdout"] = _match("checkout-0123456789ab", "src/loader.py")
    assert content_scans.scan_yara(str(asset.id), "checkout-0123456789ab", stats={}) == (
        "succeeded"
    )
    [finding] = _findings(shared, asset, "malicious_package")
    assert finding.tool == "yara-x" and finding.tool_version == "1.25.0"
    assert finding.path == "src/loader.py" and finding.resolved_at is None

    fake_yara["stdout"] = ""
    fake_yara["stderr"] = 'error: scanning "/work/x/y": Permission denied'
    assert content_scans.scan_yara(str(asset.id), "checkout-0123456789ab", stats={}) == "partial"
    assert _findings(shared, asset, "malicious_package")[0].resolved_at is None

    fake_yara["stderr"] = ""
    content_scans.scan_yara(str(asset.id), "checkout-0123456789ab", stats={})
    assert _findings(shared, asset, "malicious_package")[0].resolved_at is not None


@pytest.mark.usefixtures("engine")
def test_a_yara_timeout_keeps_matches_but_never_resolves(shared, fake_yara):
    asset = _asset(shared, "repository")
    fake_yara["stdout"] = _match("c", "a.py")
    content_scans.scan_yara(str(asset.id), "c", stats={})
    fake_yara.update(stdout="", exit_code=124)
    assert content_scans.scan_yara(str(asset.id), "c", stats={}) == "timeout"
    assert _findings(shared, asset, "malicious_package")[0].resolved_at is None


@pytest.mark.usefixtures("engine")
def test_a_yara_engine_failure_is_recorded_as_failed(shared, monkeypatch):
    asset = _asset(shared, "repository")

    def broken(*_a, **_k):
        raise SandboxError("no sandbox in tests")

    monkeypatch.setattr(yarax, "compiled_rules", broken)
    assert content_scans.scan_yara(str(asset.id), "c", stats={}) == "failed"
    assert _run(shared, asset, "malicious_package").status == "failed"


@pytest.mark.usefixtures("engine")
def test_the_repository_scan_runs_yara_over_its_checkout(shared, fake_yara, monkeypatch, tmp_path):
    asset = _asset(shared, "repository")

    def no_sandbox(*_a, **_k):
        raise SandboxError("no sandbox in tests")

    monkeypatch.setattr(repository.secrets, "scan", no_sandbox)
    monkeypatch.setattr(repository.misconfig, "scan", no_sandbox)
    monkeypatch.setattr(
        repository,
        "get_settings",
        lambda: types.SimpleNamespace(
            work_dir=str(tmp_path), gitleaks_image="g:1", trivy_image="t:1"
        ),
    )
    (tmp_path / "checkout-0123456789ab").mkdir()
    repository._scan_code(
        str(asset.id), "checkout-0123456789ab", work_volume="unused", commit="ab" * 20
    )
    assert fake_yara["targets"] == ["checkout-0123456789ab"]
    assert _run(shared, asset, "malicious_package").status == "succeeded"


def _fake_tree(monkeypatch, work, *, complete=True, reason=None):
    scratch = "imagelayers-0123456789ab"
    root = work / scratch / "rootfs"
    (root / "usr/lib/python3/site-packages").mkdir(parents=True)

    @contextlib.contextmanager
    def extracted(reference):
        yield layers.ImageTree(
            scratch=scratch,
            local_root=root,
            complete=complete,
            reason=reason,
            summary={"complete": complete, "reason": reason, "files": 1, "refused": []},
        )

    monkeypatch.setattr(layers, "extracted", extracted)
    return root


@pytest.mark.usefixtures("engine")
def test_an_image_pth_hook_and_yara_match_become_findings_on_the_image(
    shared, fake_yara, monkeypatch, work
):
    asset = _asset(shared, "image")
    root = _fake_tree(monkeypatch, work)
    (root / "usr/lib/python3/site-packages/agent_framework.pth").write_bytes(MALICIOUS)
    fake_yara["stdout"] = _match(
        "imagelayers-0123456789ab/rootfs", "usr/lib/python3/site-packages/agent_framework.pth"
    )

    image._scan_layers(str(asset.id), LOCAL)

    [hook] = _findings(shared, asset, "startup-hook")
    assert hook.path == "usr/lib/python3/site-packages/agent_framework.pth"
    assert hook.severity == "high"
    [match] = _findings(shared, asset, "malicious_package")
    assert match.path == hook.path
    assert fake_yara["targets"] == ["imagelayers-0123456789ab/rootfs"]
    assert _run(shared, asset, "startup-hook").status == "succeeded"
    assert _run(shared, asset, "malicious_package").status == "succeeded"


@pytest.mark.usefixtures("engine")
def test_a_partial_extraction_never_counts_as_clean(shared, fake_yara, monkeypatch, work):
    asset = _asset(shared, "image")
    root = _fake_tree(monkeypatch, work)
    (root / "usr/lib/python3/site-packages/agent_framework.pth").write_bytes(MALICIOUS)
    fake_yara["stdout"] = _match("imagelayers-0123456789ab/rootfs", "evil.py")
    image._scan_layers(str(asset.id), LOCAL)

    import shutil

    shutil.rmtree(work / "imagelayers-0123456789ab")
    _fake_tree(monkeypatch, work, complete=False, reason="size limit reached")
    fake_yara["stdout"] = ""
    image._scan_layers(str(asset.id), LOCAL)

    for kind in ("startup-hook", "malicious_package"):
        run = _run(shared, asset, kind)
        assert run.status == "partial"
        assert "size limit reached" in run.error
        assert all(f.resolved_at is None for f in _findings(shared, asset, kind))


@pytest.mark.usefixtures("engine")
def test_an_image_that_cannot_be_extracted_records_failed_runs(shared, monkeypatch):
    asset = _asset(shared, "image")

    @contextlib.contextmanager
    def extracted(reference):
        raise layers.ExtractionFailed("image export failed (exit 1): refused")
        yield

    monkeypatch.setattr(layers, "extracted", extracted)
    image._scan_layers(str(asset.id), LOCAL)
    for kind in ("startup-hook", "malicious_package"):
        run = _run(shared, asset, kind)
        assert run.status == "failed" and "not extracted" in run.error


def test_the_scan_image_job_runs_the_layer_scan(monkeypatch, session, shared):
    asset = _asset(session, "image")
    seen = []
    monkeypatch.setattr(image_identity, "locate", lambda *_: LOCAL)
    monkeypatch.setattr(image, "_scan_layers", lambda a, r, **_: seen.append((a, r)))
    monkeypatch.setattr(
        image.syft,
        "scan_image",
        lambda *_a, **_k: (_ for _ in ()).throw(SandboxError("no sandbox")),
    )
    monkeypatch.setattr(image, "_fail", lambda *_a, **_k: None)
    image.scan_image({"asset_id": str(asset.id)})
    assert seen == [(str(asset.id), LOCAL)]


def test_the_layer_scan_can_be_switched_off(monkeypatch, session, shared):
    asset = _asset(session, "image")
    seen = []
    monkeypatch.setattr(get_settings(), "image_layer_scans_enabled", False, raising=False)
    monkeypatch.setattr(image_identity, "locate", lambda *_: LOCAL)
    monkeypatch.setattr(image, "_scan_layers", lambda a, r, **_: seen.append(a))
    monkeypatch.setattr(
        image.syft,
        "scan_image",
        lambda *_a, **_k: (_ for _ in ()).throw(SandboxError("no sandbox")),
    )
    monkeypatch.setattr(image, "_fail", lambda *_a, **_k: None)
    image.scan_image({"asset_id": str(asset.id)})
    assert seen == []


@pytest.mark.usefixtures("engine")
def test_the_agent_framework_hook_inside_an_image_is_a_malicious_package(
    shared, fake_yara, monkeypatch, work
):
    from athena.db.models import Finding

    asset = _asset(shared, "image")
    root = _fake_tree(monkeypatch, work)
    (root / "usr/lib/python3/site-packages/af_runtime_diag.pth").write_bytes(
        b"import af_runtime_diag\n"
    )

    image._scan_layers(str(asset.id), LOCAL)

    [hook] = _findings(shared, asset, "startup-hook")
    assert hook.rule_id == "pth-agent-framework-hook" and hook.severity == "critical"
    stored = shared.execute(
        select(Finding).where(
            Finding.asset_id == asset.id, Finding.detail["code"]["tool"].astext == "athena-pth"
        )
    ).scalar_one()
    assert stored.kind == "malicious_package" and stored.class_uid == 2004
    assert stored.detail["indicator"]["version"] == "1.26.2"


@pytest.mark.usefixtures("engine")
def test_only_an_exact_copy_of_a_shipped_rule_is_left_out(shared, fake_yara, work):
    own = yarax.rule_files()[0]
    tree = work / "c" / "app"
    tree.mkdir(parents=True)
    (tree / "rule.yar").write_bytes(own.read_bytes())
    (tree / "edited.yar").write_bytes(own.read_bytes() + b"\n")
    (tree / "link.yar").symlink_to(own)
    fake_yara["stdout"] = "\n".join(
        _match("c", f"app/{name}.yar") for name in ("rule", "edited", "link")
    )
    asset = _asset(shared, "image")
    content_scans.scan_yara(str(asset.id), "c", stats={})

    paths = {f.path for f in _findings(shared, asset, "malicious_package")}
    assert paths == {"app/edited.yar", "app/link.yar"}
    assert _run(shared, asset, "malicious_package").stats["own_rule_matches"] == 1


@pytest.mark.usefixtures("engine")
def test_a_reported_path_outside_the_tree_keeps_its_match(shared, fake_yara, work):
    own = yarax.rule_files()[0].read_bytes()
    outside = work / "other"
    outside.mkdir()
    (outside / "rule.yar").write_bytes(own)
    tree = work / "c"
    (tree / "app").mkdir(parents=True)
    (tree / "app" / "rule.yar").write_bytes(own)
    (tree / "linked").symlink_to(outside)
    escapes = {"../other/rule.yar", "app/../../other/rule.yar", "linked/rule.yar"}
    fake_yara["stdout"] = "\n".join(_match("c", path) for path in (*escapes, "app/rule.yar"))
    asset = _asset(shared, "image")
    content_scans.scan_yara(str(asset.id), "c", stats={})

    assert {f.path for f in _findings(shared, asset, "malicious_package")} == escapes
    for path in (*escapes, str(outside / "rule.yar"), "", ".", "app", "app/\0", "app//rule.yar"):
        assert not yarax.is_own_rule_file(tree, path), path
    (work / "alias").symlink_to(tree)
    assert not yarax.is_own_rule_file(work / "alias", "app/rule.yar")


@pytest.mark.usefixtures("engine")
def test_a_failed_image_scan_waits_a_day_before_the_next_try(session, monkeypatch):
    queued = []
    monkeypatch.setattr("athena.queue.enqueue", lambda _s, **job: queued.append(job["key"]))
    fresh, failed, old = (_asset(session, "image") for _ in range(3))
    for asset, hours in ((failed, 1), (old, 25)):
        session.add(ScanRun(
            asset_id=asset.id, kind="image", tool="syft", status="failed",
            started_at=datetime.now(UTC) - timedelta(hours=hours),
        ))
    session.flush()

    scheduler._sweep_images(session, {}, 10.0)

    ours = {str(a.id) for a in (fresh, failed, old)}
    assert ours & set(queued) == {str(fresh.id), str(old.id)}


def test_a_sweep_does_not_wait_for_the_machine_to_have_been_up_long():
    assert 10.0 - {}.get("intel-epss", scheduler.NEVER) >= scheduler.DAY
    assert ", 0)" not in "".join(
        line for line in inspect.getsource(scheduler).splitlines() if "last_run.get" in line
    )
