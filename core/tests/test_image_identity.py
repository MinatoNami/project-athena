"""An image scan records only what it read from the image the asset names, never from its tag."""

from __future__ import annotations

import contextlib
import http.server
import io
import json
import tarfile
import threading
import urllib.parse
import uuid

import pytest
from sqlalchemy import select

from athena.config import get_settings
from athena.db.models import Asset, AssetComponent, CodeFinding, Component, ScanRun
from athena.scanners import image_identity, layer_extract, layers, syft, yarax
from athena.scanners.sandbox import SandboxResult
from athena.workers import content_scans, image

REPOSITORY = "ghcr.io/acme/api"
TAG = f"{REPOSITORY}:1.0"
HOOK = "usr/lib/python3/site-packages/evil.pth"
SCANNED = ("startup-hook", "malicious_package", "image")


def _digest(char: str) -> str:
    return "sha256:" + char * 64


class Image:
    """One image as either of Docker's stores holds it, with the digests seen on a real daemon."""

    def __init__(self, name: str, *, containerd: bool, files: dict[str, bytes]) -> None:
        self.name, self.files = name, files
        self.pulled_as, self.config, self.layer = (_digest(c) for c in name)
        self.id = self.pulled_as if containerd else self.config
        self.repo_digests = [f"{REPOSITORY}@{self.pulled_as}"]

    def archive(self) -> bytes:
        def add(archive, name, data):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))

        layer, outer = io.BytesIO(), io.BytesIO()
        with tarfile.open(fileobj=layer, mode="w") as archive:
            for name, data in self.files.items():
                add(archive, name, data)
        manifest = [{"Config": f"blobs/sha256/{self.config[7:]}", "Layers": ["blobs/sha256/l"]}]
        # The classic store writes the digest of a manifest it makes up for the export.
        exported = self.id if self.id == self.pulled_as else _digest("9")
        with tarfile.open(fileobj=outer, mode="w") as archive:
            add(archive, "blobs/sha256/l", layer.getvalue())
            add(archive, "manifest.json", json.dumps(manifest).encode())
            add(archive, "index.json", json.dumps({"manifests": [{"digest": exported}]}).encode())
        return outer.getvalue()


class Docker:
    def __init__(self, *, containerd: bool) -> None:
        self.containerd = containerd
        self.images: list[Image] = []
        self.tags: dict[str, Image] = {}
        self.asked: list[tuple[str, str]] = []
        self.answers: dict[str, Image] = {}
        self.port = 0
        self.after_export = lambda: None

    def add(self, name: str, files: dict[str, bytes]) -> Image:
        built = Image(name, containerd=self.containerd, files=files)
        self.images.append(built)
        return built

    def move_tag(self, new: Image) -> None:
        old = self.tags.get(TAG)
        self.tags[TAG] = new
        if old is not None and self.containerd:
            old.repo_digests = []

    def find(self, reference: str) -> Image | None:
        if reference in self.tags:
            return self.tags[reference]
        for candidate in self.images:
            if reference == candidate.id or reference in candidate.repo_digests:
                return candidate
        return None


@pytest.fixture(params=[False, True], ids=["classic", "containerd"])
def docker(request):
    state = Docker(containerd=request.param)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            _, _, name, action = self.path.split("/")
            reference = urllib.parse.unquote(name)
            state.asked.append((action, reference))
            found = state.find(reference)
            if found is None:
                self.send_error(404)
                return
            if action == "json":
                body = json.dumps(
                    {
                        "Id": found.id,
                        "RepoDigests": found.repo_digests,
                        "RootFS": {"Type": "layers", "Layers": [found.layer]},
                    }
                ).encode()
            else:
                body = state.answers.get("export", found).archive()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)
            if action == "get":
                state.after_export()

        def log_message(self, *_args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    state.port = server.server_port
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield state
    server.shutdown()
    server.server_close()


@pytest.fixture
def scan(docker, session, monkeypatch, tmp_path):
    """Runs the job against the fake daemon, with the real inspect, export and extract code."""

    @contextlib.contextmanager
    def scope():
        yield session
        session.flush()

    for module in (content_scans, image):
        monkeypatch.setattr(module, "session_scope", scope)
        monkeypatch.setattr(module, "publish", lambda *_a, **_k: None)
    monkeypatch.setattr(get_settings(), "work_dir", str(tmp_path), raising=False)
    monkeypatch.setattr(get_settings(), "image_layer_scans_enabled", True, raising=False)

    def local(argument: str) -> str:
        return argument.replace(f"{layers.ROOT}/", f"{tmp_path}/", 1)

    def in_sandbox(spec):
        argv = [local(a) for a in spec.command[3:]]
        if argv[0] in ("inspect", "fetch"):
            argv[1] = f"tcp://127.0.0.1:{docker.port}"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = layer_extract.main(argv)
        return SandboxResult(exit_code=code, stdout=out.getvalue(), stderr="")

    def syft_scan(spec):
        reference = spec.command[1].removeprefix("docker:")
        found = docker.answers.get("syft", docker.find(reference))
        if found is None:
            return SandboxResult(exit_code=1, stdout="", stderr="No such image")
        document = {
            "source": {
                "metadata": {"imageID": found.config, "layers": [{"digest": found.layer}]}
            },
            "artifacts": [
                {"id": "1", "name": f"lib-{found.name}", "version": "1.0", "type": "npm"}
            ],
        }
        return SandboxResult(exit_code=0, stdout=json.dumps(document), stderr="")

    monkeypatch.setattr(layers, "run_sandboxed", in_sandbox)
    monkeypatch.setattr(syft, "run_sandboxed", syft_scan)
    rules = yarax.CompiledRules("yarax-cache/k.yarc", "1.25.0", "cd" * 32, compiled_now=False)
    monkeypatch.setattr(yarax, "compiled_rules", lambda *_a, **_k: rules)
    monkeypatch.setattr(yarax, "scan", lambda *_a, **_k: SandboxResult(0, "", ""))

    def run(asset):
        return image.scan_image({"asset_id": str(asset.id)})

    return run


def _asset(session, digest: str | None, tag: str = "1.0") -> Asset:
    asset = Asset(
        kind="image", identity_key=digest or f"image:{uuid.uuid4()}", display_name=TAG,
        attributes={"repository": REPOSITORY, "tag": tag, "digest": digest},
    )
    session.add(asset)
    session.flush()
    return asset


def _runs(session, asset) -> dict[str, ScanRun]:
    rows = session.execute(
        select(ScanRun).where(ScanRun.asset_id == asset.id).order_by(ScanRun.finished_at)
    ).scalars()
    return {run.kind: run for run in rows}


def _recorded(session, asset) -> tuple[set[str], list]:
    names = session.execute(
        select(Component.name)
        .join(AssetComponent, AssetComponent.component_id == Component.id)
        .where(AssetComponent.asset_id == asset.id)
    ).scalars()
    hooks = session.execute(
        select(CodeFinding.path, CodeFinding.resolved_at).where(CodeFinding.asset_id == asset.id)
    ).all()
    return set(names), [tuple(row) for row in hooks]


EVIL = {HOOK: b"import base64; exec(base64.b64decode('cHJpbnQoMSk='))\n"}
CLEAN = {"etc/hostname": b"clean\n"}
OLD_IMAGE = ({"lib-abc"}, [(HOOK, None)])


@pytest.fixture
def scanned(docker, scan, session):
    """An asset whose first scan found a hook and a package in the image its tag then named."""
    old = docker.add("abc", EVIL)
    docker.move_tag(old)
    asset = _asset(session, old.pulled_as)
    assert scan(asset)["status"] == "succeeded"
    assert _recorded(session, asset) == OLD_IMAGE
    return asset, old


@pytest.mark.usefixtures("engine")
def test_a_normal_scan_uses_one_immutable_id_for_both_scanners(docker, scanned, session):
    asset, old = scanned
    runs = _runs(session, asset)
    assert {runs[kind].status for kind in SCANNED} == {"succeeded"}
    assert {runs[kind].stats["image_id"] for kind in SCANNED} == {old.id}
    assert runs["image"].stats["by_digest"] is True
    assert [name for action, name in docker.asked if action == "get"] == [old.id]


@pytest.mark.usefixtures("engine")
def test_a_moved_tag_does_not_change_what_is_scanned(docker, scan, scanned, session):
    asset, old = scanned
    docker.move_tag(docker.add("def", CLEAN))
    assert scan(asset)["status"] == "succeeded"
    assert _recorded(session, asset) == OLD_IMAGE
    assert _runs(session, asset)["image"].stats["image_id"] == old.id


@pytest.mark.usefixtures("engine")
def test_a_tag_moved_between_the_two_scans_does_not_split_them(docker, scan, scanned, session):
    asset, old = scanned
    new = docker.add("def", CLEAN)
    docker.after_export = lambda: docker.move_tag(new)
    assert scan(asset)["status"] == "succeeded"
    assert docker.tags[TAG] is new
    assert _recorded(session, asset) == OLD_IMAGE
    assert {_runs(session, asset)[kind].stats["image_id"] for kind in SCANNED} == {old.id}


@pytest.mark.usefixtures("engine")
def test_a_tag_that_names_another_image_is_inconclusive(docker, scan, scanned, session):
    asset, old = scanned
    inventoried = asset.last_inventoried_at
    docker.move_tag(docker.add("def", CLEAN))
    docker.images.remove(old)
    assert scan(asset)["status"] == "inconclusive"
    assert _recorded(session, asset) == OLD_IMAGE
    assert asset.last_inventoried_at == inventoried
    runs = _runs(session, asset)
    assert {runs[kind].status for kind in SCANNED} == {"failed"}
    assert runs["image"].stats["inconclusive"] is True
    assert f"not the inventoried {old.pulled_as}" in runs["image"].error


@pytest.mark.usefixtures("engine")
def test_an_asset_without_a_digest_is_inconclusive(docker, scan, session):
    docker.move_tag(docker.add("abc", EVIL))
    asset = _asset(session, None)
    assert scan(asset)["status"] == "inconclusive"
    assert _recorded(session, asset) == (set(), [])


@pytest.mark.usefixtures("engine")
def test_an_image_that_is_gone_is_a_failure(scan, session):
    asset = _asset(session, _digest("a"))
    assert scan(asset) == {"status": "failed", "reason": "image not located"}
    assert "No such image" in _runs(session, asset)["image"].error


@pytest.mark.usefixtures("engine")
def test_an_export_of_another_image_is_not_recorded(docker, scan, scanned, session):
    asset, _ = scanned
    docker.answers["export"] = docker.add("def", CLEAN)
    assert scan(asset)["status"] == "succeeded"
    assert _recorded(session, asset) == OLD_IMAGE
    runs = _runs(session, asset)
    assert {runs[kind].status for kind in SCANNED[:2]} == {"failed"}
    assert "it names another image" in runs["startup-hook"].error


@pytest.mark.usefixtures("engine")
def test_a_syft_result_for_another_image_is_not_recorded(docker, scan, scanned, session):
    asset, _ = scanned
    docker.answers["syft"] = docker.add("def", CLEAN)
    assert scan(asset)["status"] == "inconclusive"
    assert _recorded(session, asset) == OLD_IMAGE


@pytest.mark.usefixtures("engine")
def test_an_untagged_image_is_found_by_its_digest(docker, scan, session):
    old = docker.add("abc", EVIL)
    asset = _asset(session, old.pulled_as, tag="<none>")
    assert scan(asset)["status"] == "succeeded"
    assert _recorded(session, asset) == OLD_IMAGE


@pytest.mark.parametrize(
    "document",
    [{}, {"source": None}, {"source": {"metadata": {"imageID": _digest("e")}}},
     {"source": {"metadata": {"layers": None}}}, {"source": {"metadata": {"layers": ["x"]}}}],
)
def test_a_syft_document_that_names_no_image_is_unconfirmed(document):
    local = image_identity.LocalImage(_digest("a"), (), TAG, by_digest=True)
    with pytest.raises(image_identity.IdentityUnconfirmed):
        image_identity.confirm_syft(document, local)


def test_inspect_reports_a_daemon_error_instead_of_a_missing_image():
    class Broken(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_error(500)

        def log_message(self, *_args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Broken)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        summary = layer_extract.inspect(f"tcp://127.0.0.1:{server.server_port}", [TAG])
    finally:
        server.shutdown()
        server.server_close()
    assert summary["complete"] is False and "500" in summary["reason"]
    assert layer_extract.inspect("unix:///x", [TAG])["complete"] is False
