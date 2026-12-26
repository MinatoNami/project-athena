from __future__ import annotations

import gzip
import io
import json
import tarfile

import pytest

from athena.scanners import layer_extract


def _layer(entries: list[tuple[str, object]], *, compress: bool = False) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, value in entries:
            info = tarfile.TarInfo(name)
            if value == "dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif isinstance(value, tuple) and value[0] == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = value[1]
                tar.addfile(info)
            elif isinstance(value, tuple) and value[0] == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = value[1]
                tar.addfile(info)
            elif value in ("chr", "blk", "fifo"):
                info.type = {
                    "chr": tarfile.CHRTYPE,
                    "blk": tarfile.BLKTYPE,
                    "fifo": tarfile.FIFOTYPE,
                }[value]
                tar.addfile(info)
            else:
                data = value if isinstance(value, bytes) else str(value).encode()
                info.size = len(data)
                info.mode = 0o4755
                tar.addfile(info, io.BytesIO(data))
    raw = buffer.getvalue()
    return gzip.compress(raw) if compress else raw


def _image(tmp_path, layers: list[bytes], *, manifest: object = None) -> str:
    path = tmp_path / "image.tar"
    names = [f"blobs/sha256/{index:064x}" for index in range(len(layers))]
    with tarfile.open(path, "w") as tar:
        for name, data in zip(names, layers, strict=True):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        body = json.dumps(
            manifest if manifest is not None else [{"Config": "c", "Layers": names}]
        ).encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
    return str(path)


def _run(tmp_path, layers, **limits):
    archive = _image(tmp_path, layers)
    root = tmp_path / "rootfs"
    result = layer_extract.extract(
        archive,
        str(root),
        max_files=limits.get("max_files", 1000),
        max_bytes=limits.get("max_bytes", 1_000_000),
    )
    return result, root


def test_layers_apply_in_order_with_whiteouts(tmp_path):
    base = _layer(
        [
            ("./", "dir"),
            ("usr/lib/site-packages/evil.pth", b"import os\n"),
            ("usr/lib/site-packages/keep.pth", b"/opt\n"),
            ("etc/old/a.conf", b"a"),
            ("etc/old/b.conf", b"b"),
        ]
    )
    top = _layer(
        [
            ("usr/lib/site-packages/.wh.keep.pth", b""),
            ("etc/old/.wh..wh..opq", b""),
            ("etc/old/c.conf", b"c"),
            ("usr/lib/site-packages/evil.pth", b"import os, sys\n"),
        ],
        compress=True,
    )
    result, root = _run(tmp_path, [base, top])
    assert result.complete and result.reason is None
    assert result.layers == 2 and result.whiteouts == 2
    assert (root / "usr/lib/site-packages/evil.pth").read_bytes() == b"import os, sys\n"
    assert not (root / "usr/lib/site-packages/keep.pth").exists()
    assert sorted(p.name for p in (root / "etc/old").iterdir()) == ["c.conf"]


def test_an_opaque_whiteout_hides_only_lower_layers(tmp_path):
    top = _layer([("app/new.py", b"x"), ("app/.wh..wh..opq", b"")])
    result, root = _run(tmp_path, [_layer([("app/old.py", b"y")]), top])
    assert result.complete
    assert sorted(p.name for p in (root / "app").iterdir()) == ["new.py"]


@pytest.mark.parametrize("name", ["../escape.pth", "/etc/passwd", "a/../../b"])
def test_a_path_outside_the_root_is_refused_and_the_extraction_is_partial(tmp_path, name):
    result, root = _run(tmp_path, [_layer([(name, b"import os\n"), ("ok.txt", b"ok")])])
    assert not result.complete
    assert result.reason == "path escapes the image root"
    assert (root / "ok.txt").exists()
    assert not (tmp_path / "escape.pth").exists()


@pytest.mark.parametrize(
    "name",
    [
        "usr/lib/systemd/system/system-systemd\\x2dcryptsetup.slice",
        "a\\..\\b",
    ],
)
def test_a_backslash_is_an_ordinary_character_and_stays_inside_the_root(tmp_path, name):
    result, root = _run(tmp_path, [_layer([(name, b"unit"), ("ok.txt", b"ok")])])
    assert result.complete, result.refused
    written = root.joinpath(*name.split("/"))
    assert written.read_bytes() == b"unit"
    assert written.resolve().is_relative_to(root.resolve())


def test_device_and_special_files_are_never_created(tmp_path):
    result, root = _run(
        tmp_path,
        [_layer([("dev/null", "chr"), ("dev/sda", "blk"), ("run/pipe", "fifo"), ("a", b"1")])],
    )
    assert result.complete and result.special == 3
    assert not (root / "dev/null").exists() and not (root / "run/pipe").exists()


def test_symlinks_are_not_created_so_nothing_is_written_through_one(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    layer = _layer(
        [
            ("lib", ("symlink", str(outside))),
            ("lib/payload.pth", b"import os\n"),
        ]
    )
    result, root = _run(tmp_path, [layer])
    assert result.symlinks == 1
    assert not (root / "lib").is_symlink()
    assert (root / "lib/payload.pth").read_bytes() == b"import os\n"
    assert list(outside.iterdir()) == []


@pytest.mark.parametrize("entry", [("symlink", "/opt/x"), "chr", "blk", "fifo"])
@pytest.mark.parametrize("lower", ["file", "directory", "parent"])
def test_an_entry_that_is_not_created_still_replaces_the_lower_layer(tmp_path, entry, lower):
    base = {
        "file": [("app/lib", b"import os\n")],
        "directory": [("app/lib/a.pth", b"import os\n"), ("app/lib/deep/b.pth", b"import os\n")],
        "parent": [("app", b"import os\n")],
    }[lower]
    result, root = _run(
        tmp_path, [_layer([*base, ("app2/keep.txt", b"k")]), _layer([("app/lib", entry)])]
    )
    assert result.complete
    assert not (root / "app/lib").exists() and not (root / "app/lib").is_symlink()
    assert [p.name for p in root.rglob("*") if p.is_file()] == ["keep.txt"]
    assert result.replaced == (0 if lower == "parent" else 1)
    assert result.summary()["replaced"] == result.replaced


def test_a_file_written_after_the_symlink_it_replaces_is_kept(tmp_path):
    layers = [
        _layer([("lib/old.pth", b"old")]),
        _layer([("lib", ("symlink", "usr/lib"))]),
        _layer([("lib", "dir"), ("lib/new.pth", b"new")]),
    ]
    result, root = _run(tmp_path, layers)
    assert result.complete and result.replaced == 1
    assert [p.name for p in (root / "lib").iterdir()] == ["new.pth"]


def test_a_hard_link_to_a_replaced_file_does_not_copy_the_lower_layer(tmp_path):
    top = _layer([("a.pth", ("symlink", "b")), ("c.pth", ("hardlink", "a.pth"))])
    result, root = _run(tmp_path, [_layer([("a.pth", b"import os\n")]), top])
    assert not (root / "c.pth").exists()
    assert not result.complete and result.reason == "hard link to a missing file"


def test_hard_links_are_copied_inside_the_root_and_refused_outside_it(tmp_path):
    layer = _layer(
        [
            ("a.pth", b"import os\n"),
            ("b.pth", ("hardlink", "a.pth")),
            ("c.pth", ("hardlink", "../../etc/passwd")),
        ]
    )
    result, root = _run(tmp_path, [layer])
    assert (root / "b.pth").read_bytes() == b"import os\n"
    assert not (root / "c.pth").exists()
    assert not result.complete and result.reason == "hard link escapes the image root"


def test_extracted_files_lose_setuid_and_exec_bits(tmp_path):
    result, root = _run(tmp_path, [_layer([("bin/tool", b"#!/bin/sh\n")])])
    assert result.complete
    assert (root / "bin/tool").stat().st_mode & 0o7777 == 0o644


def test_the_file_count_limit_stops_extraction_as_partial(tmp_path):
    layer = _layer([(f"f{index}", b"x") for index in range(5)])
    result, _ = _run(tmp_path, [layer], max_files=3)
    assert not result.complete and result.reason == "file-count limit reached"
    assert result.files == 3


def test_the_size_limit_stops_extraction_as_partial(tmp_path):
    result, _ = _run(tmp_path, [_layer([("big", b"x" * 100)])], max_bytes=50)
    assert not result.complete and result.reason == "size limit reached"
    assert result.files == 0


def test_a_missing_manifest_is_unreadable_not_clean(tmp_path):
    path = tmp_path / "image.tar"
    with tarfile.open(path, "w"):
        pass
    result = layer_extract.extract(str(path), str(tmp_path / "root"), max_files=10, max_bytes=10)
    assert not result.complete and result.reason.startswith("archive unreadable")


def test_a_manifest_naming_a_layer_outside_the_archive_is_refused(tmp_path):
    archive = _image(tmp_path, [], manifest=[{"Layers": ["../../x.tar"]}])
    result = layer_extract.extract(archive, str(tmp_path / "r"), max_files=10, max_bytes=10)
    assert not result.complete and result.reason == "layer path escapes the archive"


def test_the_command_line_prints_a_json_summary(tmp_path, capsys):
    archive = _image(tmp_path, [_layer([("a", b"1")])])
    code = layer_extract.main(["extract", archive, str(tmp_path / "root"), "10", "100"])
    summary = json.loads(capsys.readouterr().out)
    assert code == 0
    assert summary["complete"] is True and summary["files"] == 1 and summary["bytes"] == 1


def test_fetch_refuses_anything_but_a_tcp_docker_host(tmp_path):
    summary = layer_extract.fetch(
        "unix:///var/run/docker.sock", "a:1", str(tmp_path / "x.tar"), max_bytes=10
    )
    assert summary["complete"] is False


def test_fetch_stops_at_the_archive_size_limit(tmp_path, monkeypatch):
    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

    requested = []

    def urlopen(url, timeout):
        requested.append(url)
        return Response(b"x" * (3 * layer_extract.CHUNK))

    monkeypatch.setattr(layer_extract.urllib.request, "urlopen", urlopen)
    summary = layer_extract.fetch(
        "tcp://docker-proxy:2375",
        "ghcr.io/acme/api:1.0",
        str(tmp_path / "x.tar"),
        max_bytes=layer_extract.CHUNK,
    )
    assert summary == {
        "complete": False,
        "reason": "archive size limit reached",
        "bytes": 2 * layer_extract.CHUNK,
    }
    assert requested == ["http://docker-proxy:2375/images/ghcr.io%2Facme%2Fapi%3A1.0/get"]


def test_the_extractor_imports_nothing_from_athena():
    source = layer_extract.__file__
    with open(source, encoding="utf-8") as handle:
        text = handle.read()
    assert "athena" not in text
