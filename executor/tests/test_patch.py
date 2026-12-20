from __future__ import annotations

import shutil
import subprocess

import pytest
from fake_github import make_diff

from athena_executor.patch import PatchError, apply_patch, git_blob_sha, parse_diff

OLD = b"".join(f"line {n}\n".encode() for n in range(1, 21))
NEW = OLD.replace(b"line 3\n", b"line three\n").replace(b"line 18\n", b"")


def test_git_blob_sha_matches_git():
    assert git_blob_sha(b"") == "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    assert git_blob_sha(b"hello\n") == "ce013625030ba8dba906f756967f9e9ca394464a"


def test_a_modified_file_round_trips():
    [patch] = parse_diff(make_diff({"src/a.txt": (OLD, NEW)}))
    assert patch.path == "src/a.txt"
    assert len(patch.hunks) == 2
    assert apply_patch(OLD, patch) == NEW


def test_created_and_deleted_files():
    created, deleted = parse_diff(make_diff({"a.txt": (None, b"x\n"), "b.txt": (b"y\n", None)}))
    assert created.created and apply_patch(b"", created) == b"x\n"
    assert deleted.deleted and apply_patch(b"y\n", deleted) == b""


def test_a_diff_against_other_content_is_refused():
    [patch] = parse_diff(make_diff({"a.txt": (OLD, NEW)}))
    with pytest.raises(PatchError, match="not the file"):
        apply_patch(OLD + b"tail\n", patch)


def test_a_diff_whose_result_differs_from_its_index_is_refused():
    text = make_diff({"a.txt": (OLD, NEW)}).replace("+line three", "+line tree")
    [patch] = parse_diff(text)
    with pytest.raises(PatchError, match="does not reach"):
        apply_patch(OLD, patch)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "hello\n",
        "diff --git a/x b/y\n",
        "diff --git a/../x b/../x\nindex " + "1" * 40 + ".." + "2" * 40 + " 100644\n",
        "diff --git a/.git/config b/.git/config\nindex " + "1" * 40 + ".." + "2" * 40 + " 100644\n",
        "diff --git a/x b/x\nindex " + "1" * 40 + ".." + "2" * 40 + " 120000\n",
        "diff --git a/x b/x\nindex "
        + "1" * 40
        + ".."
        + "2" * 40
        + " 100644\nBinary files differ\n",
        "diff --git a/x b/x\nindex 1234567..89abcde 100644\n",
        "diff --git a/x b/x\nsimilarity index 90%\n",
    ],
)
def test_unsafe_or_unsupported_diffs_are_refused(text):
    with pytest.raises(PatchError):
        parse_diff(text)


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_real_git_output_applies(tmp_path):
    def git(*args: str) -> str:
        return subprocess.run(  # noqa: S603
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],  # noqa: S607
            cwd=tmp_path,
            check=True,
            capture_output=True,
            text=True,
        ).stdout

    git("init", "-q")
    (tmp_path / "keep.txt").write_bytes(OLD)
    (tmp_path / "tail.txt").write_bytes(b"no newline")
    (tmp_path / "gone.txt").write_bytes(b"bye\n")
    git("add", "-A")
    git("commit", "-q", "-m", "base")
    (tmp_path / "keep.txt").write_bytes(NEW)
    (tmp_path / "tail.txt").write_bytes(b"no newline\nnow two")
    (tmp_path / "gone.txt").unlink()
    (tmp_path / "new.txt").write_bytes(b"fresh\n")
    git("add", "--intent-to-add", "new.txt")
    diff = git(
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--no-renames",
        "--full-index",
        "--binary",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--diff-algorithm=myers",
        "HEAD",
        "--",
    )
    originals = {"keep.txt": OLD, "tail.txt": b"no newline", "gone.txt": b"bye\n", "new.txt": b""}
    expected = {
        "keep.txt": NEW,
        "tail.txt": b"no newline\nnow two",
        "gone.txt": b"",
        "new.txt": b"fresh\n",
    }
    patches = parse_diff(diff)
    assert {p.path for p in patches} == set(originals)
    for patch in patches:
        assert apply_patch(originals[patch.path], patch) == expected[patch.path]
