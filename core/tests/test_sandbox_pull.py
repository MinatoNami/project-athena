from __future__ import annotations

import subprocess

import pytest

from athena.scanners import sandbox
from athena.scanners.sandbox import SandboxError, ensure_image

IMAGE = "example/scanner:1.0@sha256:" + "a" * 64


def _fake_docker(monkeypatch, outcomes):
    calls = []

    def run(command, **_kwargs):
        calls.append(command)
        code, stderr = outcomes(command)
        return subprocess.CompletedProcess(command, code, b"", stderr.encode())

    monkeypatch.setattr(sandbox.subprocess, "run", run)
    return calls


def test_a_present_image_is_not_pulled(monkeypatch):
    calls = _fake_docker(monkeypatch, lambda c: (0, ""))
    ensure_image(IMAGE)
    assert calls == [["docker", "image", "inspect", IMAGE]]


def test_a_native_pull_needs_no_platform(monkeypatch):
    calls = _fake_docker(monkeypatch, lambda c: (1, "") if c[1] == "image" else (0, ""))
    ensure_image(IMAGE)
    assert calls[1] == ["docker", "pull", "--quiet", IMAGE]
    assert len(calls) == 2


def test_an_image_without_a_native_build_is_pulled_for_amd64(monkeypatch):
    def outcomes(command):
        if command[1] == "image":
            return 1, ""
        if "--platform" in command:
            return 0, ""
        return 1, "no matching manifest for linux/arm64/v8 in the manifest list entries"

    calls = _fake_docker(monkeypatch, outcomes)
    ensure_image(IMAGE)
    assert calls[-1] == ["docker", "pull", "--quiet", "--platform", "linux/amd64", IMAGE]


def test_other_pull_failures_are_not_retried_under_emulation(monkeypatch):
    def outcomes(command):
        return (1, "") if command[1] == "image" else (1, "pull access denied")

    calls = _fake_docker(monkeypatch, outcomes)
    with pytest.raises(SandboxError, match="pull access denied"):
        ensure_image(IMAGE)
    assert not any("--platform" in c for c in calls)


def test_an_emulated_pull_that_fails_reports_its_own_error(monkeypatch):
    def outcomes(command):
        if command[1] == "image":
            return 1, ""
        if "--platform" in command:
            return 1, "toomanyrequests"
        return 1, "no matching manifest for linux/arm64"

    _fake_docker(monkeypatch, outcomes)
    with pytest.raises(SandboxError, match="toomanyrequests"):
        ensure_image(IMAGE)
