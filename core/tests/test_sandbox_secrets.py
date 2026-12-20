from __future__ import annotations

from types import SimpleNamespace

import pytest

from athena.scanners import sandbox
from athena.scanners.sandbox import SandboxError, SandboxSpec, UndeclaredEgress, run_sandboxed

SECRET = "wJalrXUtnFEMI-not-a-real-secret-value"  # noqa: S105


@pytest.fixture
def docker(monkeypatch):
    calls: list[dict] = []

    def fake_run(args, **kwargs):
        calls.append({"args": list(args), "env": kwargs.get("env")})
        return SimpleNamespace(
            returncode=0,
            stdout=f'{{"echo": "{SECRET}"}}'.encode(),
            stderr=f"debug: using {SECRET}".encode(),
        )

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    return calls


def _runs(calls):
    return [call for call in calls if call["args"][:2] == ["docker", "run"]]


def test_a_secret_reaches_the_container_by_name_only(docker):
    result = run_sandboxed(
        SandboxSpec(image="scanner:1", command=["scan"], secret_env={"API_TOKEN": SECRET})
    )
    (run,) = _runs(docker)
    assert SECRET not in " ".join(run["args"])
    index = run["args"].index("API_TOKEN")
    assert run["args"][index - 1] == "-e"
    assert run["env"]["API_TOKEN"] == SECRET
    assert SECRET not in result.stdout
    assert SECRET not in result.stderr
    assert sandbox.REDACTED in result.stderr


def test_a_spec_without_secrets_inherits_the_environment_unchanged(docker):
    run_sandboxed(SandboxSpec(image="scanner:1", command=["scan"]))
    (run,) = _runs(docker)
    assert run["env"] is None


def test_secrets_never_appear_in_the_spec_repr():
    spec = SandboxSpec(image="scanner:1", command=["scan"], secret_env={"API_TOKEN": SECRET})
    assert SECRET not in repr(spec)


@pytest.mark.parametrize("name", ["HTTPS_PROXY", "no_proxy", "HOME"])
def test_a_secret_cannot_shadow_proxy_or_plain_environment(name):
    with pytest.raises(UndeclaredEgress):
        SandboxSpec(
            image="scanner:1", command=["scan"], env={"HOME": "/scratch"}, secret_env={name: "x"}
        )


@pytest.mark.parametrize("name", ["lower", "WITH-DASH", "A=B", ""])
def test_a_secret_name_must_be_a_plain_identifier(name):
    with pytest.raises(SandboxError):
        SandboxSpec(image="scanner:1", command=["scan"], secret_env={name: "x"})
