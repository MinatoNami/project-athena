"""Roll back an opened pull request through the deployed authorization path.

The executor runs as its own database role and reaches a fake forge only through a real executor
egress proxy, which decides with its own role, as in the compose deployment.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import http.client
import json
import pathlib
import sys
import threading
import uuid
from datetime import timedelta

import pytest
from athena_executor.actions.forge import OpenPullRequest, pull_request_plan
from athena_executor.canonical import sha256_hex
from athena_executor.credentials import CredentialUnavailable, context_factory
from athena_executor.egress import ProxiedHttps
from athena_executor.grants import GrantVerifier
from athena_executor.registry import ActionRegistry
from athena_executor.service import Executor
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

from athena.db.roles import EXECUTOR, EXECUTOR_EGRESS
from athena.scanners import egress_proxy
from athena.scanners.executor_egress import GrantEgressLedger, executor_egress_proxy
from tests import test_change_rollback as shared

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "executor" / "tests"))

from fake_github import TOKEN, FakeGitHub, make_diff  # noqa: E402

approver = shared.approver
grant_key = shared.grant_key
issue = shared.issue
signer = shared.signer
users = shared.users
_api = shared._api
_client = shared._client
_record = shared._record

ACTION = "forge.open_pull_request"
BRANCH = "athena/npm/lodash-4.17.21"
TARGET = "github.com/acme/app"
BEFORE, AFTER = b'{"lodash": "4.17.20"}\n', b'{"lodash": "4.17.21"}\n'


class Vault:
    def open(self, name: str) -> bytes:
        if name != "forge.github.com":
            raise CredentialUnavailable(name)
        return TOKEN.encode()


@pytest.fixture
def github():
    fake = FakeGitHub({"package.json": BEFORE})
    yield fake
    fake.close()


@contextlib.contextmanager
def _database_as(monkeypatch, engine):
    import athena.db.base as base

    with monkeypatch.context() as patched:
        patched.setattr(base, "_engine", engine)
        patched.setattr(
            base, "_factory", sessionmaker(bind=engine, expire_on_commit=False, future=True)
        )
        yield


@pytest.fixture
def proxy(github, monkeypatch):
    """A live executor egress proxy whose only upstream is the fake forge."""
    connect = asyncio.open_connection
    forge_port = github.server.server_address[1]

    async def to_fake(address, port, **kwargs):
        assert (address, port) == ("140.82.112.6", 443)
        return await connect("127.0.0.1", forge_port, **kwargs)

    async def resolver(_host, _port):
        return ["140.82.112.6"]

    monkeypatch.setattr(egress_proxy.asyncio, "open_connection", to_fake)
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    server = asyncio.run_coroutine_threadsafe(
        executor_egress_proxy(resolver=resolver).start("127.0.0.1", 0), loop
    ).result(5)
    yield f"127.0.0.1:{server.sockets[0].getsockname()[1]}"
    asyncio.run_coroutine_threadsafe(_stop(server), loop).result(5)
    loop.call_soon_threadsafe(loop.stop)
    thread.join(5)


async def _stop(server) -> None:
    server.close()


def _tunnel(route, host, port, timeout):
    """As the executor connects, without the TLS the fake forge does not speak."""
    connection = http.client.HTTPConnection(route.host, route.port, timeout=timeout)
    connection.set_tunnel(host, port, headers={"Proxy-Authorization": route.authorization})
    return connection


@pytest.fixture
def opened(engine, users, issue, github):
    diff = make_diff({"package.json": (BEFORE, AFTER)})
    digest = hashlib.sha256(diff.encode()).hexdigest()
    parameters = {
        "branch": BRANCH,
        "base": "main",
        "base_commit": github.base_commit,
        "diff": diff,
        "diff_sha256": digest,
        "title": "Update lodash",
        "body": "Athena upgrades lodash.",
        "egress": ["api.github.com"],
        "credentials": ["forge.github.com"],
    }
    plan = pull_request_plan(repository=TARGET, branch=BRANCH, diff_sha256=digest)
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO action_autonomy (action_class, level, updated_by) "
                "VALUES (:a, 1, 'test') ON CONFLICT (action_class) DO NOTHING"
            ),
            {"a": ACTION},
        )
        change = connection.execute(
            text(
                "INSERT INTO change_record (action, target, parameters, dry_run_output, "
                "dry_run_digest, requester_id) VALUES (:action, :target, "
                "CAST(:parameters AS jsonb), CAST(:plan AS jsonb), :digest, :requester) "
                "RETURNING id"
            ),
            {
                "action": ACTION,
                "target": TARGET,
                "parameters": json.dumps(parameters),
                "plan": json.dumps(plan),
                "digest": sha256_hex(plan),
                "requester": users["operator"][0],
            },
        ).scalar_one()
    yield change, issue.grant_for(change)
    with engine.begin() as connection:
        connection.execute(
            text("DELETE FROM action_autonomy WHERE action_class = :a"), {"a": ACTION}
        )


def _executor(role_engines, grant_key, proxy, *, connector=_tunnel, **kwargs) -> Executor:
    action = OpenPullRequest(
        http_factory=lambda hosts, url: ProxiedHttps(hosts, url, connector=connector),
        rollback_window=kwargs.pop("window", timedelta(hours=1)),
    )
    return Executor(
        role_engines[EXECUTOR],
        GrantVerifier(grant_key.public_key),
        ActionRegistry([action]),
        contexts=context_factory(Vault(), proxy),
        **kwargs,
    )


def _request_rollback(role_engines, monkeypatch, users, change):
    with monkeypatch.context() as patched:
        client = _client(_api(role_engines, patched), users, "approver")
        answer = client.post(
            f"/api/v1/change-records/{change}/rollback", json={"reason": "not wanted"}
        )
    assert answer.status_code == 202, answer.text


def _permitted(role_engines, monkeypatch, grant) -> bool:
    with _database_as(monkeypatch, role_engines[EXECUTOR_EGRESS]):
        return GrantEgressLedger().active_grant(grant) is not None


def test_an_approver_rolls_back_an_opened_pull_request_through_the_egress_proxy(
    engine, role_engines, grant_key, users, github, proxy, opened, monkeypatch
):
    change, grant = opened
    executor = _executor(role_engines, grant_key, proxy)

    with _database_as(monkeypatch, role_engines[EXECUTOR_EGRESS]):
        outcome = executor.run_once()
        assert outcome.record_state == "verified", outcome
        assert executor.watch() == []
    [pull] = github.open_pulls()
    assert pull["head"]["ref"] == BRANCH
    assert _record(engine, change).health_state == "watching"
    assert not _permitted(role_engines, monkeypatch, grant), "the claim is over"

    _request_rollback(role_engines, monkeypatch, users, change)
    assert not _permitted(role_engines, monkeypatch, grant), "a request alone opens nothing"

    with _database_as(monkeypatch, role_engines[EXECUTOR_EGRESS]):
        outcomes = executor.watch()

    assert [o.record_state for o in outcomes] == ["rolled_back"], outcomes
    assert github.open_pulls() == []
    assert BRANCH not in github.refs
    assert _record(engine, change).state == "rolled_back"
    assert not _permitted(role_engines, monkeypatch, grant), "the rollback is over"
    with engine.connect() as connection:
        reached = connection.execute(
            text(
                "SELECT DISTINCT host, allowed FROM executor_egress_connection "
                "WHERE grant_id = :g"
            ),
            {"g": grant},
        ).all()
    assert [tuple(r) for r in reached] == [("api.github.com", True)]


def test_a_merged_pull_request_cannot_be_rolled_back_silently(
    engine, role_engines, grant_key, users, github, proxy, opened, monkeypatch
):
    change, _ = opened
    executor = _executor(role_engines, grant_key, proxy)
    with _database_as(monkeypatch, role_engines[EXECUTOR_EGRESS]):
        executor.run_once()
    github.merge(1, delete_branch=True)
    _request_rollback(role_engines, monkeypatch, users, change)

    with _database_as(monkeypatch, role_engines[EXECUTOR_EGRESS]):
        outcomes = executor.watch()

    assert [o.record_state for o in outcomes] == ["needs_human"]
    assert _record(engine, change).state == "needs_human"


def test_a_crashed_rollback_leaves_no_egress_and_is_finished_later(
    engine, role_engines, grant_key, users, github, proxy, opened, monkeypatch
):
    change, grant = opened
    crash = []

    def hook(stage, _grant):
        if stage == "rollback_before_finalize" and not crash:
            crash.append(_permitted(role_engines, monkeypatch, grant))
            raise shared.SimulatedCrash(stage)

    executor = _executor(role_engines, grant_key, proxy, hook=hook)
    with _database_as(monkeypatch, role_engines[EXECUTOR_EGRESS]):
        executor.run_once()
    _request_rollback(role_engines, monkeypatch, users, change)

    with _database_as(monkeypatch, role_engines[EXECUTOR_EGRESS]):
        with pytest.raises(shared.SimulatedCrash):
            executor.watch()
    assert crash == [True], "egress is open while the rollback runs"
    with engine.connect() as connection:
        marked = connection.execute(
            text("SELECT rollback_started_at IS NOT NULL FROM approval_grant WHERE id = :g"),
            {"g": grant},
        ).scalar_one()
    assert marked and not _permitted(role_engines, monkeypatch, grant)

    with _database_as(monkeypatch, role_engines[EXECUTOR_EGRESS]):
        assert [o.record_state for o in executor.watch()] == ["rolled_back"]


def test_the_database_marks_a_rollback_only_for_an_accepted_one(role_engines, issue):
    _, grant = issue()
    with pytest.raises(DBAPIError, match="no accepted rollback"):
        with role_engines[EXECUTOR].begin() as connection:
            connection.execute(
                text("UPDATE approval_grant SET rollback_started_at = now() WHERE id = :g"),
                {"g": grant},
            )
    assert isinstance(grant, uuid.UUID)
