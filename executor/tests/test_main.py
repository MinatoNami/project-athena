from __future__ import annotations

import threading
import uuid

from sqlalchemy.exc import OperationalError

from athena_executor.config import ExecutorSettings
from athena_executor.main import build_registry, serve
from athena_executor.service import Outcome


class Scripted:
    def __init__(self, script: list, stop: threading.Event) -> None:
        self.script = script
        self.stop = stop
        self.calls: list[str] = []

    def recover(self):
        self.calls.append("recover")
        if len(self.calls) == 1:
            raise OperationalError("SELECT 1", {}, Exception("db down"))
        return []

    def watch(self):
        self.calls.append("watch")
        return []

    def run_once(self):
        self.calls.append("run_once")
        if not self.script:
            self.stop.set()
            return None
        step = self.script.pop(0)
        if isinstance(step, BaseException):
            raise step
        return step


def test_serve_recovers_once_before_claiming_and_retries_database_errors():
    stop = threading.Event()
    done = Outcome(uuid.uuid4(), uuid.uuid4(), "verified", "verified")
    executor = Scripted([done, OperationalError("SELECT 1", {}, Exception("blip")), None], stop)

    serve(executor, poll_interval=0.001, stop=stop)

    assert executor.calls == [
        "recover",
        "recover",
        "watch",
        "run_once",
        "watch",
        "run_once",
        "recover",
        "watch",
        "run_once",
        "watch",
        "run_once",
    ]


def test_serve_recovers_again_after_a_run_error_before_claiming_more_work():
    stop = threading.Event()
    executor = Scripted([OperationalError("SELECT 1", {}, Exception("lost")), None], stop)
    executor.calls.append("seed")

    serve(executor, poll_interval=0.001, stop=stop)

    assert executor.calls == [
        "seed",
        "recover",
        "watch",
        "run_once",
        "recover",
        "watch",
        "run_once",
        "watch",
        "run_once",
    ]


def test_the_database_url_uses_the_executor_role_and_password_file(tmp_path, monkeypatch):
    secret = tmp_path / "executor_db_password"
    secret.write_text("s3cret\n", encoding="utf-8")
    monkeypatch.setenv("ATHENA_DB_PASSWORD_FILE", str(secret))
    monkeypatch.setenv("ATHENA_DB_HOST", "db.internal")

    url = ExecutorSettings().database_url()

    assert url.username == "athena_executor"
    assert url.password == "s3cret"  # noqa: S105
    assert url.host == "db.internal"
    assert url.drivername == "postgresql+psycopg"


def test_the_executor_wires_every_action_including_the_node_and_forge_paths():
    names = build_registry(ExecutorSettings()).names()
    assert {
        "noop",
        "forge.open_pull_request",
        "package.pin",
        "indicator.block",
        "secret.validate",
        "credential.revoke",
        "secret.rotate",
        "host.firewall_block",
        "host.container_isolate",
    } <= names
