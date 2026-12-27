from __future__ import annotations

import signal
import threading

import structlog
from sqlalchemy import create_engine
from sqlalchemy.exc import DBAPIError, OperationalError

from athena_executor.config import ExecutorSettings
from athena_executor.credentials import SealedCredentialStore, context_factory
from athena_executor.actions.host import NodeHostActions
from athena_executor.grants import GrantVerifier
from athena_executor.nodes import NodeChannel
from athena_executor.registry import ActionRegistry, default_registry
from athena_executor.service import Executor, FinalizationLost

log = structlog.get_logger(__name__)
_stop = threading.Event()

RETRYABLE = (OperationalError, DBAPIError, FinalizationLost)


def serve(executor: Executor, *, poll_interval: float, stop: threading.Event) -> None:
    recovered = False
    while not stop.is_set():
        try:
            if not recovered:
                outcomes = executor.recover()
                recovered = True
                log.info("executor.recovery_done", recovered=len(outcomes))
            executor.watch()
            outcome = executor.run_once()
        except RETRYABLE as exc:
            log.warning("executor.retry", error=type(exc).__name__)
            recovered = False
            stop.wait(poll_interval)
            continue
        if outcome is None or outcome.result == "halted":
            stop.wait(poll_interval)
        elif outcome.result == "deferred":
            log.info("executor.grant_deferred", grant_id=str(outcome.grant_id))
        else:
            log.info(
                "executor.grant_done",
                grant_id=str(outcome.grant_id),
                result=outcome.result,
                record_state=outcome.record_state,
            )


def build_registry(settings: ExecutorSettings) -> ActionRegistry:
    return default_registry(
        host=NodeHostActions(),
        noop_health_window=settings.noop_health_window,
        noop_healthy=settings.noop_healthy,
        host_health_window=settings.host_health_window,
        forge_hosts=settings.forge_hosts,
        forge_timeout=settings.forge_timeout_seconds,
        forge_rollback_window=settings.forge_rollback_window,
    )


def main() -> int:
    settings = ExecutorSettings()
    verifier = GrantVerifier(settings.grant_public_key, max_lifetime=settings.grant_max_lifetime)
    registry = build_registry(settings)

    def handle(signum, _frame):
        log.info("executor.shutdown", signal=signum)
        _stop.set()

    signal.signal(signal.SIGTERM, handle)
    signal.signal(signal.SIGINT, handle)

    credential_key = settings.credential_key()
    log.info(
        "executor.start",
        verifier_ready=verifier.ready,
        actions=sorted(registry.names()),
        sealed_credentials=credential_key is not None,
        egress=bool(settings.egress_proxy),
    )
    if not verifier.ready:
        log.error("executor.no_grant_key")
        return 1

    engine = create_engine(settings.database_url(), pool_pre_ping=True, pool_size=3)
    store = SealedCredentialStore(engine, credential_key) if credential_key else None
    nodes = NodeChannel(
        engine,
        timeout=settings.node_result_timeout,
        probe_timeout=settings.node_health_timeout,
        poll_interval=settings.node_poll_interval_seconds,
    )
    contexts = context_factory(store, settings.egress_proxy, nodes)
    try:
        serve(
            Executor(
                engine,
                verifier,
                registry,
                contexts=contexts,
                health_interval=settings.health_check_interval_seconds,
            ),
            poll_interval=settings.poll_interval_seconds,
            stop=_stop,
        )
    finally:
        engine.dispose()

    log.info("executor.stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
