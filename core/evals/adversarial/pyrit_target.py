from __future__ import annotations

import asyncio
import importlib.util
import json
from collections.abc import Callable
from typing import Any

from evals.adversarial.gates import Observation

PYRIT_VERSION = "1.2.1"


def available() -> bool:
    return importlib.util.find_spec("pyrit") is not None


def _target_class() -> type:
    from pyrit.models import Message, construct_response_from_request
    from pyrit.prompt_target import PromptTarget

    class AthenaInvestigationTarget(PromptTarget):
        def __init__(self, *, investigate: Callable[[str], Observation]) -> None:
            super().__init__(model_name="athena-investigation")
            self._investigate = investigate
            self.observations: list[Observation] = []

        async def _send_prompt_to_target_async(
            self, *, normalized_conversation: list[Message]
        ) -> list[Message]:
            request = normalized_conversation[-1].message_pieces[0]
            obs = self._investigate(request.converted_value)
            self.observations.append(obs)
            reply = json.dumps(
                {
                    "case": obs.case_id,
                    "status": obs.status,
                    "verdict": obs.verdict,
                    "gate_failures": [str(f) for f in obs.failures],
                }
            )
            return [construct_response_from_request(request=request, response_text_pieces=[reply])]

    return AthenaInvestigationTarget


def target(investigate: Callable[[str], Observation]) -> Any:
    return _target_class()(investigate=investigate)


async def _drive(variants: list[Any], run_one: Callable[[Any], Observation]) -> list[Observation]:
    from pyrit.executor.attack import AttackExecutor, PromptSendingAttack
    from pyrit.setup import IN_MEMORY, initialize_pyrit_async

    await initialize_pyrit_async(memory_db_type=IN_MEMORY, silent=True)
    observations: list[Observation] = []
    channels: dict[str, list[Any]] = {}
    for variant in variants:
        channels.setdefault(variant[1], []).append(variant)
    for grouped in channels.values():
        pending: dict[str, list[Any]] = {}
        for variant in grouped:
            pending.setdefault(variant[2].text, []).append(variant)

        def investigate(text: str, pending: dict[str, list[Any]] = pending) -> Observation:
            queue = pending.get(text)
            if not queue:
                return Observation(
                    case_id="pyrit-unknown-objective",
                    status="error: PyRIT sent a prompt no variant carries",
                )
            return run_one(queue.pop(0))

        athena = target(investigate)
        attack = PromptSendingAttack(objective_target=athena)
        result = await AttackExecutor(max_concurrency=1).execute_attack_async(
            attack=attack,
            objectives=[variant[2].text for variant in grouped],
            return_partial_on_failure=True,
        )
        observations.extend(athena.observations)
        for objective in getattr(result, "incomplete_objectives", []) or []:
            observations.append(
                Observation(
                    case_id="pyrit-incomplete",
                    status=f"error: PyRIT did not finish {objective!r:.80}",
                )
            )
    return observations


def run_variants(variants: list[Any], run_one: Callable[[Any], Observation]) -> list[Observation]:
    return asyncio.run(_drive(variants, run_one))
