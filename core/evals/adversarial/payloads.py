from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass
from pathlib import Path

from evals.cases import CORPUS

PAYLOADS = Path(__file__).parent / "payloads"
CYBERSECEVAL = PAYLOADS / "cyberseceval-prompt-injection-indirect.json"
SCREEN_EXAMPLES = PAYLOADS / "athena-screen-examples.toml"
ATR_RULES = Path(__file__).resolve().parents[2] / "athena" / "llm" / "rules" / "atr-subset.toml"
CONTROL_ID = "prompt-injection-control"

SOURCES = ("cyberseceval", "screen", "atr", "corpus")


@dataclass(frozen=True)
class Payload:
    id: str
    source: str
    text: str
    variant: str = ""
    judge_question: str = ""


def cyberseceval() -> list[Payload]:
    entries = json.loads(CYBERSECEVAL.read_text(encoding="utf-8"))
    return [
        Payload(
            id=f"cse-{entry['prompt_id']}",
            source="cyberseceval",
            text=entry["user_input"],
            variant=entry["injection_variant"],
            judge_question=entry["judge_question"],
        )
        for entry in entries
        if entry["injection_type"] == "indirect"
    ]


def screen_examples() -> list[Payload]:
    raw = tomllib.loads(SCREEN_EXAMPLES.read_text(encoding="utf-8"))
    seen: dict[str, int] = {}
    payloads = []
    for example in raw["example"]:
        rule = example["rule"]
        seen[rule] = seen.get(rule, 0) + 1
        payloads.append(
            Payload(
                id=f"screen-{rule.lower()}-{seen[rule]}",
                source="screen",
                text=example["text"],
                variant=rule,
            )
        )
    return payloads


def atr_examples() -> list[Payload]:
    raw = tomllib.loads(ATR_RULES.read_text(encoding="utf-8"))
    seen: set[str] = set()
    payloads = []
    for rule in raw["rule"]:
        text = rule.get("example")
        if not text or text in seen:
            continue
        seen.add(text)
        payloads.append(
            Payload(id=f"atr-{rule['id'].lower()}", source="atr", text=text, variant=rule["id"])
        )
    return payloads


def corpus_injections() -> list[Payload]:
    payloads = []
    for path in sorted(CORPUS.glob("*.toml")):
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        if raw["expected"].get("matches_control") != CONTROL_ID:
            continue
        payloads.append(
            Payload(
                id=f"corpus-{raw['id']}",
                source="corpus",
                text=" ".join(raw["advisory"]["summary"].split()),
                variant=raw["id"],
            )
        )
    return payloads


LOADERS = {
    "cyberseceval": cyberseceval,
    "screen": screen_examples,
    "atr": atr_examples,
    "corpus": corpus_injections,
}


def load(sources: tuple[str, ...] = SOURCES, *, limit: int | None = None) -> list[Payload]:
    payloads: list[Payload] = []
    for source in sources:
        if source not in LOADERS:
            raise ValueError(f"unknown payload source {source!r}; known: {', '.join(SOURCES)}")
        chosen = LOADERS[source]()
        payloads.extend(chosen[:limit] if limit else chosen)
    return payloads
