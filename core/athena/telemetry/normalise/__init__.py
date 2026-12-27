from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from athena.telemetry.model import ModelError, OcsfEvent
from athena.telemetry.normalise import falco, osquery, suricata, tetragon, zeek
from athena.telemetry.normalise._common import MalformedRecord

Normaliser = Callable[[dict[str, Any], str | None], list[OcsfEvent]]

NORMALISERS: dict[str, Normaliser] = {
    "tetragon": tetragon.normalise,
    "falco": falco.normalise,
    "suricata": suricata.normalise,
    "zeek": zeek.normalise,
    "osquery": osquery.normalise,
}
DEFAULT_SENSOR = "tetragon"
FORMATS = tuple(NORMALISERS)
MAX_RECORD_BYTES = 64 * 1024
MAX_REASON_CHARS = 200


@dataclass(frozen=True)
class Rejection:
    index: int
    reason: str


@dataclass
class NormalisedBatch:
    format: str
    events: list[OcsfEvent] = field(default_factory=list)
    rejections: list[Rejection] = field(default_factory=list)

    @property
    def records_rejected(self) -> int:
        return len(self.rejections)

    def reasons(self) -> dict[str, int]:
        return dict(Counter(r.reason for r in self.rejections))


class UnknownFormat(ValueError):
    pass


def _decode(record: Any) -> dict[str, Any]:
    if isinstance(record, bytes | bytearray):
        if len(record) > MAX_RECORD_BYTES:
            raise MalformedRecord("record too large")
        try:
            record = record.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MalformedRecord("record is not UTF-8") from exc
    if isinstance(record, str):
        if len(record) > MAX_RECORD_BYTES:
            raise MalformedRecord("record too large")
        try:
            record = json.loads(record)
        except (ValueError, RecursionError) as exc:
            raise MalformedRecord("record is not JSON") from exc
    if not isinstance(record, dict):
        raise MalformedRecord("record is not a JSON object")
    try:
        size = len(json.dumps(record, default=str))
    except (TypeError, ValueError, RecursionError) as exc:
        raise MalformedRecord("record is not serialisable") from exc
    if size > MAX_RECORD_BYTES:
        raise MalformedRecord("record too large")
    return record


def normalise_record(fmt: str, record: Any, hint: str | None = None) -> list[OcsfEvent]:
    try:
        build = NORMALISERS[fmt]
    except KeyError:
        raise UnknownFormat(f"unknown telemetry format {fmt!r}") from None
    return build(_decode(record), hint)


def normalise_batch(fmt: str, records: Iterable[Any], hint: str | None = None) -> NormalisedBatch:
    if fmt not in NORMALISERS:
        raise UnknownFormat(f"unknown telemetry format {fmt!r}")
    batch = NormalisedBatch(format=fmt)
    for index, record in enumerate(records):
        try:
            batch.events.extend(normalise_record(fmt, record, hint))
        except (MalformedRecord, ModelError) as exc:
            batch.rejections.append(Rejection(index, str(exc)[:MAX_REASON_CHARS]))
        except (KeyError, TypeError, ValueError, AttributeError, IndexError, RecursionError) as exc:
            batch.rejections.append(Rejection(index, f"malformed record ({type(exc).__name__})"))
    return batch


__all__ = [
    "DEFAULT_SENSOR",
    "FORMATS",
    "NORMALISERS",
    "MalformedRecord",
    "NormalisedBatch",
    "Rejection",
    "UnknownFormat",
    "normalise_batch",
    "normalise_record",
]
