from __future__ import annotations

import math
from dataclasses import dataclass
from statistics import median

METHOD = "median_mad_v1"
MAD_TO_SIGMA = 1.4826
RELATIVE_FLOOR = 0.1
ABSOLUTE_FLOOR = 1.0
LEARNING, READY = "learning", "ready"
MEDIUM, HIGH = "medium", "high"


@dataclass(frozen=True)
class Baseline:
    state: str
    samples: int
    median: float
    mad: float
    p95: float
    scale: float
    upper_limit: float
    threshold: float

    @property
    def learning(self) -> bool:
        return self.state == LEARNING

    def severity(self, observed: float) -> str | None:
        if self.learning or observed <= self.upper_limit:
            return None
        if observed > self.median + 2 * self.threshold * self.scale:
            return HIGH
        return MEDIUM

    def as_dict(self) -> dict[str, float | int | str]:
        return {
            "state": self.state,
            "samples": self.samples,
            "median": self.median,
            "mad": self.mad,
            "p95": self.p95,
            "upper_limit": self.upper_limit,
            "threshold": self.threshold,
        }


def _quantile(ordered: list[float], q: float) -> float:
    if not ordered:
        return 0.0
    position = q * (len(ordered) - 1)
    low, high = math.floor(position), math.ceil(position)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def learn(nonzero: list[float], *, samples: int, min_samples: int, threshold: float) -> Baseline:
    samples = max(samples, len(nonzero))
    values = sorted([0.0] * (samples - len(nonzero)) + [float(v) for v in nonzero])
    if not values:
        return Baseline(LEARNING, 0, 0.0, 0.0, 0.0, ABSOLUTE_FLOOR, 0.0, threshold)
    centre = median(values)
    mad = median(abs(v - centre) for v in values)
    scale = max(MAD_TO_SIGMA * mad, RELATIVE_FLOOR * abs(centre), ABSOLUTE_FLOOR)
    state = READY if samples >= min_samples else LEARNING
    return Baseline(
        state=state,
        samples=samples,
        median=centre,
        mad=mad,
        p95=_quantile(values, 0.95),
        scale=scale,
        upper_limit=centre + threshold * scale,
        threshold=threshold,
    )
