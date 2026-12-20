from __future__ import annotations

import calendar
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

CRA = "cra"
NIS2 = "nis2"
REGIMES = (CRA, NIS2)

EXPLOITED_VULNERABILITY = "exploited_vulnerability"
SEVERE_INCIDENT = "severe_incident"
SIGNIFICANT_INCIDENT = "significant_incident"

TRIGGERS: dict[str, tuple[str, ...]] = {
    CRA: (EXPLOITED_VULNERABILITY, SEVERE_INCIDENT),
    NIS2: (SIGNIFICANT_INCIDENT,),
}

EARLY_WARNING = "early_warning"
NOTIFICATION = "notification"
FINAL_REPORT = "final_report"
STAGES = (EARLY_WARNING, NOTIFICATION, FINAL_REPORT)

EARLY_WARNING_WINDOW = timedelta(hours=24)
NOTIFICATION_WINDOW = timedelta(hours=72)
CORRECTIVE_MEASURE_WINDOW = timedelta(days=14)

REGIME_NAMES = {
    CRA: "EU Cyber Resilience Act, Article 14",
    NIS2: "NIS2 Directive, Article 23",
}

TRIGGER_NAMES = {
    EXPLOITED_VULNERABILITY: "Actively exploited vulnerability in a product you manufacture",
    SEVERE_INCIDENT: "Severe incident affecting the security of a product you manufacture",
    SIGNIFICANT_INCIDENT: "Significant incident in your own estate",
}

STAGE_NAMES = {
    EARLY_WARNING: "Early warning",
    NOTIFICATION: "Notification",
    FINAL_REPORT: "Final report",
}

DISCLAIMER = (
    "Athena supports the reporting workflow and is not legal advice. It drafts and "
    "reminds; a person decides whether, what and where to report, and submits it."
)

_PRODUCT_KEY = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


class ReportingConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Product:
    key: str
    name: str


@dataclass(frozen=True)
class ReportingConfig:
    nis2_enabled: bool
    cra_products: tuple[Product, ...]
    destinations: dict[str, str]
    reminder_hours: tuple[float, ...]

    @property
    def cra_enabled(self) -> bool:
        return bool(self.cra_products)

    def enabled(self, regime: str) -> bool:
        return self.cra_enabled if regime == CRA else regime == NIS2 and self.nis2_enabled

    def product(self, key: str | None) -> Product | None:
        return next((p for p in self.cra_products if p.key == key), None)

    @classmethod
    def from_settings(cls, settings: Any | None = None) -> ReportingConfig:
        if settings is None:
            from athena.config import get_settings

            settings = get_settings()
        return cls(
            nis2_enabled=bool(settings.reporting_nis2_enabled),
            cra_products=parse_products(settings.reporting_cra_manufacturer_products),
            destinations={
                CRA: settings.reporting_cra_destination.strip(),
                NIS2: settings.reporting_nis2_destination.strip(),
            },
            reminder_hours=parse_reminder_hours(settings.reporting_reminder_hours),
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "disclaimer": DISCLAIMER,
            "reminder_hours": list(self.reminder_hours),
            "regimes": [
                {
                    "regime": regime,
                    "name": REGIME_NAMES[regime],
                    "enabled": self.enabled(regime),
                    "destination": self.destinations.get(regime, ""),
                    "triggers": [
                        {"trigger": t, "name": TRIGGER_NAMES[t]} for t in TRIGGERS[regime]
                    ],
                    **(
                        {"products": [{"key": p.key, "name": p.name} for p in self.cra_products]}
                        if regime == CRA
                        else {}
                    ),
                }
                for regime in REGIMES
            ],
        }


def parse_products(raw: str) -> tuple[Product, ...]:
    products: list[Product] = []
    for entry in (raw or "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        key, _, name = entry.partition("=")
        key = key.strip()
        if not _PRODUCT_KEY.match(key):
            raise ReportingConfigError(f"invalid CRA product key {key!r}")
        if any(p.key == key for p in products):
            raise ReportingConfigError(f"CRA product {key!r} is listed twice")
        products.append(Product(key=key, name=name.strip() or key))
    return tuple(products)


def parse_reminder_hours(raw: str) -> tuple[float, ...]:
    hours: set[float] = set()
    for entry in (raw or "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            value = float(entry)
        except ValueError as exc:
            raise ReportingConfigError(f"invalid reminder lead {entry!r}") from exc
        if not 0 < value <= 24 * 30:
            raise ReportingConfigError(f"reminder lead {entry!r} is outside 0 to 720 hours")
        hours.add(value)
    return tuple(sorted(hours, reverse=True))


def add_months(moment: datetime, months: int) -> datetime:
    index = moment.month - 1 + months
    year, month = moment.year + index // 12, index % 12 + 1
    day = min(moment.day, calendar.monthrange(year, month)[1])
    return moment.replace(year=year, month=month, day=day)


def deadlines(
    *,
    trigger: str,
    aware_at: datetime,
    corrective_measure_at: datetime | None = None,
    notification_submitted_at: datetime | None = None,
) -> dict[str, datetime | None]:
    notification_due = aware_at + NOTIFICATION_WINDOW
    if trigger == EXPLOITED_VULNERABILITY:
        final = (
            corrective_measure_at + CORRECTIVE_MEASURE_WINDOW
            if corrective_measure_at is not None
            else None
        )
    else:
        final = add_months(notification_submitted_at or notification_due, 1)
    return {
        EARLY_WARNING: aware_at + EARLY_WARNING_WINDOW,
        NOTIFICATION: notification_due,
        FINAL_REPORT: final,
    }


def final_report_basis(trigger: str) -> str:
    if trigger == EXPLOITED_VULNERABILITY:
        return "14 days after a corrective or mitigating measure is available"
    return "one month after the notification is submitted"


def reminder_labels(lead_hours: tuple[float, ...]) -> list[tuple[str, timedelta]]:
    labels = [(f"lead:{h:g}h", timedelta(hours=h)) for h in lead_hours]
    labels.append(("overdue", timedelta(0)))
    return labels


__all__ = [
    "CRA",
    "DISCLAIMER",
    "EARLY_WARNING",
    "EXPLOITED_VULNERABILITY",
    "FINAL_REPORT",
    "NIS2",
    "NOTIFICATION",
    "REGIMES",
    "SEVERE_INCIDENT",
    "SIGNIFICANT_INCIDENT",
    "STAGES",
    "TRIGGERS",
    "Product",
    "ReportingConfig",
    "ReportingConfigError",
    "add_months",
    "deadlines",
    "final_report_basis",
    "parse_products",
    "parse_reminder_hours",
    "reminder_labels",
]
