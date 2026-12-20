from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Protocol

DATA = Path(__file__).parent / "attack_data"
TECHNIQUES_PATH = DATA / "techniques.toml"
MAPPING_PATH = DATA / "cwe_techniques.toml"

_CWE = re.compile(r"^CWE-(\d{1,6})$")

NO_MAPPING = "no mapping"


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactics: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"id": self.id, "name": self.name, "tactics": list(self.tactics)}


class AttackCatalogue(Protocol):
    def describe(self) -> dict[str, Any]: ...

    def techniques_for(
        self, *, cwes: list[str], known_exploited: bool, malicious: bool
    ) -> dict[str, Any]: ...


def normalise_cwe(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    word = raw.strip().upper()
    if word.isdigit():
        word = f"CWE-{word}"
    match = _CWE.match(word)
    return f"CWE-{int(match.group(1))}" if match else None


class VendoredAttackCatalogue:
    def __init__(
        self, *, techniques_path: Path = TECHNIQUES_PATH, mapping_path: Path = MAPPING_PATH
    ) -> None:
        catalogue = tomllib.loads(techniques_path.read_text(encoding="utf-8"))
        mapping = tomllib.loads(mapping_path.read_text(encoding="utf-8"))
        self.version = str(catalogue["attack_version"])
        self.copyright = str(catalogue["copyright"])
        self.license = str(catalogue["license"])
        self.mapping_name = str(mapping["mapping"])
        self.mapping_version = int(mapping["version"])
        self.mapping_method = str(mapping["method"])
        self.techniques: dict[str, Technique] = {
            row["id"]: Technique(row["id"], row["name"], tuple(row["tactics"]))
            for row in catalogue["technique"]
        }
        self.by_cwe: dict[str, tuple[str, ...]] = {}
        for row in mapping["weakness"]:
            cwe = normalise_cwe(row["cwe"])
            if cwe is None:
                raise ValueError(f"mapping row has a malformed CWE {row['cwe']!r}")
            missing = [t for t in row["techniques"] if t not in self.techniques]
            if missing:
                raise ValueError(f"{cwe} names techniques not in the catalogue: {missing}")
            self.by_cwe[cwe] = tuple(row["techniques"])

    def describe(self) -> dict[str, Any]:
        return {
            "catalogue": f"MITRE ATT&CK Enterprise v{self.version} (vendored subset)",
            "mapping": f"{self.mapping_name} v{self.mapping_version}",
            "mapping_method": self.mapping_method,
            "attribution": self.copyright,
            "license": self.license,
        }

    def techniques_for(
        self, *, cwes: list[str], known_exploited: bool, malicious: bool
    ) -> dict[str, Any]:
        mapped: dict[str, list[str]] = {}
        unmapped: list[str] = []
        for raw in cwes:
            cwe = normalise_cwe(raw)
            if cwe is None:
                unmapped.append(str(raw)[:40])
                continue
            if cwe in self.by_cwe:
                mapped[cwe] = list(self.by_cwe[cwe])
            else:
                unmapped.append(cwe)
        if malicious:
            mapped.setdefault("malicious package", ["T1195.002"])
        ordered: list[str] = []
        for ids in mapped.values():
            ordered.extend(t for t in ids if t not in ordered)
        return {
            "mapping": "mapped" if ordered else NO_MAPPING,
            "techniques": [self.techniques[t].as_dict() for t in ordered],
            "basis": mapped,
            "unmapped_weaknesses": unmapped,
            "known_exploited": known_exploited,
        }


@lru_cache(maxsize=1)
def _vendored() -> VendoredAttackCatalogue:
    return VendoredAttackCatalogue()


_override: list[AttackCatalogue] = []


def attack_catalogue() -> AttackCatalogue:
    return _override[-1] if _override else _vendored()


def use_attack_catalogue(catalogue: AttackCatalogue | None) -> None:
    _override.clear()
    if catalogue is not None:
        _override.append(catalogue)
