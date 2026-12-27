from __future__ import annotations

import hashlib
import json
import tomllib
from importlib import resources

import pytest

from athena.intel import attack, d3fend
from athena.intel.attack import (
    MAPPING_PATH,
    NO_MAPPING,
    NOTICE_PATH,
    VendoredAttackCatalogue,
    attack_catalogue,
    normalise_cwe,
    use_attack_catalogue,
)
from athena.intel.pinned import PinnedDataError, PinnedFile, load_pinned

PHASE5_TECHNIQUES = [
    "T1059",
    "T1059.001",
    "T1059.004",
    "T1105",
    "T1071",
    "T1567",
    "T1041",
    "T1486",
    "T1490",
    "T1562",
    "T1562.001",
    "T1562.012",
    "T1078",
    "T1098",
    "T1195.002",
    "T1552",
    "T1027",
    "T1053",
    "T1543",
    "T1003",
    "T1021",
    "T1219",
    "T1048",
]


def _raw(pin: PinnedFile) -> bytes:
    return resources.files("athena.intel").joinpath("data", pin.name).read_bytes()


@pytest.mark.parametrize("pin", [attack.PIN, d3fend.PIN])
def test_each_data_file_matches_its_pin_and_says_it_is_curated(pin):
    raw = _raw(pin)
    assert hashlib.sha256(raw).hexdigest() == pin.sha256
    body = load_pinned(pin)
    assert body["version"] == pin.version
    assert body["source_url"] == pin.source_url
    assert body["curated"] is True
    assert "full refresh" in body["note"]


@pytest.mark.parametrize("pin", [attack.PIN, d3fend.PIN])
def test_a_tampered_data_file_is_refused(pin):
    body = json.loads(_raw(pin))
    body["note"] += " tampered"
    with pytest.raises(PinnedDataError, match="sha256"):
        load_pinned(pin, json.dumps(body).encode())


def test_a_file_whose_version_differs_from_the_pin_is_refused():
    raw = json.dumps({"version": "19", "source_url": attack.PIN.source_url}).encode()
    pin = PinnedFile("x.json", "20", attack.PIN.source_url, hashlib.sha256(raw).hexdigest())
    with pytest.raises(PinnedDataError, match="version"):
        load_pinned(pin, raw)


def test_a_file_whose_source_differs_from_the_pin_is_refused():
    raw = json.dumps({"version": "20", "source_url": "https://elsewhere.test/"}).encode()
    pin = PinnedFile("x.json", "20", attack.PIN.source_url, hashlib.sha256(raw).hexdigest())
    with pytest.raises(PinnedDataError, match="source"):
        load_pinned(pin, raw)


@pytest.mark.parametrize("technique_id", PHASE5_TECHNIQUES)
def test_every_technique_phase5_uses_is_in_the_catalogue(technique_id):
    found = attack.technique(technique_id)
    assert found is not None and found.usable and found.tactics


def test_lookup_normalises_case_and_whitespace_and_knows_parents():
    found = attack.technique(" t1059.004 ")
    assert found.id == "T1059.004"
    assert found.name == "Unix Shell"
    assert found.parent == "T1059"
    assert found.tactics == ("execution",)
    assert attack.technique("T1059").parent is None
    assert attack.technique("not-an-id") is None
    assert attack.technique("T9999") is None


def test_validate_separates_unknown_and_retired_ids():
    result = attack.validate(["T1059.001", "T1086", "T1064", "T9999", "bogus", "t1059.001"])
    assert result.valid == ("T1059.001",)
    assert result.retired == ("T1086", "T1064")
    assert result.unknown == ("T9999", "bogus")
    assert not result.ok
    assert attack.validate(["T1486", "T1490"]).ok


def test_a_revoked_technique_names_its_replacement_and_that_replacement_exists():
    for technique in attack.catalogue().values():
        if technique.revoked:
            assert attack.technique(technique.revoked_by).usable


def test_every_subtechnique_has_its_parent():
    for technique in attack.catalogue().values():
        if technique.parent:
            assert technique.parent in attack.catalogue()


def test_ids_are_found_in_tags_and_labels():
    tags = ['misp-galaxy:mitre-attack-pattern="Unix Shell - T1059.004"', "tlp:green", "t1105"]
    assert attack.ids_in(tags) == ["T1059.004", "T1105"]


def test_countermeasures_cover_a_technique_and_inherit_from_its_parent():
    direct = {c.id for c in d3fend.countermeasures("T1486")}
    assert {"D3-FAPA", "D3-PT"} <= direct
    unix = {c.id for c in d3fend.countermeasures("T1059.004")}
    parent = {c.id for c in d3fend.countermeasures("T1059")}
    assert parent <= unix
    assert "D3-SEA" in unix
    assert d3fend.countermeasures("T9999") == []


def test_every_mapped_technique_is_in_the_attack_catalogue():
    for countermeasure in d3fend.mapping():
        assert countermeasure.id.startswith("D3-")
        for technique_id in countermeasure.counters:
            assert attack.technique(technique_id) is not None, (countermeasure.id, technique_id)


@pytest.mark.parametrize("technique_id", PHASE5_TECHNIQUES)
def test_every_phase5_technique_has_a_countermeasure(technique_id):
    assert d3fend.countermeasures(technique_id)


def test_the_closeout_adapter_lookups():
    found = attack.technique("T1486")
    assert (found.name, found.tactics) == ("Data Encrypted for Impact", ("impact",))
    pairs = attack.countermeasures_for("T1486")
    assert {"id": "D3-FAPA", "name": "File Access Pattern Analysis"} in pairs
    assert all(set(p) == {"id", "name"} for p in pairs)
    assert attack.countermeasures_for("T9999") == []


@pytest.fixture
def catalogue() -> VendoredAttackCatalogue:
    return VendoredAttackCatalogue()


def test_the_cwe_catalogue_reads_the_pinned_attack_data_and_is_attributed(catalogue):
    assert catalogue.version == attack.PIN.version
    assert set(catalogue.techniques) <= set(attack.catalogue())
    described = catalogue.describe()
    assert described["catalogue"].startswith(f"MITRE ATT&CK Enterprise v{attack.PIN.version}")
    assert described["attribution"].startswith("© 2026 The MITRE Corporation.")
    assert "reproduced and distributed with the permission" in described["attribution"]
    assert described["license"].startswith("https://attack.mitre.org/")
    notice = NOTICE_PATH.read_text()
    assert described["attribution"].split(". ")[0] in notice
    assert "royalty-free license" in notice


def test_the_mapping_says_it_is_hand_curated_and_not_mitre_data():
    data = tomllib.loads(MAPPING_PATH.read_text())
    assert "Hand-curated" in data["method"]
    assert "not a MITRE" in data["method"]


def test_every_mapped_technique_is_in_the_catalogue(catalogue):
    for cwe, techniques in catalogue.by_cwe.items():
        assert techniques, cwe
        assert all(t in catalogue.techniques for t in techniques), cwe


def test_a_mapping_row_naming_an_unknown_technique_is_refused(tmp_path):
    bad = tmp_path / "map.toml"
    bad.write_text(
        'mapping = "x"\nversion = 1\nmethod = "m"\n'
        '[[weakness]]\ncwe = "CWE-78"\nname = "n"\ntechniques = ["T9999"]\n'
    )
    with pytest.raises(ValueError, match="not in the catalogue"):
        VendoredAttackCatalogue(mapping_path=bad)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("CWE-78", "CWE-78"),
        ("cwe-078", "CWE-78"),
        ("78", "CWE-78"),
        (" CWE-22 ", "CWE-22"),
        ("NVD-CWE-noinfo", None),
        ("NVD-CWE-Other", None),
        ("", None),
        (None, None),
        (78, None),
    ],
)
def test_cwe_identifiers_are_normalised(raw, expected):
    assert normalise_cwe(raw) == expected


def test_a_mapped_weakness_returns_its_techniques(catalogue):
    answer = catalogue.techniques_for(cwes=["CWE-78"], known_exploited=True, malicious=False)
    assert answer["mapping"] == "mapped"
    assert [t["id"] for t in answer["techniques"]] == ["T1190", "T1059"]
    assert answer["techniques"][0]["name"] == "Exploit Public-Facing Application"
    assert answer["known_exploited"] is True
    assert answer["basis"] == {"CWE-78": ["T1190", "T1059"]}


def test_techniques_from_several_weaknesses_are_merged_without_repeats(catalogue):
    answer = catalogue.techniques_for(
        cwes=["CWE-89", "CWE-78"], known_exploited=False, malicious=False
    )
    assert [t["id"] for t in answer["techniques"]] == ["T1190", "T1059"]


@pytest.mark.parametrize("cwes", [[], ["CWE-1321"], ["NVD-CWE-noinfo"]])
def test_an_unmapped_weakness_says_no_mapping_and_never_guesses(catalogue, cwes):
    for kev in (False, True):
        answer = catalogue.techniques_for(cwes=cwes, known_exploited=kev, malicious=False)
        assert answer["mapping"] == NO_MAPPING
        assert answer["techniques"] == []
        assert answer["unmapped_weaknesses"] == [c for c in cwes]


def test_a_malicious_package_maps_to_supply_chain_compromise(catalogue):
    answer = catalogue.techniques_for(cwes=[], known_exploited=False, malicious=True)
    assert [t["id"] for t in answer["techniques"]] == ["T1195.002"]


def test_the_catalogue_can_be_replaced_by_a_fuller_source():
    class Full:
        def describe(self):
            return {"catalogue": "full"}

        def techniques_for(self, *, cwes, known_exploited, malicious):
            return {"mapping": "mapped", "techniques": [{"id": "T0000"}]}

    try:
        use_attack_catalogue(Full())
        assert attack_catalogue().describe() == {"catalogue": "full"}
    finally:
        use_attack_catalogue(None)
    assert isinstance(attack_catalogue(), VendoredAttackCatalogue)
