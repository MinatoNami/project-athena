from __future__ import annotations

import tomllib

import pytest

from athena.intel.attack import (
    MAPPING_PATH,
    NO_MAPPING,
    TECHNIQUES_PATH,
    VendoredAttackCatalogue,
    attack_catalogue,
    normalise_cwe,
    use_attack_catalogue,
)


@pytest.fixture
def catalogue() -> VendoredAttackCatalogue:
    return VendoredAttackCatalogue()


def test_the_vendored_catalogue_is_pinned_and_attributed():
    data = tomllib.loads(TECHNIQUES_PATH.read_text())
    assert data["attack_version"] == "20.1"
    assert data["copyright"].startswith("© 2026 The MITRE Corporation.")
    assert "reproduced and distributed with the permission" in data["copyright"]
    assert data["license"].startswith("https://attack.mitre.org/")
    notice = (TECHNIQUES_PATH.parent / "NOTICE.md").read_text()
    assert data["copyright"].split(". ")[0] in notice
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
