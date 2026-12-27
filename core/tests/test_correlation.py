from __future__ import annotations

import pytest

from athena.correlation import MATCH_CONFIDENCE, evaluate
from athena.intel.authority import Authority


class FakeRange:
    def __init__(self, *, source, authority, introduced=None, fixed=None,
                 last_affected=None, range_id=1, distro_release=None):
        self.id = range_id
        self.source = source
        self.authority = int(authority)
        self.introduced = introduced
        self.fixed = fixed
        self.last_affected = last_affected
        self.distro_release = distro_release


def test_upstream_range_alone_cannot_condemn_a_distro_package():
    upstream_only = [
        FakeRange(source="osv", authority=Authority.UPSTREAM_ADVISORY,
                  introduced="0", fixed="3.2.0")
    ]
    affected, method, confidence, matched, rationale, conflicts = evaluate(
        ecosystem="deb", package="openssl", version="3.0.13-0ubuntu3.12",
        ranges=upstream_only,
    )

    assert affected is False, "an upstream range must not condemn a distro package"
    assert method == "none"
    assert confidence == 0.0
    assert "backport" in rationale.lower()
    assert conflicts and conflicts[0]["source"] == "osv"
    assert conflicts[0]["says"] == "affected"


def test_distro_tracker_decides_for_a_distro_package():
    ranges = [
        FakeRange(source="osv", authority=Authority.UPSTREAM_ADVISORY,
                  introduced="0", fixed="3.2.0"),
        FakeRange(source="ubuntu", authority=Authority.DISTRO_TRACKER,
                  introduced="0", fixed="3.0.13-0ubuntu3.12", range_id=2),
    ]

    patched = evaluate(ecosystem="deb", package="openssl",
                       version="3.0.13-0ubuntu3.12", ranges=ranges)
    assert patched[0] is False, "the distro says this revision carries the fix"

    vulnerable = evaluate(ecosystem="deb", package="openssl",
                          version="3.0.13-0ubuntu3.11", ranges=ranges)
    assert vulnerable[0] is True, "one revision earlier is genuinely affected"
    assert vulnerable[1] == "distro_advisory"
    assert vulnerable[2] == MATCH_CONFIDENCE["distro_advisory"]
    assert vulnerable[3].source == "ubuntu"


def test_ecosystem_packages_still_use_upstream_advisories():
    ranges = [FakeRange(source="osv", authority=Authority.UPSTREAM_ADVISORY,
                        introduced="2.0.0", fixed="2.31.0")]
    affected, method, confidence, *_ = evaluate(
        ecosystem="pypi", package="requests", version="2.19.1", ranges=ranges
    )
    assert affected is True
    assert method == "purl_exact_range"
    assert confidence == MATCH_CONFIDENCE["purl_exact_range"]


def test_cpe_ranges_carry_lower_confidence_than_ecosystem_advisories():
    cpe = evaluate(
        ecosystem="pypi", package="requests", version="2.19.1",
        ranges=[FakeRange(source="nvd", authority=Authority.NVD_CPE,
                          introduced="0", fixed="2.31.0")],
    )
    assert cpe[0] is True
    assert cpe[1] == "cpe_range"
    assert cpe[2] < MATCH_CONFIDENCE["purl_exact_range"]


def test_heuristic_ecosystems_are_capped():
    ranges = [FakeRange(source="osv", authority=Authority.UPSTREAM_ADVISORY,
                        introduced="0", fixed="2.0")]
    affected, method, confidence, *_ = evaluate(
        ecosystem="maven", package="org.example:thing", version="1.5", ranges=ranges
    )
    assert affected is True
    assert method == "heuristic_range"
    assert confidence == MATCH_CONFIDENCE["heuristic_range"]


def test_an_uncomparable_version_is_uncertain_not_unaffected():
    ranges = [FakeRange(source="osv", authority=Authority.UPSTREAM_ADVISORY,
                        introduced="0", fixed="2.31.0")]
    affected, method, confidence, matched, rationale, _ = evaluate(
        ecosystem="pypi", package="requests", version="not-a-version", ranges=ranges
    )
    assert affected is False
    assert method == "uncomparable"
    assert confidence == MATCH_CONFIDENCE["uncomparable"]
    assert "uncertain" in rationale.lower()


def test_no_ranges_at_all_produces_no_match():
    affected, method, *_ = evaluate(
        ecosystem="pypi", package="requests", version="2.19.1", ranges=[]
    )
    assert affected is False
    assert method == "none"


@pytest.mark.parametrize(
    ("version", "expected"),
    [("2.30.0", True), ("2.31.0", False), ("2.31.1", False), ("1.9.0", False)],
)
def test_fixed_version_boundary(version: str, expected: bool):
    ranges = [FakeRange(source="osv", authority=Authority.UPSTREAM_ADVISORY,
                        introduced="2.0.0", fixed="2.31.0")]
    affected, *_ = evaluate(
        ecosystem="pypi", package="requests", version=version, ranges=ranges
    )
    assert affected is expected


def test_package_name_normalisation_is_applied_in_the_rationale():
    ranges = [FakeRange(source="osv", authority=Authority.UPSTREAM_ADVISORY,
                        introduced="0", fixed="3.0.0")]
    _, _, _, _, rationale, _ = evaluate(
        ecosystem="pypi", package="Flask_SQLAlchemy", version="2.5.1", ranges=ranges
    )
    assert "flask-sqlalchemy" in rationale


def test_a_fix_in_another_release_does_not_clear_this_host():
    ranges = [
        FakeRange(source="ubuntu", authority=Authority.DISTRO_TRACKER,
                  introduced="0", fixed="3.0.2-0ubuntu1.12"),
        FakeRange(source="ubuntu", authority=Authority.DISTRO_TRACKER,
                  introduced="0", fixed="3.0.13-0ubuntu3.12", range_id=2),
    ]
    ranges[0].distro_release = "22.04"
    ranges[1].distro_release = "24.04"

    affected, method, _, matched, *_ = evaluate(
        ecosystem="deb", package="openssl", version="3.0.13-0ubuntu3.11",
        ranges=ranges, distro_release="24.04",
    )
    assert affected is True, "the 24.04 host is behind the 24.04 fix"
    assert matched.distro_release == "24.04", "the wrong release must not be used"


def test_the_matching_release_can_clear_a_host():
    ranges = [
        FakeRange(source="ubuntu", authority=Authority.DISTRO_TRACKER,
                  introduced="0", fixed="3.0.13-0ubuntu3.12"),
    ]
    ranges[0].distro_release = "24.04"
    affected, *_ = evaluate(
        ecosystem="deb", package="openssl", version="3.0.13-0ubuntu3.12",
        ranges=ranges, distro_release="24.04",
    )
    assert affected is False


def test_an_unknown_release_is_a_gap_not_a_guess():
    ranges = [
        FakeRange(source="ubuntu", authority=Authority.DISTRO_TRACKER,
                  introduced="0", fixed="3.0.13-0ubuntu3.12"),
    ]
    ranges[0].distro_release = "24.04"
    affected, method, _, _, _, conflicts = evaluate(
        ecosystem="deb", package="openssl", version="3.0.13-0ubuntu3.11",
        ranges=ranges, distro_release=None,
    )
    assert affected is False
    assert any(c.get("says") == "unknown" for c in conflicts)


def test_only_a_decided_miss_can_close_a_finding():
    from athena.correlation.engine import _undecided

    release_specific = FakeRange(source="ubuntu", authority=Authority.DISTRO_TRACKER,
                                 introduced="0", fixed="3.0.13-0ubuntu3.12")
    release_specific.distro_release = "24.04"
    _, method, _, _, _, conflicts = evaluate(
        ecosystem="deb", package="openssl", version="3.0.13-0ubuntu3.11",
        ranges=[release_specific], distro_release=None,
    )
    assert _undecided(method, conflicts), "unknown release"

    _, method, _, _, _, conflicts = evaluate(
        ecosystem="PyPI", package="x", version="1.0",
        ranges=[FakeRange(source="ghsa", authority=Authority.UPSTREAM_ADVISORY,
                          introduced="0", fixed="not a version")],
    )
    assert _undecided(method, conflicts), "uncomparable bound"

    _, method, _, _, _, conflicts = evaluate(
        ecosystem="PyPI", package="x", version="2.0",
        ranges=[FakeRange(source="ghsa", authority=Authority.UPSTREAM_ADVISORY,
                          introduced="0", fixed="2.0")],
    )
    assert not _undecided(method, conflicts), "fixed is a decided miss"


def test_release_agnostic_ranges_still_apply():
    ranges = [
        FakeRange(source="ubuntu", authority=Authority.DISTRO_TRACKER,
                  introduced="0", fixed="3.0.13-0ubuntu3.12"),
    ]
    ranges[0].distro_release = None
    affected, *_ = evaluate(
        ecosystem="deb", package="openssl", version="3.0.13-0ubuntu3.11",
        ranges=ranges, distro_release=None,
    )
    assert affected is True


def test_content_hash_tolerates_absent_range_bounds():
    from athena.intel.model import NormalisedAdvisory, NormalisedRange, content_hash

    advisory = NormalisedAdvisory(
        id="CVE-2026-0001",
        ranges=[
            NormalisedRange(ecosystem="deb", package="openssl", introduced="0", fixed=None),
            NormalisedRange(ecosystem="deb", package="openssl", introduced="0", fixed="1.2"),
        ],
    )
    assert len(content_hash(advisory)) == 64


def test_content_hash_is_order_independent():
    from athena.intel.model import NormalisedAdvisory, NormalisedRange, content_hash

    a = NormalisedRange(ecosystem="pypi", package="requests", introduced="0", fixed="2.31.0")
    b = NormalisedRange(ecosystem="pypi", package="urllib3", introduced="0", fixed="1.26.5")
    assert content_hash(NormalisedAdvisory(id="X", ranges=[a, b])) == content_hash(
        NormalisedAdvisory(id="X", ranges=[b, a])
    )


def test_content_hash_changes_when_a_range_changes():
    from athena.intel.model import NormalisedAdvisory, NormalisedRange, content_hash

    before = NormalisedAdvisory(
        id="X", ranges=[NormalisedRange(ecosystem="pypi", package="requests", fixed="2.31.0")]
    )
    after = NormalisedAdvisory(
        id="X", ranges=[NormalisedRange(ecosystem="pypi", package="requests", fixed="2.32.0")]
    )
    assert content_hash(before) != content_hash(after)


def test_a_range_with_no_fix_still_matches():
    ranges = [FakeRange(source="ubuntu", authority=Authority.DISTRO_TRACKER,
                        introduced="0", fixed=None)]
    affected, method, *_ = evaluate(
        ecosystem="deb", package="bluez", version="5.72-0ubuntu5.5", ranges=ranges
    )
    assert affected is True
    assert method == "distro_advisory"


def test_the_matched_range_facts_are_copied_onto_the_candidate():
    from athena.correlation.engine import _candidate

    matched = FakeRange(source="ubuntu", authority=Authority.DISTRO_TRACKER,
                        introduced="0", fixed="1.2.3~esm1", range_id=99,
                        distro_release="24.04")
    matched.channel = "esm"

    candidate = _candidate(
        vulnerability_id="CVE-2026-1", asset_id="a", component_id="c",
        method="distro_advisory", confidence=0.95, matched_range=matched,
        revision=1, rationale="…", conflicts=[],
    )
    assert candidate.matched_source == "ubuntu"
    assert candidate.matched_release == "24.04"
    assert candidate.fix_channel == "esm"
    assert candidate.fixed_version == "1.2.3~esm1"


@pytest.mark.parametrize(
    ("ecosystem", "stream", "host_release", "applies"),
    [
        ("rpm", "9", "9.4", True),
        ("rpm", "9", "9", True),
        ("rpm", "9.2", "9.2", True),
        ("rpm", "9.2", "9.4", False),
        ("rpm", "9", "90.1", False),
        ("rpm", "8", "9.4", False),
        ("deb", "12", "12.5", False),
    ],
)
def test_an_rpm_major_release_stream_covers_its_minor_releases(
    ecosystem, stream, host_release, applies
):
    unfixed = FakeRange(source="redhat", authority=Authority.DISTRO_TRACKER, introduced="0")
    unfixed.distro_release = stream
    affected, *_ = evaluate(
        ecosystem=ecosystem, package="openssl", version="1.0-1",
        ranges=[unfixed], distro_release=host_release,
    )
    assert affected is applies


def _rhel_streams():
    mainline = FakeRange(source="redhat", authority=Authority.DISTRO_TRACKER,
                         introduced="0", fixed="2.4.62-1.el9", distro_release="9")
    eus = FakeRange(source="redhat", authority=Authority.DISTRO_TRACKER,
                    introduced="0", fixed="2.4.53-11.el9_2.5", range_id=2,
                    distro_release="9.2")
    mainline.channel, eus.channel = "standard", "eus"
    return [mainline, eus]


@pytest.mark.parametrize(
    ("version", "release", "affected", "matched_release"),
    [
        ("2.4.53-11.el9_2.10", "9.2", False, None),
        ("2.4.53-11.el9_2.4", "9.2", True, "9.2"),
        ("2.4.57-8.el9", "9.2", True, "9"),
        ("2.4.62-1.el9", "9.2", False, None),
        ("2.4.53-11.el9_2.10", "9.4", True, "9"),
        ("2.4.57-8.el9", "9.4", True, "9"),
    ],
)
def test_an_eus_host_is_matched_against_its_stream_and_the_mainline(
    version, release, affected, matched_release
):
    result, method, _, matched, rationale, conflicts = evaluate(
        ecosystem="rpm", package="httpd", version=version,
        ranges=_rhel_streams(), distro_release=release,
    )
    assert result is affected
    assert (matched.distro_release if matched else None) == matched_release
    if version == "2.4.53-11.el9_2.10" and release == "9.2":
        assert "EUS fix 2.4.53-11.el9_2.5" in rationale
        assert any(c["says"] == "affected" and c["fixed"] == "2.4.62-1.el9" for c in conflicts)


def test_an_eus_fix_without_a_minor_dist_tag_never_clears_a_host():
    ranges = _rhel_streams()
    ranges[1].fixed = "2.4.53-11"
    affected, *_ = evaluate(
        ecosystem="rpm", package="httpd", version="2.4.53-12",
        ranges=ranges, distro_release="9.2",
    )
    assert affected is True
