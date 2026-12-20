from __future__ import annotations

import pytest

from athena.versions import compare, in_affected_range
from athena.versions.compare import UncomparableVersions, UnknownEcosystem


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        ("1.0", "1.1"),
        ("1.9", "1.10"),
        ("1.0.dev1", "1.0a1"),
        ("1.0a1", "1.0b1"),
        ("1.0b1", "1.0rc1"),
        ("1.0rc1", "1.0"),
        ("1.0", "1.0.post1"),
        ("1.0.post1", "1.1"),
        ("1.0", "1!0.1"),
        ("2.0", "10.0"),
        ("1.0.dev1", "1.0.dev2"),
    ],
)
def test_pep440_ordering(lower: str, higher: str) -> None:
    assert compare("pypi", lower, higher) == -1, f"{lower} should sort below {higher}"
    assert compare("pypi", higher, lower) == 1


@pytest.mark.parametrize(
    ("a", "b"),
    [("1.0", "1.0.0"), ("1.0", "1.0.0.0"), ("1.0rc1", "1.0.rc1"), ("1.0", "v1.0")],
)
def test_pep440_equivalent_spellings(a: str, b: str) -> None:
    assert compare("pypi", a, b) == 0


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        ("1.0", "1.1"),
        ("1.9", "1.10"),
        ("1.0~rc1", "1.0"),
        ("1.0~beta1", "1.0~rc1"),
        ("1.0", "1.0-1"),
        ("1.0-1", "1.0-2"),
        ("1.0-1", "1:0.9"),
        ("1:1.0", "2:0.1"),
        ("3.0.13-0ubuntu3.11", "3.0.13-0ubuntu3.12"),
        ("1.9.15p5-3ubuntu5", "1.9.15p5-3ubuntu5.24.04.2"),
        ("2.39-0ubuntu8.7", "2.39-0ubuntu8.8"),
        ("1.0a", "1.0+"),
    ],
)
def test_debian_ordering(lower: str, higher: str) -> None:
    assert compare("deb", lower, higher) == -1, f"{lower} should sort below {higher}"
    assert compare("deb", higher, lower) == 1


@pytest.mark.parametrize(("a", "b"), [("1.0", "1.0"), ("0:1.0", "1.0"), ("1.0-0", "1.0-0")])
def test_debian_equality(a: str, b: str) -> None:
    assert compare("deb", a, b) == 0


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        ("1.0.0", "1.0.1"),
        ("1.0.9", "1.0.10"),
        ("1.0.0-alpha", "1.0.0-alpha.1"),
        ("1.0.0-alpha.1", "1.0.0-alpha.beta"),
        ("1.0.0-alpha.beta", "1.0.0-beta"),
        ("1.0.0-beta.2", "1.0.0-beta.11"),
        ("1.0.0-rc.1", "1.0.0"),
        ("1.9.0", "1.10.0"),
    ],
)
def test_semver_ordering(lower: str, higher: str) -> None:
    assert compare("npm", lower, higher) == -1, f"{lower} should sort below {higher}"
    assert compare("npm", higher, lower) == 1


def test_semver_ignores_build_metadata() -> None:
    assert compare("npm", "1.0.0+build.1", "1.0.0+build.2") == 0
    assert compare("npm", "1.0.0", "1.0.0+anything") == 0


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        ("1.0", "1.1"),
        ("1.0-1", "1.0-2"),
        ("1.0~rc1", "1.0"),
        ("1.0", "1.0^post"),
        ("1.0", "2:0.9"),
        ("1.a", "1.1"),
    ],
)
def test_rpm_ordering(lower: str, higher: str) -> None:
    assert compare("rpm", lower, higher) == -1, f"{lower} should sort below {higher}"


def test_fixed_bound_is_exclusive() -> None:
    assert in_affected_range("pypi", "2.30.0", introduced="2.0.0", fixed="2.31.0") is True
    assert in_affected_range("pypi", "2.31.0", introduced="2.0.0", fixed="2.31.0") is False
    assert in_affected_range("pypi", "2.32.0", introduced="2.0.0", fixed="2.31.0") is False


def test_last_affected_bound_is_inclusive() -> None:
    assert in_affected_range("npm", "1.2.3", last_affected="1.2.3") is True
    assert in_affected_range("npm", "1.2.4", last_affected="1.2.3") is False


def test_versions_below_introduced_are_unaffected() -> None:
    assert in_affected_range("pypi", "1.9.0", introduced="2.0.0", fixed="2.5.0") is False


def test_introduced_zero_means_all_earlier_versions() -> None:
    assert in_affected_range("npm", "0.0.1", introduced="0", fixed="1.0.0") is True


def test_a_range_with_no_upper_bound_affects_everything_after_introduced() -> None:
    assert in_affected_range("pypi", "99.0", introduced="1.0") is True


def test_ubuntu_security_update_takes_a_package_out_of_range() -> None:
    assert in_affected_range(
        "deb", "3.0.13-0ubuntu3.11", introduced="0", fixed="3.0.13-0ubuntu3.12"
    ) is True
    assert in_affected_range(
        "deb", "3.0.13-0ubuntu3.12", introduced="0", fixed="3.0.13-0ubuntu3.12"
    ) is False


def test_an_unparseable_version_raises_rather_than_reporting_not_affected() -> None:
    with pytest.raises(UncomparableVersions):
        compare("pypi", "not-a-version", "1.0")


def test_an_unknown_ecosystem_is_an_error_not_a_guess() -> None:
    with pytest.raises(UnknownEcosystem):
        compare("cobol", "1", "2")


def test_generic_comparator_beats_lexical_ordering() -> None:
    assert compare("generic", "1.9", "1.10") == -1


RPMVERCMP_VECTORS = [
    ("1.0", "1.0", 0),
    ("1.0", "2.0", -1),
    ("2.0", "1.0", 1),
    ("2.0.1", "2.0.1", 0),
    ("2.0", "2.0.1", -1),
    ("2.0.1a", "2.0.1a", 0),
    ("2.0.1a", "2.0.1", 1),
    ("5.5p1", "5.5p1", 0),
    ("5.5p1", "5.5p2", -1),
    ("5.5p10", "5.5p10", 0),
    ("5.5p1", "5.5p10", -1),
    ("10xyz", "10.1xyz", -1),
    ("xyz10", "xyz10", 0),
    ("xyz10", "xyz10.1", -1),
    ("xyz.4", "xyz.4", 0),
    ("xyz.4", "8", -1),
    ("xyz.4", "2", -1),
    ("5.5p2", "5.6p1", -1),
    ("5.6p1", "6.5p1", -1),
    ("6.0.rc1", "6.0", 1),
    ("10b2", "10a1", 1),
    ("1.0aa", "1.0aa", 0),
    ("1.0a", "1.0aa", -1),
    ("10.0001", "10.0001", 0),
    ("10.0001", "10.1", 0),
    ("10.0001", "10.0039", -1),
    ("4.999.9", "5.0", -1),
    ("20101121", "20101121", 0),
    ("20101121", "20101122", -1),
    ("2_0", "2_0", 0),
    ("2.0", "2_0", 0),
    ("a", "a", 0),
    ("a+", "a+", 0),
    ("a+", "a_", 0),
    ("+a", "+a", 0),
    ("+a", "_a", 0),
    ("+_", "+_", 0),
    ("_+", "+_", 0),
    ("_+", "_", 0),
    ("+", "_", 0),
    ("1.0~rc1", "1.0~rc1", 0),
    ("1.0~rc1", "1.0", -1),
    ("1.0~rc1", "1.0~rc2", -1),
    ("1.0~rc1~git123", "1.0~rc1~git123", 0),
    ("1.0~rc1~git123", "1.0~rc1", -1),
    ("1.0^", "1.0^", 0),
    ("1.0^", "1.0", 1),
    ("1.0", "1.0^", -1),
    ("1.0^git1", "1.0^git1", 0),
    ("1.0^git1", "1.0", 1),
    ("1.0^git1", "1.0^git2", -1),
    ("1.0^git1", "1.01", -1),
    ("1.0^git1", "1.0.1", -1),
    ("1.0^20160101", "1.0^20160101", 0),
    ("1.0^20160101", "1.0.1", -1),
    ("1.0^20160101^git1", "1.0^20160101^git1", 0),
    ("1.0^20160102", "1.0^20160101^git1", 1),
    ("1.0~rc1^git1", "1.0~rc1^git1", 0),
    ("1.0~rc1^git1", "1.0~rc1", 1),
    ("1.0^git1~pre", "1.0^git1~pre", 0),
    ("1.0^git1", "1.0^git1~pre", 1),
    ("1.0^git1~pre", "1.0", 1),
]


@pytest.mark.parametrize(("a", "b", "expected"), RPMVERCMP_VECTORS)
def test_rpm_matches_rpmvercmp(a: str, b: str, expected: int) -> None:
    assert compare("rpm", a, b) == expected
    assert compare("rpm", b, a) == -expected


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("0:1.0-1", "1.0-1", 0),
        ("1:1.0-1", "2.0-1", 1),
        ("1.0-1", "1.0-2", -1),
        ("1.0-1.el9", "1.0-1.el9_2", -1),
        ("1.0^git1-1", "1.0.1-1", -1),
        ("1.0~rc1-5", "1.0-1", -1),
    ],
)
def test_rpm_epoch_version_release(a: str, b: str, expected: int) -> None:
    assert compare("rpm", a, b) == expected
    assert compare("rpm", b, a) == -expected


DEBIAN_POLICY_TILDE_ORDER = ["1.0~~", "1.0~~a", "1.0~", "1.0", "1.0a"]


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        *zip(DEBIAN_POLICY_TILDE_ORDER, DEBIAN_POLICY_TILDE_ORDER[1:], strict=False),
        ("1.0z", "1.0+"),
        ("1.0z", "1.0."),
        ("9.9", "1:0.1"),
        ("1.0-1", "1.0-1.1"),
        ("1.0-1ubuntu1", "1.0-1+deb12u1"),
        ("1.2-3-4", "1.2-3-5"),
        ("1.2-3-9", "1.2-4-1"),
        ("1:2.3-4-5", "1:2.3-4-6"),
    ],
)
def test_debian_matches_dpkg(lower: str, higher: str) -> None:
    assert compare("deb", lower, higher) == -1, f"{lower} should sort below {higher}"
    assert compare("deb", higher, lower) == 1


@pytest.mark.parametrize(("a", "b"), [("1.01", "1.1"), ("1.0", "1.0-0"), ("1.2-3-4", "0:1.2-3-4")])
def test_debian_equal_under_dpkg(a: str, b: str) -> None:
    assert compare("deb", a, b) == 0


PEP440_SPEC_ORDER = [
    "1.dev0",
    "1.0.dev456",
    "1.0a1",
    "1.0a2.dev456",
    "1.0a12.dev456",
    "1.0a12",
    "1.0b1.dev456",
    "1.0b2",
    "1.0b2.post345.dev456",
    "1.0b2.post345",
    "1.0rc1.dev456",
    "1.0rc1",
    "1.0",
    "1.0+abc.5",
    "1.0+abc.7",
    "1.0+5",
    "1.0.post456.dev34",
    "1.0.post456",
    "1.0.15",
    "1.1.dev1",
]


def test_pep440_spec_order_table_agrees_with_packaging() -> None:
    reference = pytest.importorskip("packaging.version")
    assert sorted(PEP440_SPEC_ORDER, key=reference.Version) == PEP440_SPEC_ORDER


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        (PEP440_SPEC_ORDER[i], PEP440_SPEC_ORDER[j])
        for i in range(len(PEP440_SPEC_ORDER))
        for j in range(i + 1, len(PEP440_SPEC_ORDER))
    ],
)
def test_pep440_matches_spec_order(lower: str, higher: str) -> None:
    assert compare("pypi", lower, higher) == -1, f"{lower} should sort below {higher}"
    assert compare("pypi", higher, lower) == 1


@pytest.mark.parametrize(
    ("a", "b"),
    [("1.0+ABC", "1.0+abc"), ("1!1.0", "1!1.0.0"), ("1.0-1", "1.0.post1")],
)
def test_pep440_equal_under_packaging(a: str, b: str) -> None:
    assert compare("pypi", a, b) == 0


SEMVER_SPEC_ORDER = [
    "1.0.0-alpha",
    "1.0.0-alpha.1",
    "1.0.0-alpha.beta",
    "1.0.0-beta",
    "1.0.0-beta.2",
    "1.0.0-beta.11",
    "1.0.0-rc.1",
    "1.0.0",
    "2.0.0",
    "2.1.0",
    "2.1.1",
]


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        *zip(SEMVER_SPEC_ORDER, SEMVER_SPEC_ORDER[1:], strict=False),
        ("1.0.0-1", "1.0.0-alpha"),
        ("1.0.0-2", "1.0.0-10"),
    ],
)
def test_semver_matches_spec_precedence(lower: str, higher: str) -> None:
    assert compare("npm", lower, higher) == -1, f"{lower} should sort below {higher}"
    assert compare("npm", higher, lower) == 1


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        ("1.9", "1.10"),
        ("1.0", "1.0.1"),
        ("1.0-alpha1", "1.0-beta1"),
        ("1.0", "1.0-sp1"),
        ("1.0-alpha-1", "1.0"),
        ("1.0-SNAPSHOT", "1.0"),
        ("1.0-RC1", "1.0"),
        ("1.0-beta1", "1.0-RC1"),
        ("2.0-rc1", "2.0"),
        ("1", "1.1"),
        ("1-snapshot", "1"),
        ("1", "1-sp"),
        ("1-foo2", "1-foo10"),
        ("1-foo", "1-1"),
        ("1-1", "1.1"),
        ("1-ga", "1-sp"),
        ("1-ga.1", "1-sp.1"),
        ("1-sp-1", "1-ga-1"),
        ("1.K", "1.7"),
        ("5.aardvark", "5.zebra"),
        ("1.b", "1.α"),
        ("1-alpha", "1-a1"),
        ("1-a1", "1-beta"),
        ("1-beta", "1-b1"),
        ("1-b1", "1-milestone"),
        ("1-milestone", "1-m1"),
        ("1-m1", "1-rc"),
        ("1-rc", "1-snapshot"),
        ("1-sp", "1-foo"),
        ("1-foo", "1-zebra"),
        ("1.0-alpha", "1.0-alpha-1"),
        ("1", "1.sp"),
        ("1", "1.foo"),
        ("1.alpha", "1"),
        ("1.snapshot", "1"),
    ],
)
def test_maven_matches_the_version_order_specification(lower: str, higher: str) -> None:
    assert compare("maven", lower, higher) == -1, f"{lower} should sort below {higher}"
    assert compare("maven", higher, lower) == 1


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("1.0", "1.0.0"),
        ("1.ga", "1"),
        ("1-ga", "1"),
        ("1-0", "1"),
        ("1_0", "1"),
        ("1.0", "1"),
        ("1.final", "1"),
        ("1.release", "1"),
        ("1.", "1"),
        ("1-", "1"),
        ("1_", "1"),
        ("1.0.0-foo.0.0", "1-foo"),
        ("1.0.0-0.0.0", "1"),
        ("1-a1", "1-alpha-1"),
        ("1.0-alpha1", "1.0-ALPHA1"),
        ("3.2-ALPHA1", "3.2-alpha1"),
        ("1-rc1", "1-cr1"),
        ("1-1.foo-bar1baz-.1", "1-1.foo-bar-1-baz-0.1"),
    ],
)
def test_maven_equal_under_the_version_order_specification(a: str, b: str) -> None:
    assert compare("maven", a, b) == 0


def test_maven_range_includes_a_release_candidate_of_the_fixed_version() -> None:
    assert in_affected_range("maven", "2.0-rc1", introduced="1.0", fixed="2.0")
    assert not in_affected_range("maven", "2.0", introduced="1.0", fixed="2.0")
    assert not in_affected_range("maven", "2.17.1", introduced="2.0-beta9", fixed="2.15.0")
    assert in_affected_range("maven", "2.15.0-rc1", introduced="2.0-beta9", fixed="2.15.0")


def test_maven_a_hyphen_sublist_ranks_below_any_dotted_number_at_its_position() -> None:
    assert compare("maven", "1-sp", "1.0.1") == -1
    assert compare("maven", "1.0.1", "1-sp") == 1
    assert compare("maven", "1-1", "1.0.1") == -1
    assert compare("maven", "1-0.1", "1.0.1") == -1
    assert compare("maven", "1-ga.1", "1.0.1") == -1
    assert compare("maven", "1-sp", "1.1") == -1


def test_maven_keeps_a_zero_inside_a_sublist_before_its_qualifier() -> None:
    assert compare("maven", "1-alpha", "1-0.alpha") == -1
    assert compare("maven", "1-0.alpha", "1-alpha") == 1
    assert compare("maven", "1-0.alpha", "1-0.beta") == -1


def test_maven_a_dotted_qualifier_nests_like_the_same_qualifier_after_a_hyphen() -> None:
    assert compare("maven", "1.foo", "1-foo") == 0
    assert compare("maven", "1.sp", "1-sp") == 0
    assert compare("maven", "1.0.alpha", "1-alpha") == 0


def test_maven_dotted_and_hyphenated_qualifiers_do_not_form_a_cycle() -> None:
    assert compare("maven", "1-alpha", "1") == -1
    assert compare("maven", "1", "1.sp") == -1
    assert compare("maven", "1-alpha", "1.sp") == -1
    assert compare("maven", "1.sp", "1-alpha") == 1


def test_maven_a_dotted_qualifier_before_more_tokens_stays_at_its_level() -> None:
    assert compare("maven", "1.alpha.1", "1-alpha") == -1
    assert compare("maven", "1-alpha", "1.alpha.1") == 1
    assert in_affected_range("maven", "1.alpha.1", introduced="0", fixed="1-alpha")
    assert not in_affected_range("maven", "1-alpha", introduced="0", fixed="1-alpha")


def test_maven_range_with_a_dotted_qualifier_as_the_fixed_boundary() -> None:
    assert in_affected_range("maven", "1-alpha", introduced="0", fixed="1.sp")
    assert in_affected_range("maven", "1", introduced="0", fixed="1.sp")
    assert not in_affected_range("maven", "1.sp", introduced="0", fixed="1.sp")


def test_maven_a_terminal_release_alias_is_dropped_not_nested() -> None:
    assert compare("maven", "1.2.Final", "1.2") == 0
    assert compare("maven", "1.2.Final", "1.2.sp.1") == -1
    assert in_affected_range("maven", "1.2.Final", introduced="0", fixed="1.2.sp.1")
    assert not in_affected_range("maven", "1.2.sp.1", introduced="0", fixed="1.2.sp.1")


def test_maven_compares_every_item_of_a_sublist_against_a_missing_side() -> None:
    assert compare("maven", "1", "1-0.1") == -1
    assert compare("maven", "1-0.1", "1") == 1
    assert compare("maven", "1", "1-0.0") == 0
    assert in_affected_range("maven", "1", introduced="0", fixed="1-0.1")
    assert not in_affected_range("maven", "1-0.1", introduced="0", fixed="1-0.1")


def test_maven_range_with_a_zero_qualified_sublist_as_the_fixed_boundary() -> None:
    assert in_affected_range("maven", "1-alpha", introduced="0", fixed="1-0.alpha")
    assert not in_affected_range("maven", "1-0.alpha", introduced="0", fixed="1-0.alpha")


def test_maven_range_with_a_hyphen_sublist_installed_and_a_dotted_fixed_boundary() -> None:
    for installed in ("1-sp", "1-1", "1-0.1"):
        assert in_affected_range("maven", installed, introduced="0", fixed="1.0.1"), installed
    assert not in_affected_range("maven", "1.0.1", introduced="0", fixed="1.0.1")


def test_maven_order_is_antisymmetric_across_mixed_separators_and_qualifiers() -> None:
    import itertools

    parts = ["1", "1.0", "1-0", "1.0.alpha", "1-ga.1", "1-0.1", "1.0.1", "1-sp", "1-1"]
    parts += ["1.alpha", "1-rc1", "1_0.sp", "1.0-0.beta", "1-1.foo-bar1baz-.1"]
    for a, b in itertools.product(parts, repeat=2):
        assert compare("maven", a, b) == -compare("maven", b, a)


def test_maven_rejects_an_empty_version() -> None:
    with pytest.raises(UncomparableVersions):
        compare("maven", "", "1.0")


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        ("1.2.3", "1.2.10"),
        ("1.0-r0", "1.0-r1"),
        ("1.0-r9", "1.0.1-r0"),
        ("1.0_beta1", "1.0_rc1"),
        ("1.0", "1.0_p1"),
        ("1.0_alpha1", "1.0"),
        ("1.0_rc1", "1.0"),
        ("1.0_alpha", "1.0_beta"),
        ("1.0_beta", "1.0_pre"),
        ("1.0_pre", "1.0_rc"),
        ("1.0_rc", "1.0"),
        ("1.0", "1.0_cvs"),
        ("1.0_cvs", "1.0_svn"),
        ("1.0_svn", "1.0_git"),
        ("1.0_git", "1.0_hg"),
        ("1.0_hg", "1.0_p"),
        ("1.0_rc1", "1.0_rc2"),
        ("1.0_rc", "1.0_rc1"),
        ("1.0", "1.0a"),
        ("1.0a", "1.0b"),
        ("1.0b", "1.0.1"),
        ("1.0_p1", "1.0_p1-r1"),
        ("1.0-r5", "1.0_p1"),
        ("1.0", "1.0-r0"),
        ("1.0_rc1-r9", "1.0-r0"),
        ("1.01", "1.1"),
        ("1.0~abc", "1.0~abd"),
        ("1.0", "1.0.0"),
    ],
)
def test_apk_matches_apk_tools(lower: str, higher: str) -> None:
    assert compare("apk", lower, higher) == -1, f"{lower} should sort below {higher}"
    assert compare("apk", higher, lower) == 1


@pytest.mark.parametrize(
    ("a", "b"),
    [("1.10", "1.10"), ("1.0-r1", "1.0-r01"), ("1.0_rc1", "1.0_rc01")],
)
def test_apk_equal_under_apk_tools(a: str, b: str) -> None:
    assert compare("apk", a, b) == 0


@pytest.mark.parametrize("bad", ["", "1.0_foo1", "1.0-1", "1.0A", "1.0-r1_p1", "v1.0", "1.0_"])
def test_apk_rejects_versions_apk_tools_does_not_parse(bad: str) -> None:
    with pytest.raises(UncomparableVersions):
        compare("apk", bad, "1.0")


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("1.0~~", "1.0~", -1),
        ("1.0~^", "1.0~", 1),
        ("1.0~", "1.0^", -1),
        ("1.0^~", "1.0^", -1),
        ("1.0^20230101-1.el9", "1.0.1-1.el9", -1),
        ("1.0-1.el9", "1.0^git1-1.el9", -1),
        ("1.0~rc1-1.el9", "1.0-1.el9", -1),
        ("1.0-1~beta", "1.0-1", -1),
        ("1.0-1", "1.0-1^post", -1),
        ("1.0-1.el8_6.2", "1.0-1.el8_6.10", -1),
        ("2.4.53-11.el9_2.4", "0:2.4.53-11.el9_2.5", -1),
        (
            "2.4.37-47.module+el8.6.0+12345+abcdef",
            "2.4.37-47.module+el8.6.0+12346+abcdef",
            -1,
        ),
        ("1:1.8.0.41.b04-1.el8", "1:1.8.0.402.b06-2.el8", -1),
        ("1.8.0.402.b06-2.el8", "1:1.8.0.41.b04-1.el8", -1),
    ],
)
def test_rpm_caret_tilde_and_release_vectors(a: str, b: str, expected: int) -> None:
    assert compare("rpm", a, b) == expected
    assert compare("rpm", b, a) == -expected


JAVA_UPDATE_NUMBERS = [
    ("1.8.0_41", "1.8.0_402"),
    ("1.8.0_41-b04", "1.8.0_402-b06"),
    ("1.8.0_402", "1.8.1"),
    ("11.0.2", "11.0.10"),
]


@pytest.mark.parametrize("ecosystem", ["generic", "maven"])
@pytest.mark.parametrize(("lower", "higher"), JAVA_UPDATE_NUMBERS)
def test_java_update_numbers_compare_as_numbers(ecosystem: str, lower: str, higher: str) -> None:
    assert compare(ecosystem, lower, higher) == -1, f"{lower} should sort below {higher}"
    assert compare(ecosystem, higher, lower) == 1


@pytest.mark.parametrize(("lower", "higher"), [("8u41", "8u402"), ("8u9", "8u10"), ("21", "21u1")])
def test_generic_compares_digit_runs_inside_a_token_as_numbers(lower: str, higher: str) -> None:
    assert compare("generic", lower, higher) == -1, f"{lower} should sort below {higher}"
    assert compare("generic", higher, lower) == 1


def test_a_java_update_range_fixed_in_a_later_update():
    assert in_affected_range("generic", "1.8.0_41", introduced="0", fixed="1.8.0_402")
    assert not in_affected_range("generic", "1.8.0_402", introduced="0", fixed="1.8.0_402")
    assert in_affected_range("maven", "1.8.0_41", introduced="0", fixed="1.8.0_402")


MAVEN_QUALIFIER_ORDER = [
    "1-alpha2snapshot", "1-alpha2", "1-alpha-123", "1-beta-2", "1-beta123", "1-m2", "1-m11",
    "1-rc", "1-cr2", "1-rc123", "1-SNAPSHOT", "1", "1-sp", "1-sp2", "1-sp123", "1-abc",
    "1-def", "1-pom-1", "1-1-snapshot", "1-1", "1-2", "1-123",
]
MAVEN_NUMBER_ORDER = [
    "2.0", "2.0.a", "2-1", "2.0.2", "2.0.123", "2.1.0", "2.1-a", "2.1b", "2.1-c", "2.1-1",
    "2.1.0.1", "2.2", "2.123", "11.a2", "11.a11", "11.b2", "11.b11", "11.m2", "11.m11", "11",
    "11.a", "11b", "11c", "11m",
]


@pytest.mark.parametrize("order", [MAVEN_QUALIFIER_ORDER, MAVEN_NUMBER_ORDER])
def test_maven_matches_comparable_version_test_orderings(order: list[str]) -> None:
    for i, lower in enumerate(order):
        for higher in order[i + 1 :]:
            assert compare("maven", lower, higher) == -1, f"{lower} should sort below {higher}"
            assert compare("maven", higher, lower) == 1


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        ("0.1.0_alpha", "0.1.3_alpha"),
        ("0.1.0_alpha", "0.1.0_alpha2"),
        ("1.0_alpha9", "1.0_alpha10"),
        ("1.0.4-r3", "2.2.39-r1"),
        ("1.0_p1-r1", "1.0_p1-r2"),
        ("1.2.3", "1.2.3_git20230101"),
        ("1.2.3_git20230101", "1.2.3_git20230102"),
        ("1.2.3_rc1-r5", "1.2.3-r0"),
        ("3.0.13-r0", "3.0.13-r1"),
        ("3.3.2-r0", "3.3.2_p1-r0"),
    ],
)
def test_apk_more_vectors(lower: str, higher: str) -> None:
    assert compare("apk", lower, higher) == -1, f"{lower} should sort below {higher}"
    assert compare("apk", higher, lower) == 1
