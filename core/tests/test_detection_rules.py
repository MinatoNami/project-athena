from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from sigma.policy.regex_engine import RE2RegexEngine

from athena.detection.engine import CompiledRule, match_events
from athena.detection.pipeline import (
    MAX_FLAT_KEYS,
    category_of,
    flatten,
    ocsf_pipeline,
    product_of,
    to_sigma_event,
)
from athena.detection.rules import RuleError, bundle_hash, bundled_rules, parse_rule
from athena.intel import attack
from tests.detection_fixtures import CASES, documents, tetragon_exec

NOW = datetime(2026, 12, 20, 10, 13, tzinfo=UTC)


def compiled(rules=None):
    return [
        CompiledRule(id=r.id, content_hash=r.content_hash, yaml=r.yaml)
        for r in (rules if rules is not None else bundled_rules())
    ]


def hits_for(fmt, record, rules=None):
    mapped = [to_sigma_event(doc, NOW) for doc in documents(fmt, [record])]
    outcome = match_events(compiled(rules), mapped)
    assert outcome.complete
    return {str(h.rule_id) for h in outcome.hits}


def test_bundled_rules_parse_with_catalogue_attack_ids():
    rules = bundled_rules()
    assert len(rules) == len(CASES)
    for rule in rules:
        assert attack.validate(rule.attack_ids).ok
        assert rule.initial_status == "enabled"
    assert {str(r.id) for r in rules} == set(CASES)


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_each_rule_hits_and_ignores_its_near_miss(rule_id):
    (hit_fmt, hit), (miss_fmt, miss) = CASES[rule_id]
    assert rule_id in hits_for(hit_fmt, hit)
    assert rule_id not in hits_for(miss_fmt, miss)


def test_near_misses_raise_nothing_at_all():
    for _, (miss_fmt, miss) in CASES.values():
        assert hits_for(miss_fmt, miss) == set()


def test_pipeline_uses_re2_through_the_safe_policy():
    assert isinstance(ocsf_pipeline().policy.regex_engine, RE2RegexEngine)


def test_regex_rules_match_through_re2():
    body = """
title: regex rule
id: 11111111-2222-4333-8444-555555555555
tags: [attack.t1490]
logsource: {category: process_creation}
detection:
  sel:
    CommandLine|re: 'shadow(s|copy)'
  condition: sel
level: low
"""
    rule = parse_rule(body, "inline.yml")
    assert str(rule.id) in hits_for("tetragon", tetragon_exec("/usr/bin/x", "shadows"), [rule])
    assert hits_for("tetragon", tetragon_exec("/usr/bin/x", "shade"), [rule]) == set()


def test_categories_follow_ocsf_classes():
    assert category_of(1007, 1) == "process_creation"
    assert category_of(1007, 2) is None
    assert category_of(5015, 0) == "process_creation"
    assert category_of(4001, 1) == "network_connection"
    assert category_of(4003, 1) == "dns_query"
    assert category_of(4002, 1) == "proxy"
    assert category_of(1001, 3) == "file_event"
    assert category_of(1001, 2) == "file_access"
    assert category_of(5040, 1) is None


def test_product_from_os_or_sensor():
    assert product_of({"device": {"os": {"type": "Windows"}}}) == "windows"
    assert product_of({"metadata": {"product": {"name": "Tetragon"}}}) == "linux"
    assert product_of({"metadata": {"product": {"name": "Zeek"}}}) is None


def test_flatten_keeps_lists_and_caps_keys():
    flat = flatten({"a": {"b": 1, "c": [{"d": "x"}, {"d": "y"}]}, "e": None})
    assert flat == {"a.b": 1, "a.c.d": ["x", "y"]}
    big = flatten({f"k{i}": i for i in range(MAX_FLAT_KEYS + 50)})
    assert len(big) == MAX_FLAT_KEYS


def test_unmapped_events_are_counted_not_matched():
    outcome = match_events(compiled(), [None, None])
    assert outcome.events_unmapped == 2 and outcome.hits == []


def test_bundle_hash_changes_with_content():
    rules = bundled_rules()
    assert bundle_hash(rules) == bundle_hash(tuple(reversed(rules)))
    assert bundle_hash(rules) != bundle_hash(rules[1:])


BASE = """
title: t
id: {id}
tags: [{tag}]
logsource: {{category: {category}}}
detection:
  sel:
    CommandLine|contains: x
  condition: sel
level: low
"""


@pytest.mark.parametrize(
    ("tag", "category", "message"),
    [
        ("attack.t9999", "process_creation", "not in the catalogue"),
        ("attack.execution", "process_creation", "at least one ATT&CK"),
        ("attack.t1490", "registry_event", "log source category"),
    ],
)
def test_bad_rules_are_refused(tag, category, message):
    with pytest.raises(RuleError, match=message):
        parse_rule(BASE.format(id=uuid.uuid4(), tag=tag, category=category), "bad.yml")


def test_rule_without_id_or_unparseable_is_refused():
    with pytest.raises(RuleError):
        parse_rule(
            BASE.replace("id: {id}\n", "").format(tag="attack.t1490", category="process_creation"),
            "x.yml",
        )
    with pytest.raises(RuleError):
        parse_rule("title: [unclosed", "x.yml")


def test_a_stored_rule_that_no_longer_parses_is_a_compile_error():
    bad = CompiledRule(id=uuid.uuid4(), content_hash="x", yaml="title: [broken")
    outcome = match_events(
        [bad],
        [
            to_sigma_event(
                documents("tetragon", [tetragon_exec("/usr/bin/vssadmin", "delete shadows")])[0],
                NOW,
            )
        ],
    )
    assert not outcome.complete and str(bad.id) in outcome.compile_errors
