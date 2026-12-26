from __future__ import annotations

import re
import tomllib

import pytest

from athena.scanners import secrets

RULES_DIR = secrets.RULES_FILE.parent
ALNUM = "Zq7Xw2Lp9Vt4Rb6Ny3Mk8Hd5Jc1Fg0Ts"


def _fill(length: int, alphabet: str = ALNUM) -> str:
    return (alphabet * (length // len(alphabet) + 1))[:length]


def _rules() -> dict[str, dict]:
    config = tomllib.loads(secrets.RULES_FILE.read_text(encoding="utf-8"))
    return {rule["id"]: rule for rule in config["rules"]}


def test_the_vendored_rules_parse_as_toml_and_extend_the_gitleaks_defaults():
    config = tomllib.loads(secrets.RULES_FILE.read_text(encoding="utf-8"))
    assert config["extend"] == {"useDefault": True}
    ids = [rule["id"] for rule in config["rules"]]
    assert len(ids) == len(set(ids)) >= 40


def test_every_rule_is_plain_gitleaks_data_with_no_validation_hook():
    allowed = {"id", "description", "regex", "secretGroup", "entropy", "keywords", "tags"}
    for rule in _rules().values():
        assert set(rule) <= allowed, rule["id"]
        assert rule["secretGroup"] == 1
        assert rule["keywords"] and all(k == k.lower() for k in rule["keywords"])
        assert {"ai-provider", "betterleaks"} <= set(rule["tags"])
        assert re.compile(rule["regex"]).groups >= 1


def _openai() -> str:
    return f"sk-proj-{_fill(74)}T3BlbkFJ{_fill(74)}"


SAMPLES = {
    "anthropic-api-key": lambda: f"sk-ant-api03-{_fill(93)}AA",
    "anthropic-admin-api-key": lambda: f"sk-ant-admin01-{_fill(93)}AA",
    "openai-api-key": _openai,
    "groq-api-key": lambda: f"gsk_{_fill(52)}",
    "huggingface-access-token": lambda: f"hf_{_fill(34, 'qwertyuiopasdfghjklzxcvbnm')}",
    "xai-api-key": lambda: f"xai-{_fill(80)}",
    "togetherai-api-key": lambda: f"tgp_v1_{_fill(43)}",
    "openrouter-api-key": lambda: f"sk-or-v1-{_fill(64, '0123456789abcdef')}",
    "langchain-langsmith-personal-access-token": lambda: (
        f"lsv2_pt_{_fill(32, '0123456789abcdef')}_{_fill(10, 'fedcba9876543210')}"
    ),
    "gcp-gemini-api": lambda: f"AQ.Ab8RN6{_fill(44)}",
}


@pytest.mark.parametrize("rule_id", sorted(SAMPLES))
def test_a_synthetic_ai_provider_key_matches_its_rule(rule_id):
    rule = _rules()[rule_id]
    key = SAMPLES[rule_id]()
    line = f'PROVIDER_KEY = "{key}"\n'
    match = re.search(rule["regex"], line)
    assert match and match.group(rule["secretGroup"]) == key
    assert any(keyword in line.lower() for keyword in rule["keywords"])


def test_a_truncated_key_does_not_match():
    rule = _rules()["anthropic-api-key"]
    assert re.search(rule["regex"], f'KEY = "sk-ant-api03-{_fill(40)}AA"') is None


def test_the_upstream_source_and_licence_are_recorded_beside_the_rules():
    licence = (RULES_DIR / "BETTERLEAKS-LICENSE").read_text(encoding="utf-8")
    assert licence.startswith("MIT License") and "Copyright (c) 2026 Zachary Rice" in licence
    source = (RULES_DIR / "SOURCE.md").read_text(encoding="utf-8")
    assert "v1.10.1" in source and "39d5bdcf34db54e944facac5cf6e8b03db5e2b99" in source


def test_the_rules_are_staged_into_the_work_volume_and_cleaned_up(tmp_path):
    scratch = secrets.stage_rules(str(tmp_path))
    staged = tmp_path / scratch / secrets.RULES_FILE.name
    assert staged.read_bytes() == secrets.RULES_FILE.read_bytes()
    secrets.remove_rules(scratch, work_dir=str(tmp_path))
    assert not (tmp_path / scratch).exists()


def test_rules_removal_refuses_anything_but_a_rules_scratch(tmp_path):
    keep = tmp_path / "checkout-0123456789ab"
    keep.mkdir()
    secrets.remove_rules("checkout-0123456789ab", work_dir=str(tmp_path))
    assert keep.exists()
