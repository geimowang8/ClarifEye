from pathlib import Path

from app.rule_engine import RuleEngine


RULES_PATH = Path(__file__).resolve().parent.parent / "docs" / "risk_rules_example.json"


def test_sprouted_potato_is_extreme_risk() -> None:
    engine = RuleEngine.from_file(RULES_PATH)

    result = engine.analyze(
        "food",
        {
            "object": "potato",
            "sprout_detected": True,
            "sprout_confidence": 0.91,
        },
    )

    assert result.risk_level == "extreme"
    assert result.risk_score == 85
    assert result.matched_rules[0].rule_name == "potato_sprout"
    assert "建议停止食用" in result.recommended_actions
    assert result.skipped_rules == {}


def test_coating_damage_is_high_risk() -> None:
    engine = RuleEngine.from_file(RULES_PATH)

    result = engine.analyze(
        "kitchenware",
        {
            "object": "pan",
            "coating_peeling_confidence": 0.8,
        },
    )

    assert result.risk_level == "high"
    assert result.risk_score == 55
    assert result.matched_rules[0].rule_name == "coating_damage"


def test_combined_kitchenware_rules_aggregate_score() -> None:
    engine = RuleEngine.from_file(RULES_PATH)

    result = engine.analyze(
        "kitchenware",
        {
            "object": "bowl",
            "crack_confidence": 0.9,
            "coating_peeling_confidence": 0.9,
        },
    )

    # only ceramic_crack should match because object is bowl
    assert result.risk_score == 35
    assert result.risk_level == "medium"
    assert [r.rule_name for r in result.matched_rules] == ["ceramic_crack"]


def test_no_hit_defaults_to_low_risk() -> None:
    engine = RuleEngine.from_file(RULES_PATH)

    result = engine.analyze(
        "consumer_goods",
        {
            "ocr_missing_fields": 0,
            "logo_inconsistency_score": 0.1,
        },
    )

    assert result.risk_level == "low"
    assert result.risk_score == 0
    assert result.matched_rules == []


def test_missing_signal_does_not_crash_and_marks_skipped_rule() -> None:
    engine = RuleEngine.from_file(RULES_PATH)

    result = engine.analyze(
        "food",
        {
            "object": "potato",
            "sprout_confidence": 0.91,
        },
    )

    assert result.risk_level == "low"
    assert result.matched_rules == []
    assert "potato_sprout" in result.skipped_rules
    assert "Unknown variable" in result.skipped_rules["potato_sprout"]
