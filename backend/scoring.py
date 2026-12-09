"""Rule-based clipboard scoring engine for ClipSecure.

Dynamically loads rule definitions, weights, and verdict thresholds from
src/rules.json and mirrors src/score.js normalization and matching behaviour.
"""

import json
from pathlib import Path
import re
from typing import Any

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "src" / "rules.json"

_cached_rules: dict[str, Any] | None = None


def load_rules(rules_path: str | Path | None = None) -> dict[str, Any]:
    """Load and return the ruleset from src/rules.json (cached for default path)."""
    global _cached_rules
    if rules_path is None and _cached_rules is not None:
        return _cached_rules

    target = Path(rules_path) if rules_path is not None else DEFAULT_RULES_PATH
    with target.open("r", encoding="utf-8") as handle:
        data = json.load(handle)

    if rules_path is None:
        _cached_rules = data
    return data


def normalize_text(text: Any) -> str:
    """Normalize text before matching: trim, collapse whitespace, lowercase."""
    if not isinstance(text, str):
        return ""
    return re.sub(r"\s+", " ", text.strip()).lower()


def compile_patterns(patterns: Any) -> list[re.Pattern[str]]:
    """Compile a rule's pattern strings into case-insensitive regex objects."""
    if not isinstance(patterns, list):
        return []
    return [re.compile(pattern, re.IGNORECASE) for pattern in patterns]


def rule_matches(rule: dict[str, Any], normalized_text: str) -> bool:
    """Check whether a rule matches normalized_text ('all' or 'any' mode)."""
    regexes = compile_patterns(rule.get("patterns"))
    if not regexes:
        return False

    if rule.get("match_mode") == "all":
        return all(rx.search(normalized_text) is not None for rx in regexes)
    return any(rx.search(normalized_text) is not None for rx in regexes)


def get_verdict(score: int | float, thresholds: dict[str, Any]) -> str:
    """Map numeric score to safe, suspicious, or malicious using rules.json thresholds."""
    if score >= thresholds["malicious_min"]:
        return "malicious"
    if score >= thresholds["suspicious_min"]:
        return "suspicious"
    return "safe"


def build_summary(verdict: str, matched_rules: list[dict[str, Any]]) -> tuple[str, str]:
    """Build primary reason and explanation string matching src/score.js."""
    if not matched_rules:
        return (
            "No suspicious command patterns were found.",
            "The copied text did not match any ClipSecure detection rules.",
        )

    sorted_rules = sorted(matched_rules, key=lambda r: r["weight"], reverse=True)
    primary_reason = sorted_rules[0]["reason"]
    rule_ids = ", ".join(r["id"] for r in matched_rules)

    if verdict == "malicious":
        verdict_label = "looks like a dangerous command"
    elif verdict == "suspicious":
        verdict_label = "looks suspicious"
    else:
        verdict_label = "matched a minor pattern"

    plural = "s" if len(matched_rules) > 1 else ""
    reasons_joined = " ".join(r["reason"] for r in matched_rules)
    explanation = (
        f"This copied text {verdict_label} because it triggered {len(matched_rules)} "
        f"detection rule{plural} ({rule_ids}): {reasons_joined}"
    )
    return primary_reason, explanation


def score_text(text: Any, rules_data: dict[str, Any] | None = None) -> dict[str, Any]:
    """Score clipboard text against the loaded ruleset."""
    ruleset = rules_data if rules_data is not None else load_rules()
    if (
        not isinstance(ruleset, dict)
        or not isinstance(ruleset.get("rules"), list)
        or not isinstance(ruleset.get("thresholds"), dict)
    ):
        raise ValueError("Invalid ruleset passed to score_text.")

    normalized = normalize_text(text)
    if not normalized:
        return {
            "score": 0,
            "verdict": "safe",
            "matched_rules": [],
            "reason": "No clipboard content was present.",
            "explanation": "The copied text was empty.",
        }

    matched_rules: list[dict[str, Any]] = []
    raw_score = 0

    for rule in ruleset["rules"]:
        if rule_matches(rule, normalized):
            matched_rules.append(
                {
                    "id": rule["id"],
                    "weight": rule["weight"],
                    "reason": rule["reason"],
                }
            )
            raw_score += rule["weight"]

    thresholds = ruleset["thresholds"]
    score = min(thresholds["max_score"], raw_score)
    verdict = get_verdict(score, thresholds)
    reason, explanation = build_summary(verdict, matched_rules)

    return {
        "score": score,
        "verdict": verdict,
        "matched_rules": matched_rules,
        "reason": reason,
        "explanation": explanation,
    }
