"""Simple rule-based privacy policy analyzer."""

import json
import os
import re

from engine.models import make_result

MAX_POLICY_LENGTH = 50000
RULES_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
    "privacy_rules.json",
)

POLICY_LIMITATIONS = [
    "This analyzer uses simple keyword rules loaded from data/privacy_rules.json.",
    "Keyword matches do not confirm actual data collection, legal compliance, or safety.",
    "Negation and conditional wording are detected with basic rules and can miss complex phrasing.",
    "Statements without recognized keywords are not reported, so zero matches does not mean a policy is safe.",
]


def load_privacy_rules(rules_path=RULES_PATH):
    with open(rules_path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def split_into_segments(text):
    parts = re.split(r"(?<=[.!?])\s+|\n+|;\s+", text)
    segments = []
    for part in parts:
        cleaned = part.strip()
        if cleaned:
            segments.append(cleaned)
    return segments


def find_keyword_match(segment, keywords):
    for keyword in keywords:
        pattern = r"\b" + re.escape(keyword) + r"\b"
        match = re.search(pattern, segment, flags=re.IGNORECASE)
        if match:
            return match
    return None


def has_phrase(text, phrases):
    for phrase in phrases:
        pattern = r"\b" + re.escape(phrase) + r"\b"
        if re.search(pattern, text, flags=re.IGNORECASE):
            return True
    return False


def classify_statement(segment, match_start, negation_phrases, conditional_phrases):
    # Only check negation before the matched keyword so later clauses do not flip earlier ones.
    prefix = segment[:match_start]
    if has_phrase(prefix, negation_phrases):
        return "negated"
    if has_phrase(segment, conditional_phrases):
        return "conditional"
    return "mentioned"


def validate_policy_text(text):
    if not isinstance(text, str):
        return None, "Privacy policy input must be plain text."

    cleaned = text.strip()
    if not cleaned:
        return None, "Please paste privacy policy text before running the analysis."

    if len(cleaned) > MAX_POLICY_LENGTH:
        return (
            None,
            f"Privacy policy text exceeds the maximum limit of {MAX_POLICY_LENGTH} characters.",
        )

    return cleaned, None


def analyze_policy(text, rules_path=RULES_PATH):
    cleaned, error = validate_policy_text(text)
    if error:
        return make_result(
            analysis_type="privacy_policy",
            summary="Analysis could not run due to invalid input.",
            limitations=POLICY_LIMITATIONS,
            error=error,
        )

    # Matching steps are added in the next phases.
    load_privacy_rules(rules_path)
    return make_result(
        analysis_type="privacy_policy",
        findings=[],
        summary=(
            "No matching privacy-policy categories were identified by the current "
            "keyword rules. This does not mean the policy is safe or collects no personal data."
        ),
        limitations=POLICY_LIMITATIONS,
    )
