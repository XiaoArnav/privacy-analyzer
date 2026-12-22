"""Rule-based privacy policy text analyzer (no Flask or external services)."""

import json
import os
import re

from engine.models import make_finding, make_result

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
    """Load privacy rule definitions from a local JSON file."""
    with open(rules_path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def split_into_segments(text):
    """Split policy text into sentence-like segments while preserving original wording."""
    raw_parts = re.split(r"(?<=[.!?])\s+|\n+|;\s+", text)
    segments = []
    for part in raw_parts:
        cleaned = part.strip()
        if cleaned:
            segments.append(cleaned)
    return segments


def find_keyword_match(segment, keywords):
    """Return the first regex match for any keyword using word boundaries."""
    for keyword in keywords:
        pattern = r"\b" + re.escape(keyword) + r"\b"
        match = re.search(pattern, segment, flags=re.IGNORECASE)
        if match:
            return match
    return None


def has_phrase(text, phrases):
    """Return True if any listed phrase appears as whole words in text."""
    for phrase in phrases:
        pattern = r"\b" + re.escape(phrase) + r"\b"
        if re.search(pattern, text, flags=re.IGNORECASE):
            return True
    return False


def classify_statement(segment, match_start, negation_phrases, conditional_phrases):
    """Classify a matched segment conservatively as negated, conditional, or mentioned."""
    # Check negation only before the matched keyword so later clauses do not cancel earlier ones.
    prefix = segment[:match_start]
    if has_phrase(prefix, negation_phrases):
        return "negated"
    if has_phrase(segment, conditional_phrases):
        return "conditional"
    return "mentioned"


def analyze_policy(text, rules_path=RULES_PATH):
    """Analyze pasted privacy policy text and return a versioned result dict."""
    if not isinstance(text, str):
        return make_result(
            analysis_type="privacy_policy",
            summary="Analysis could not run because the input was not valid text.",
            limitations=POLICY_LIMITATIONS,
            error="Privacy policy input must be plain text.",
        )

    cleaned_text = text.strip()
    if not cleaned_text:
        return make_result(
            analysis_type="privacy_policy",
            summary="No privacy policy text was provided.",
            limitations=POLICY_LIMITATIONS,
            error="Please paste privacy policy text before running the analysis.",
        )

    if len(cleaned_text) > MAX_POLICY_LENGTH:
        return make_result(
            analysis_type="privacy_policy",
            summary="Input exceeded the maximum allowed length.",
            limitations=POLICY_LIMITATIONS,
            error=(
                "Privacy policy text exceeds the maximum limit of "
                f"{MAX_POLICY_LENGTH} characters."
            ),
        )

    rules = load_privacy_rules(rules_path)
    negation_phrases = rules.get("negation_phrases", [])
    conditional_phrases = rules.get("conditional_phrases", [])
    categories = rules.get("categories", [])

    segments = split_into_segments(cleaned_text)
    findings = []
    seen = set()

    for segment in segments:
        normalized_segment = " ".join(segment.lower().split())
        for category in categories:
            category_name = category["name"]
            dedupe_key = (category_name, normalized_segment)
            if dedupe_key in seen:
                continue

            match = find_keyword_match(segment, category.get("keywords", []))
            if not match:
                continue

            seen.add(dedupe_key)
            status = classify_statement(
                segment,
                match.start(),
                negation_phrases,
                conditional_phrases,
            )

            if status == "negated":
                description = category["negated_explanation"]
                recommendation = category["negated_recommendation"]
            elif status == "conditional":
                description = category["conditional_explanation"]
                recommendation = category["recommendation"]
            else:
                description = category["explanation"]
                recommendation = category["recommendation"]

            findings.append(
                make_finding(
                    category=category_name,
                    description=description,
                    source_type="privacy_policy",
                    evidence=segment,
                    recommendation=recommendation,
                    status=status,
                )
            )

    if findings:
        matched_categories = sorted({item["category"] for item in findings})
        summary = (
            f"Identified {len(findings)} matching excerpt(s) across "
            f"{len(matched_categories)} category/categories: "
            f"{', '.join(matched_categories)}."
        )
    else:
        summary = (
            "No matching privacy-policy categories were identified by the current "
            "keyword rules. This does not mean the policy is safe or collects no personal data."
        )

    return make_result(
        analysis_type="privacy_policy",
        findings=findings,
        summary=summary,
        limitations=POLICY_LIMITATIONS,
    )
