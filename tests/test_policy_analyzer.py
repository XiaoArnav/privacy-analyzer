"""Unit tests for the privacy policy analyzer."""

import os
import unittest

from engine.models import SCHEMA_VERSION
from engine.policy_analyzer import MAX_POLICY_LENGTH, analyze_policy

FIXTURE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "fixtures",
    "sample_policy.txt",
)


class TestPolicyAnalyzer(unittest.TestCase):
    def test_valid_sample_policy_detects_all_required_categories(self):
        with open(FIXTURE_PATH, "r", encoding="utf-8") as handle:
            text = handle.read()

        result = analyze_policy(text)

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["schema_version"], SCHEMA_VERSION)
        self.assertEqual(result["analysis_type"], "privacy_policy")
        self.assertIsNone(result["error"])

        categories = {item["category"] for item in result["findings"]}
        expected = {
            "Location Information",
            "Contact Information",
            "Device Identifiers",
            "Advertising and Tracking",
            "Third-Party Data Sharing",
            "Data Retention",
            "Data Deletion",
        }
        self.assertTrue(expected.issubset(categories))
        self.assertEqual(result["finding_count"], len(result["findings"]))

        for finding in result["findings"]:
            self.assertEqual(finding["source_type"], "privacy_policy")
            self.assertTrue(finding["evidence"])
            self.assertTrue(finding["description"])
            self.assertTrue(finding["recommendation"])

    def test_empty_and_whitespace_input(self):
        for bad_input in ["", "   \n\t  "]:
            result = analyze_policy(bad_input)
            self.assertEqual(result["status"], "error")
            self.assertEqual(result["finding_count"], 0)
            self.assertIsNotNone(result["error"])

    def test_non_string_input(self):
        result = analyze_policy(None)
        self.assertEqual(result["status"], "error")
        self.assertIsNotNone(result["error"])

    def test_multiple_categories_in_one_sentence(self):
        text = "We collect your email address and precise location for analytics."
        result = analyze_policy(text)
        categories = {item["category"] for item in result["findings"]}
        self.assertEqual(result["status"], "ok")
        self.assertIn("Contact Information", categories)
        self.assertIn("Location Information", categories)
        self.assertIn("Advertising and Tracking", categories)

    def test_negated_statement_handled_conservatively(self):
        text = "We never sell your personal information to third parties."
        result = analyze_policy(text)
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["findings"])
        for finding in result["findings"]:
            self.assertEqual(finding["status"], "negated")
            self.assertIn("negative statement", finding["description"].lower())

    def test_later_negation_does_not_cancel_earlier_match(self):
        text = "We collect your email address and do not sell your personal information."
        result = analyze_policy(text)
        by_category = {item["category"]: item for item in result["findings"]}
        self.assertEqual(by_category["Contact Information"]["status"], "mentioned")
        self.assertEqual(by_category["Third-Party Data Sharing"]["status"], "negated")

    def test_ambiguous_conditional_statement(self):
        text = "Depending on your region, we may share information with partners."
        result = analyze_policy(text)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["findings"][0]["status"], "conditional")
        self.assertIn("conditional or ambiguous", result["findings"][0]["description"].lower())

    def test_repeated_keywords_and_duplicate_sentences(self):
        text = (
            "We use cookies, cookie preferences, and tracking cookies for analytics.\n"
            "We use cookies, cookie preferences, and tracking cookies for analytics."
        )
        result = analyze_policy(text)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["finding_count"], 1)
        self.assertEqual(result["findings"][0]["category"], "Advertising and Tracking")

    def test_no_matching_categories_does_not_claim_safe(self):
        text = "Welcome to our handbook. Thank you for reading these general notes."
        result = analyze_policy(text)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["finding_count"], 0)
        self.assertEqual(result["findings"], [])
        self.assertIn("does not mean the policy is safe", result["summary"].lower())

    def test_mixed_capitalization(self):
        text = "wE rEtAiN yOuR eMaIl AdDrEsS aNd GPS lOcAtIoN."
        result = analyze_policy(text)
        categories = {item["category"] for item in result["findings"]}
        self.assertEqual(result["status"], "ok")
        self.assertIn("Data Retention", categories)
        self.assertIn("Contact Information", categories)
        self.assertIn("Location Information", categories)

    def test_excessively_large_input_rejected(self):
        huge_text = "a" * (MAX_POLICY_LENGTH + 1)
        result = analyze_policy(huge_text)
        self.assertEqual(result["status"], "error")
        self.assertIn("maximum limit", result["error"].lower())


if __name__ == "__main__":
    unittest.main()
