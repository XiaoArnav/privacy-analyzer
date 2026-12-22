"""Unit tests for the shared finding and result models."""

import unittest

from engine.models import SCHEMA_VERSION, make_finding, make_result


class TestModels(unittest.TestCase):
    def test_make_finding_returns_expected_fields(self):
        finding = make_finding(
            category="Contact Information",
            description="Mentions email address.",
            source_type="privacy_policy",
            evidence="We collect your email address.",
            recommendation="Check if optional.",
        )

        self.assertEqual(finding["category"], "Contact Information")
        self.assertEqual(finding["source_type"], "privacy_policy")
        self.assertEqual(finding["status"], "mentioned")

    def test_make_result_ok_and_error_states(self):
        ok_result = make_result(
            analysis_type="privacy_policy",
            findings=[
                make_finding("Test", "Desc", "privacy_policy", "Text", "Tip")
            ],
            summary="Found 1 item.",
            limitations=["Rule-based only."],
        )
        self.assertEqual(ok_result["schema_version"], SCHEMA_VERSION)
        self.assertEqual(ok_result["status"], "ok")
        self.assertEqual(ok_result["finding_count"], 1)

        err_result = make_result(
            analysis_type="privacy_policy",
            error="Empty input.",
        )
        self.assertEqual(err_result["status"], "error")
        self.assertEqual(err_result["finding_count"], 0)
        self.assertEqual(err_result["error"], "Empty input.")


if __name__ == "__main__":
    unittest.main()
