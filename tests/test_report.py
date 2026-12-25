"""Unit tests for plain-text report generation."""

import unittest

from engine.permission_analyzer import analyze_manifest
from engine.policy_analyzer import analyze_policy
from engine.report import format_text_report


class TestReportGeneration(unittest.TestCase):
    def test_policy_report_contains_actual_evidence(self):
        text = "We collect your email address and may share information with service providers."
        result = analyze_policy(text)
        report = format_text_report(result)

        self.assertIn("Privacy Policy Analysis", report)
        self.assertIn(f"Finding count  : {result['finding_count']}", report)
        self.assertIn(text, report)
        self.assertIn("Contact Information", report)
        self.assertIn("Third-Party Data Sharing", report)
        self.assertIn("Analysis Limitations", report)
        self.assertIn("Disclaimer", report)

    def test_manifest_report_contains_notes_and_findings(self):
        xml_text = """
        <manifest xmlns:android="http://schemas.android.com/apk/res/android">
            <uses-permission android:name="android.permission.CAMERA" />
            <uses-permission android:name="android.permission.CAMERA" />
        </manifest>
        """
        result = analyze_manifest(xml_text)
        report = format_text_report(result)

        self.assertIn("Application Permission Analysis", report)
        self.assertIn("android.permission.CAMERA", report)
        self.assertIn("Notes", report)
        self.assertIn("appeared 2 times", report)

    def test_empty_findings_report_reports_no_findings(self):
        result = analyze_policy("This paragraph discusses opening hours only.")
        report = format_text_report(result)

        self.assertIn("Finding count  : 0", report)
        self.assertIn("No findings were reported.", report)
        self.assertIn("does not mean the policy is safe", report.lower())


if __name__ == "__main__":
    unittest.main()
