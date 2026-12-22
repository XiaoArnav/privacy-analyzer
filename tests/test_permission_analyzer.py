"""Unit tests for the AndroidManifest.xml permission analyzer."""

import os
import unittest

from engine.models import SCHEMA_VERSION
from engine.permission_analyzer import MAX_MANIFEST_LENGTH, analyze_manifest

FIXTURE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "fixtures",
    "sample_manifest.xml",
)


class TestPermissionAnalyzer(unittest.TestCase):
    def test_valid_sample_manifest_with_duplicate_and_unknown(self):
        with open(FIXTURE_PATH, "r", encoding="utf-8") as handle:
            xml_text = handle.read()

        result = analyze_manifest(xml_text)

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["schema_version"], SCHEMA_VERSION)
        self.assertEqual(result["analysis_type"], "android_manifest")
        self.assertIsNone(result["error"])

        categories = {item["category"] for item in result["findings"]}
        expected = {
            "Camera",
            "Microphone",
            "Approximate Location",
            "Precise Location",
            "Contacts",
            "Internet Access",
            "Notifications",
            "Unknown Permission",
        }
        self.assertTrue(expected.issubset(categories))

        # CAMERA appears twice in the fixture, so only 8 unique findings should exist.
        self.assertEqual(result["finding_count"], 8)
        self.assertTrue(any("CAMERA" in note for note in result["notes"]))

    def test_multiple_declarations_including_sdk23_tag(self):
        xml_text = """
        <manifest xmlns:android="http://schemas.android.com/apk/res/android">
            <uses-permission android:name="android.permission.CAMERA" />
            <uses-permission-sdk-23 android:name="android.permission.RECORD_AUDIO" />
        </manifest>
        """
        result = analyze_manifest(xml_text)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["finding_count"], 2)
        categories = {item["category"] for item in result["findings"]}
        self.assertEqual(categories, {"Camera", "Microphone"})

    def test_duplicate_permissions_deduplicated(self):
        xml_text = """
        <manifest xmlns:android="http://schemas.android.com/apk/res/android">
            <uses-permission android:name="android.permission.INTERNET" />
            <uses-permission android:name="android.permission.INTERNET" />
            <uses-permission android:name="android.permission.INTERNET" />
        </manifest>
        """
        result = analyze_manifest(xml_text)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["finding_count"], 1)
        self.assertIn("appeared 3 times", result["notes"][0])

    def test_unknown_permission_not_labeled_malicious(self):
        xml_text = """
        <manifest xmlns:android="http://schemas.android.com/apk/res/android">
            <uses-permission android:name="com.vendor.CUSTOM_FEATURE" />
        </manifest>
        """
        result = analyze_manifest(xml_text)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["findings"][0]["status"], "unknown")
        self.assertIn("does not mean it is unsafe", result["findings"][0]["description"].lower())

    def test_missing_permission_attribute(self):
        xml_text = """
        <manifest xmlns:android="http://schemas.android.com/apk/res/android">
            <uses-permission />
            <uses-permission android:name="   " />
        </manifest>
        """
        result = analyze_manifest(xml_text)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["finding_count"], 2)
        for finding in result["findings"]:
            self.assertEqual(finding["status"], "missing_attribute")
        self.assertTrue(any("without a valid android:name" in note for note in result["notes"]))

    def test_malformed_xml_rejected(self):
        xml_text = "<manifest><uses-permission></manifest>"
        result = analyze_manifest(xml_text)
        self.assertEqual(result["status"], "error")
        self.assertIn("malformed xml", result["error"].lower())

    def test_unsafe_xml_declarations_rejected(self):
        payloads = [
            '<!DOCTYPE manifest [<!ENTITY xxe "test">]><manifest />',
            """<?xml version="1.0"?>
            <!DOCTYPE lolz [
              <!ENTITY lol "lol">
              <!ENTITY lol2 "&lol;&lol;">
            ]>
            <manifest>&lol2;</manifest>""",
        ]
        for xml_text in payloads:
            result = analyze_manifest(xml_text)
            self.assertEqual(result["status"], "error")
            self.assertIn("unsafe xml", result["error"].lower())

    def test_manifest_without_permissions(self):
        xml_text = """
        <manifest xmlns:android="http://schemas.android.com/apk/res/android"
            package="com.example.empty">
            <application android:label="Empty App" />
        </manifest>
        """
        result = analyze_manifest(xml_text)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["finding_count"], 0)
        self.assertIn("does not prove", result["summary"].lower())

    def test_non_manifest_root_rejected(self):
        xml_text = "<html><body>not a manifest</body></html>"
        result = analyze_manifest(xml_text)
        self.assertEqual(result["status"], "error")
        self.assertIn("<manifest>", result["error"])

    def test_empty_and_oversized_input_rejected(self):
        empty_result = analyze_manifest("   ")
        self.assertEqual(empty_result["status"], "error")

        huge_xml = "<manifest>" + ("a" * MAX_MANIFEST_LENGTH) + "</manifest>"
        huge_result = analyze_manifest(huge_xml)
        self.assertEqual(huge_result["status"], "error")
        self.assertIn("maximum limit", huge_result["error"].lower())


if __name__ == "__main__":
    unittest.main()
