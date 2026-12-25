"""Integration tests for the Flask API routes."""

import unittest

from app import app
from engine.policy_analyzer import MAX_POLICY_LENGTH


class TestFlaskApp(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_home_page_renders_required_sections(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        for section_id in ("home", "policy", "permissions", "about"):
            self.assertIn(f'id="{section_id}"', html)

    def test_policy_endpoint_valid_and_empty(self):
        ok_resp = self.client.post(
            "/api/analyze/policy",
            json={"text": "We collect your phone number and use cookies."},
        )
        self.assertEqual(ok_resp.status_code, 200)
        data = ok_resp.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertGreaterEqual(data["finding_count"], 2)
        self.assertEqual(ok_resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(ok_resp.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("Content-Security-Policy", ok_resp.headers)

        empty_resp = self.client.post("/api/analyze/policy", json={"text": "   "})
        self.assertEqual(empty_resp.status_code, 400)
        self.assertEqual(empty_resp.get_json()["status"], "error")

    def test_policy_endpoint_invalid_json_and_oversized(self):
        bad_resp = self.client.post(
            "/api/analyze/policy",
            data="not json",
            content_type="text/plain",
        )
        self.assertEqual(bad_resp.status_code, 400)

        oversized_resp = self.client.post(
            "/api/analyze/policy",
            json={"text": "x" * (MAX_POLICY_LENGTH + 5)},
        )
        self.assertEqual(oversized_resp.status_code, 400)

    def test_policy_endpoint_preserves_html_like_input_as_plain_json(self):
        payload = "<script>alert('xss')</script> We collect your email address."
        resp = self.client.post("/api/analyze/policy", json={"text": payload})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.content_type, "application/json")
        data = resp.get_json()
        self.assertEqual(data["findings"][0]["evidence"], payload)

    def test_permissions_endpoint_valid_malformed_and_unsafe(self):
        valid_xml = (
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
            '<uses-permission android:name="android.permission.CAMERA" />'
            "</manifest>"
        )
        ok_resp = self.client.post("/api/analyze/permissions", json={"xml": valid_xml})
        self.assertEqual(ok_resp.status_code, 200)
        self.assertEqual(ok_resp.get_json()["findings"][0]["category"], "Camera")

        bad_resp = self.client.post(
            "/api/analyze/permissions",
            json={"xml": "<manifest><broken></manifest>"},
        )
        self.assertEqual(bad_resp.status_code, 400)

        unsafe_resp = self.client.post(
            "/api/analyze/permissions",
            json={"xml": '<!DOCTYPE foo [<!ENTITY x "y">]><manifest>&x;</manifest>'},
        )
        self.assertEqual(unsafe_resp.status_code, 400)
        self.assertIn("unsafe xml", unsafe_resp.get_json()["error"].lower())

    def test_report_download_returns_real_plain_text_report(self):
        resp = self.client.post(
            "/api/report",
            json={
                "analysis_type": "privacy_policy",
                "text": "We retain your email address for 30 days.",
            },
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("text/plain", resp.content_type)
        self.assertIn("attachment", resp.headers.get("Content-Disposition", ""))
        body = resp.get_data(as_text=True)
        self.assertIn("We retain your email address for 30 days.", body)
        self.assertIn("Contact Information", body)

        bad_type = self.client.post(
            "/api/report",
            json={"analysis_type": "unknown", "text": "hello"},
        )
        self.assertEqual(bad_type.status_code, 400)

    def test_fixture_route_allowlist(self):
        ok_resp = self.client.get("/fixtures/sample_policy.txt")
        self.assertEqual(ok_resp.status_code, 200)

        blocked_resp = self.client.get("/fixtures/../app.py")
        self.assertEqual(blocked_resp.status_code, 404)

    def test_payload_too_large_returns_413(self):
        resp = self.client.post(
            "/api/analyze/policy",
            json={"text": "x" * 300000},
        )
        self.assertEqual(resp.status_code, 413)


if __name__ == "__main__":
    unittest.main()
