import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import urllib.error

import generate_report as gr


SAMPLE_MATCHES = {
    "schema_version": "1.0",
    "scope": "Produktabgleich für den gelieferten CVE-Ausschnitt. Versionen ungeprüft.",
    "summary": {
        "applications": 5,
        "software_records": 56,
        "cve_records": 20,
        "matches": 2,
    },
    "matches": [
        {
            "software": {
                "system_id": "demo-match-portal@1.0.0",
                "application": "demo-match-portal",
                "application_version": "1.0.0",
                "product": "Drupal",
                "version": "11.4.10",
                "vendor": "Drupal",
                "business_process": "Customer Portal & Public Web Services",
            },
            "cve_id": "CVE-2026-136716",
            "cve": {
                "cve_id": "CVE-2026-136716",
                "source": "NVD, CISA-KEV, EUVD",
                "severity": "CRITICAL",
                "cvss_score": 9.8,
                "epss_score": 0.0121,
                "in_kev": True,
                "euvd_exploited": True,
                "description": "Drupal Core allows unauthenticated site takeover via exposed installer.",
                "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2026-136716",
            },
            "match_method": "cpe_product",
            "version_status": "not_checked",
            "affected_entries": [
                {
                    "vendor": "Drupal",
                    "product": "Drupal",
                    "reported_versions": [">= 11.4.0, < 11.4.14"],
                }
            ],
        },
        {
            "software": {
                "system_id": "demo-match-portal@1.0.0",
                "application": "demo-match-portal",
                "application_version": "1.0.0",
                "product": "GeoServer",
                "version": "2.25.0",
                "vendor": "OSGeo",
                "business_process": "Customer Portal & Public Web Services",
            },
            "cve_id": "CVE-2026-120705",
            "cve": {
                "cve_id": "CVE-2026-120705",
                "source": "CISA-KEV",
                "severity": "CRITICAL",
                "in_kev": True,
                "description": "XML injection in WFS 2.0 GetFeatureById stored query.",
                "source_url": None,
            },
            "match_method": "cpe_product",
            "version_status": "not_checked",
            "affected_entries": [
                {"vendor": "OSGeo", "product": "GeoServer", "reported_versions": []}
            ],
        },
    ],
}

SAMPLE_OPENAI_STRUCTURED_REPORT = {
    "overall_severity_level": 4,
    "executive_summary": "Two actively exploited critical vulnerabilities affect demo-match-portal@1.0.0.",
    "findings": [
        {
            "severity_level": 4,
            "severity_label": "Critical",
            "cve_id": "CVE-2026-136716",
            "application": "demo-match-portal@1.0.0",
            "component": "Drupal",
            "installed_version": "11.4.10",
            "business_process": "Customer Portal & Public Web Services",
            "version_assessment": "likely_affected",
            "version_assessment_reason": "Installed 11.4.10 falls within >= 11.4.0, < 11.4.14.",
            "fixed_version": ">= 11.4.14",
            "recommended_action": "Upgrade Drupal immediately to version 11.4.14 or later.",
            "mitigations": [
                "Block external access to install.php at the web server / WAF.",
                "Verify installation state and audit recent admin accounts.",
            ],
            "patch_deadline": "Within 24 hours (by 2026-11-28)",
            "risk_if_missed": "Unauthenticated remote site takeover and compromise of Customer Portal & Public Web Services.",
            "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2026-136716",
        },
        {
            "severity_level": 4,
            "severity_label": "Critical",
            "cve_id": "CVE-2026-120705",
            "application": "demo-match-portal@1.0.0",
            "component": "GeoServer",
            "installed_version": "2.25.0",
            "business_process": "Customer Portal & Public Web Services",
            "version_assessment": "needs_verification",
            "version_assessment_reason": "No affected version range was supplied in the KEV advisory.",
            "fixed_version": None,
            "recommended_action": "Verify the official OSGeo GeoServer advisory for a fixed release and apply vendor mitigations.",
            "mitigations": [
                "Restrict unauthenticated access to WFS 2.0 GetFeatureById endpoints via WAF/reverse proxy.",
                "Block outbound HTTP/HTTPS egress from the GeoServer host to prevent SSRF.",
            ],
            "patch_deadline": "Within 24-48 hours (by 2026-11-29)",
            "risk_if_missed": "Unauthenticated file disclosure, SSRF, and chained remote code execution on GeoServer.",
            "source_url": None,
        },
    ],
}


class _FakeHTTPResponse:
    def __init__(self, body: bytes):
        self._buf = io.BytesIO(body)

    def read(self):
        return self._buf.read()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class GenerateReportTests(unittest.TestCase):
    def test_empty_matches_returns_level_1_report_without_api_call(self):
        empty = {"summary": {"applications": 4, "software_records": 53, "cve_records": 20, "matches": 0}, "matches": []}
        with patch.object(gr.urllib.request, "urlopen") as mocked:
            report = gr.call_openai_report(empty, api_key=None)
        mocked.assert_not_called()
        self.assertEqual(report["overall_severity_level"], 1)
        self.assertEqual(report["findings"], [])

    def test_missing_api_key_raises_value_error(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "OPENAI_API_KEY"):
                gr.call_openai_report(SAMPLE_MATCHES)

    def test_call_openai_sends_auth_header_schema_and_parses_response(self):
        api_envelope = {
            "choices": [
                {"message": {"content": json.dumps(SAMPLE_OPENAI_STRUCTURED_REPORT)}}
            ]
        }
        captured = {}

        def _fake_urlopen(req, timeout=None):
            captured["url"] = req.full_url
            captured["auth"] = req.get_header("Authorization")
            captured["body"] = json.loads(req.data.decode("utf-8"))
            return _FakeHTTPResponse(json.dumps(api_envelope).encode("utf-8"))

        with patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test-123"}, clear=True), \
             patch.object(gr.urllib.request, "urlopen", side_effect=_fake_urlopen):
            report = gr.call_openai_report(SAMPLE_MATCHES, reference_date_utc="2026-11-27")

        self.assertEqual(captured["url"], "https://api.openai.com/v1/chat/completions")
        self.assertEqual(captured["auth"], "Bearer sk-test-123")
        self.assertEqual(captured["body"]["response_format"]["type"], "json_schema")
        self.assertIn("2026-11-27", captured["body"]["messages"][1]["content"])
        self.assertEqual(report["overall_severity_level"], 4)
        self.assertEqual(len(report["findings"]), 2)

    def test_call_openai_does_not_retry_401(self):
        err = urllib.error.HTTPError("https://api.openai.com/v1/chat/completions", 401, "Unauthorized", {}, io.BytesIO(b"bad key"))
        with patch.dict(os.environ, {"OPENAI_API_KEY": "sk-bad"}, clear=True), \
             patch.object(gr.urllib.request, "urlopen", side_effect=err) as mocked:
            with self.assertRaisesRegex(RuntimeError, "401"):
                gr.call_openai_report(SAMPLE_MATCHES, retries=3)
        self.assertEqual(mocked.call_count, 1)

    def test_format_markdown_includes_severity_fix_mitigations_deadline_and_risk(self):
        md = gr.format_markdown_report(SAMPLE_OPENAI_STRUCTURED_REPORT, SAMPLE_MATCHES)
        self.assertIn("**Overall Severity Level:** **4/4 (Critical)**", md)
        self.assertIn("`CVE-2026-136716`", md)
        self.assertIn(">= 11.4.14", md)
        self.assertIn("No fixed version reported in advisory data", md)
        self.assertIn("Within 24 hours (by 2026-11-28)", md)
        self.assertIn("Incoming Risk If Deadline Is Missed", md)
        self.assertIn("Block external access to install.php", md)

    def test_cli_writes_json_report(self):
        with TemporaryDirectory() as tmp:
            matches_path = Path(tmp) / "matches.json"
            json_out = Path(tmp) / "report.json"
            matches_path.write_text(json.dumps(SAMPLE_MATCHES), encoding="utf-8")

            with patch.object(gr, "call_openai_report", return_value=SAMPLE_OPENAI_STRUCTURED_REPORT):
                self.assertEqual(gr.main([str(matches_path), str(json_out)]), 0)

            parsed = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(parsed["overall_severity_level"], 4)
            self.assertEqual(len(parsed["findings"]), 2)


if __name__ == "__main__":
    unittest.main()
