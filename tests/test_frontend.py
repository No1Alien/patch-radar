import importlib
import sys
import types
import unittest
from unittest.mock import patch

from shared import mongo_store


def _make_stub_streamlit():
    st = types.ModuleType("streamlit")

    def _passthrough_decorator(*args, **kwargs):
        def _wrap(fn):
            fn.clear = lambda: None
            return fn
        return _wrap

    st.cache_data = _passthrough_decorator
    st.cache_resource = _passthrough_decorator
    return st


def _import_frontend_modules():
    injected = {}
    for mod_name in ("streamlit", "pandas", "requests"):
        if mod_name not in sys.modules:
            try:
                importlib.import_module(mod_name)
            except ImportError:
                stub = _make_stub_streamlit() if mod_name == "streamlit" else types.ModuleType(mod_name)
                sys.modules[mod_name] = stub
                injected[mod_name] = stub
    try:
        import frontend.issues as issues_mod
        import frontend.app as app_mod
        return issues_mod, app_mod
    finally:
        # Keep imported modules working; no need to strip stubs while cached modules reference them.
        pass


class FrontendIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.issues_mod, cls.app_mod = _import_frontend_modules()

    def test_prepared_and_filter_and_sort_from_mongo_report_shape(self):
        mongo_report_entry = {
            "name": "20261203T120000000000Z_output",
            "last_modified": "2026-12-03T12:00:00+00:00",
            "report": {
                "overall_severity_level": 4,
                "executive_summary": "Urgent patches required.",
                "findings": [
                    {
                        "severity_level": 4,
                        "severity_label": "Critical",
                        "cve_id": "CVE-2021-44228",
                        "application": "sepa-payment-engine",
                        "component": "log4j-core",
                        "installed_version": "2.14.1",
                        "business_process": "Payments & Transaction Processing",
                        "version_assessment": "likely_affected",
                        "fixed_version": ">= 2.15.0",
                        "patch_deadline": "Within 24 hours (by 2020-01-01)",
                    },
                    {
                        "severity_level": 2,
                        "severity_label": "Medium",
                        "cve_id": "CVE-2026-00001",
                        "application": "hr-recruitment-portal",
                        "component": "lodash",
                        "installed_version": "4.17.20",
                        "business_process": "Procurement & HR Management",
                        "version_assessment": "needs_verification",
                        "fixed_version": None,
                        "patch_deadline": "2099-12-31",
                    },
                ],
            },
        }

        rows = self.issues_mod.prepared(mongo_report_entry)
        self.assertEqual(len(rows), 2)
        self.assertTrue(rows[0]["overdue"])
        self.assertFalse(rows[1]["overdue"])

        filtered = self.issues_mod.filter_and_sort(rows, severities=("Critical",), sort_by="Severity", ascending=False)
        self.assertEqual([r["cve_id"] for r in filtered], ["CVE-2021-44228"])

    def test_prepared_merges_same_cve_into_one_card_with_affected_products(self):
        report_entry = {
            "name": "r-cve-merge",
            "report": {
                "overall_severity_level": 4,
                "findings": [
                    {
                        "severity_level": 4,
                        "severity_label": "Critical",
                        "cve_id": "CVE-2021-44228",
                        "application": "sepa-payment-engine",
                        "component": "log4j-core",
                        "installed_version": "2.14.1",
                        "business_process": "Payments & Transaction Processing",
                        "version_assessment": "likely_affected",
                        "patch_deadline": "2026-12-01",
                    },
                    {
                        "severity_level": 4,
                        "severity_label": "Critical",
                        "cve_id": "CVE-2021-44228",
                        "application": "sepa-payment-engine",
                        "component": "log4j-api",
                        "installed_version": "2.14.1",
                        "business_process": "Payments & Transaction Processing",
                        "version_assessment": "likely_affected",
                        "patch_deadline": "2026-12-01",
                    },
                    {
                        "severity_level": 4,
                        "severity_label": "Critical",
                        "cve_id": "CVE-2021-44228",
                        "application": "core-banking-suite",
                        "component": "log4j-core",
                        "installed_version": "2.14.1",
                        "business_process": "Deposit Management",
                        "version_assessment": "likely_affected",
                        "patch_deadline": "2026-12-01",
                    },
                    {
                        "severity_level": 1,
                        "severity_label": "Low",
                        "cve_id": "CVE-2021-44228",
                        "application": "card-authorization-service",
                        "component": "log4j-core",
                        "installed_version": "2.17.1",
                        "business_process": "Payments & Transaction Processing",
                        "version_assessment": "likely_not_affected",
                        "patch_deadline": "2026-12-01",
                    },
                ],
            },
        }

        # Excluding likely_not_affected: single card for CVE-2021-44228 with 2 affected products
        rows = self.issues_mod.prepared(report_entry, include_not_affected=False)
        self.assertEqual(len(rows), 1)
        card = rows[0]
        self.assertEqual(card["cve_id"], "CVE-2021-44228")
        self.assertEqual(card["affected_count"], 2)
        self.assertEqual(card["applications"], ["core-banking-suite", "sepa-payment-engine"])
        self.assertEqual(card["components"], ["log4j-core", "log4j-api"])

        # Product and component filters match individual entries inside the merged card
        filtered = self.issues_mod.filter_and_sort(
            rows, applications=("sepa-payment-engine",), components=("log4j-api",)
        )
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["cve_id"], "CVE-2021-44228")

        # Including likely_not_affected adds the 3rd app onto the same CVE card
        all_rows = self.issues_mod.prepared(report_entry, include_not_affected=True)
        self.assertEqual(len(all_rows), 1)
        self.assertEqual(all_rows[0]["affected_count"], 3)

        # default_report_index picks newest report with findings over newer empty report
        idx = self.issues_mod.default_report_index(
            [{"name": "empty", "report": {"findings": []}}, report_entry]
        )
        self.assertEqual(idx, 1)

    def test_application_row_and_component_rows_from_mongo_sbom_entry(self):
        entry = {
            "name": "sepa-payment-engine",
            "version": "7.1.3",
            "last_modified": "2026-12-03T12:00:00+00:00",
            "sbom": {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": {
                    "timestamp": "2026-11-27T13:11:58Z",
                    "component": {
                        "name": "sepa-payment-engine",
                        "version": "7.1.3",
                        "author": "Jonas Probe",
                        "supplier": {"name": "Fiktive Musterbank AG"},
                    },
                },
                "components": [
                    {
                        "name": "log4j-core",
                        "version": "2.14.1",
                        "group": "org.apache.logging.log4j",
                        "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                        "cpe": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*",
                        "licenses": [{"license": {"id": "Apache-2.0"}}],
                    }
                ],
            },
        }

        app_row = self.app_mod.application_row(entry)
        self.assertEqual(app_row["Application"], "sepa-payment-engine")
        self.assertEqual(app_row["Components"], 1)
        self.assertEqual(app_row["Ecosystems"], "maven")

        comp_rows = self.app_mod.component_rows(entry)
        self.assertEqual(len(comp_rows), 1)
        self.assertEqual(comp_rows[0]["Name"], "log4j-core")
        self.assertTrue(comp_rows[0]["Has CPE"])
        self.assertEqual(comp_rows[0]["License"], "Apache-2.0")

    def test_fetch_sboms_calls_mongo_store(self):
        fake_payload = {"count": 1, "sboms": [{"name": "app", "version": "1.0.0", "sbom": {}}]}
        with patch.object(self.app_mod, "fetch_sboms_from_mongo", return_value=fake_payload) as mocked:
            entries, fetched_at = self.app_mod.fetch_sboms("mongodb://mongo:27017", "patch_radar", "sboms", 15)
        mocked.assert_called_once_with(
            mongo_uri="mongodb://mongo:27017",
            db_name="patch_radar",
            collection_name="sboms",
            timeout=15,
        )
        self.assertEqual(len(entries), 1)
        self.assertIsNotNone(fetched_at)

    def test_load_reports_calls_mongo_store(self):
        fake_payload = {"count": 1, "reports": [{"name": "r1", "report": {"findings": []}}]}
        with patch.object(self.issues_mod, "fetch_reports_from_mongo", return_value=fake_payload) as mocked:
            reports, fetched_at = self.issues_mod.load_reports("mongodb://mongo:27017", "patch_radar", "security_reports", 15)
        mocked.assert_called_once_with(
            mongo_uri="mongodb://mongo:27017",
            db_name="patch_radar",
            collection_name="security_reports",
            timeout=15,
        )
        self.assertEqual(len(reports), 1)
        self.assertIsNotNone(fetched_at)

    def test_trigger_pipeline_run_queues_job_in_mongo(self):
        fake_job = {"id": "j1", "status": "queued", "already_active": False}
        with patch.object(self.app_mod, "request_pipeline_run", return_value=fake_job) as mocked:
            job = self.app_mod.trigger_pipeline_run(
                "mongodb://mongo:27017", "patch_radar", "pipeline_runs", 15, hours=24, full_scan=True
            )
        mocked.assert_called_once_with(
            mongo_uri="mongodb://mongo:27017",
            db_name="patch_radar",
            collection_name="pipeline_runs",
            hours=24,
            use_cache=False,
            skip_incomplete=True,
            requested_by="frontend",
            timeout=15,
        )
        self.assertEqual(job["status"], "queued")


if __name__ == "__main__":
    unittest.main()
