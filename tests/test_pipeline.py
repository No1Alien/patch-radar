import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from pipeline import pipeline as pl
from shared import mongo_store


SAMPLE_REPORT = {
    "overall_severity_level": 4,
    "executive_summary": "Critical vulnerability found.",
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
            "version_assessment_reason": "2.14.1 < 2.15.0",
            "fixed_version": ">= 2.15.0",
            "recommended_action": "Upgrade log4j-core to >= 2.15.0.",
            "mitigations": ["Disable JNDI lookups."],
            "patch_deadline": "2026-12-04",
            "risk_if_missed": "Remote code execution.",
            "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        }
    ],
}


class _FakeInsertResult:
    def __init__(self, inserted_id):
        self.inserted_id = inserted_id


class _FakeReportCollection:
    def __init__(self):
        self.inserted_docs = []

    def insert_one(self, doc):
        doc["_id"] = "656f1f77bcf86cd799439099"
        self.inserted_docs.append(doc)
        return _FakeInsertResult(doc["_id"])


class _FakeDatabase:
    def __init__(self, collections):
        self._collections = collections

    def __getitem__(self, name):
        return self._collections[name]


class _FakeMongoClient:
    def __init__(self, databases):
        self._databases = databases

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def __getitem__(self, name):
        return self._databases[name]


class PipelineIntegrationTests(unittest.TestCase):
    def test_upload_security_report_saves_to_mongo_without_mutating_caller(self):
        col = _FakeReportCollection()
        fake_client = _FakeMongoClient({"patch_radar": _FakeDatabase({"security_reports": col})})
        original = json.loads(json.dumps(SAMPLE_REPORT))

        with patch.object(mongo_store, "create_mongo_client", return_value=fake_client):
            resp = pl.upload_security_report(
                original,
                mongo_uri="mongodb://mongo:27017",
                db_name="patch_radar",
                collection_name="security_reports",
                filename="output.json",
            )

        self.assertEqual(resp["database"], "patch_radar")
        self.assertEqual(resp["collection"], "security_reports")
        self.assertEqual(resp["inserted_id"], "656f1f77bcf86cd799439099")
        self.assertEqual(len(col.inserted_docs), 1)
        self.assertNotIn("_id", original)

    def test_run_pipeline_passes_mongo_config_to_sboms_and_report_upload(self):
        with TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            fake_matches = {"summary": {"matches": 1}, "matches": [{"cve_id": "CVE-2021-44228"}]}
            fake_upload_resp = {
                "database": "sec_db",
                "collection": "sec_reports",
                "inserted_id": "abc123",
                "name": "20261203T120000000000Z_output",
                "created_at": "2026-12-03T12:00:00+00:00",
                "size_bytes": 512,
            }

            with patch.dict(os.environ, {"CVE_CACHE_DIR": str(Path(tmp) / "cache")}, clear=True), \
                 patch.object(pl, "collect_cves", return_value=[{"cve_id": "CVE-2021-44228"}]) as mocked_collect, \
                 patch.object(pl, "match_cves_against_sboms", return_value=fake_matches) as mocked_match, \
                 patch.object(pl, "call_openai_report", return_value=SAMPLE_REPORT), \
                 patch.object(pl, "upload_security_report", return_value=fake_upload_resp) as mocked_upload:
                result = pl.run_pipeline(
                    hours=12,
                    mongo_uri="mongodb://mongo:27017",
                    mongo_db="sec_db",
                    sbom_collection="sec_sboms",
                    report_collection="sec_reports",
                    out_dir=out_dir,
                    quiet=True,
                )

            self.assertEqual(mocked_collect.call_args.kwargs["cache_dir"], Path(tmp) / "cache")
            self.assertEqual(mocked_match.call_args.kwargs["mongo_uri"], "mongodb://mongo:27017")
            self.assertEqual(mocked_match.call_args.kwargs["db_name"], "sec_db")
            self.assertEqual(mocked_match.call_args.kwargs["collection_name"], "sec_sboms")
            self.assertEqual(mocked_upload.call_args.kwargs["mongo_uri"], "mongodb://mongo:27017")
            self.assertEqual(mocked_upload.call_args.kwargs["db_name"], "sec_db")
            self.assertEqual(mocked_upload.call_args.kwargs["collection_name"], "sec_reports")
            self.assertEqual(result.upload_response, fake_upload_resp)
            self.assertTrue((out_dir / "output.json").exists())


if __name__ == "__main__":
    unittest.main()
