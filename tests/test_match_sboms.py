import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import match_sboms as ms
from shared import mongo_store


SAMPLE_CYCLONEDX_SBOM = {
    "bomFormat": "CycloneDX",
    "metadata": {
        "component": {
            "name": "sepa-payment-engine",
            "version": "7.1.3",
            "properties": [
                {"name": "cgi:business-process:rank", "value": "1"},
                {"name": "cgi:business-process:name", "value": "Payments & Transaction Processing"},
                {"name": "cgi:maintenance-window", "value": "Saturday 22:00-02:00 Europe/Berlin"},
                {"name": "cgi:responsible-team", "value": "Team Zahlungsverkehr"},
                {"name": "cgi:internet-reachability", "value": "false"},
            ],
        }
    },
    "components": [
        {
            "name": "log4j-core",
            "version": "2.14.1",
            "bom-ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            "cpe": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*",
            "supplier": {"name": "The Apache Software Foundation"},
        }
    ],
}

SAMPLE_WRAPPED_MONGO_DOC = {
    "_id": "507f1f77bcf86cd799439011",
    "name": "sepa-payment-engine",
    "version": "7.1.3",
    "last_modified": "2026-11-27T12:00:00Z",
    "sbom": SAMPLE_CYCLONEDX_SBOM,
}

SAMPLE_RAW_MONGO_DOC = {
    "_id": "507f1f77bcf86cd799439012",
    **SAMPLE_CYCLONEDX_SBOM,
}

SAMPLE_API_PAYLOAD = {
    "count": 1,
    "sboms": [
        {
            "name": "sepa-payment-engine",
            "version": "7.1.3",
            "last_modified": "2026-11-27T12:00:00Z",
            "sbom": SAMPLE_CYCLONEDX_SBOM,
        }
    ],
}

SAMPLE_ADVISORIES = [
    {
        "cve_id": "CVE-2021-44228",
        "source": "GHSA",
        "sources": ["NVD", "GHSA"],
        "severity": "CRITICAL",
        "description": "Log4Shell",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        "affected": [
            {"vendor": "maven", "name": "org.apache.logging.log4j:log4j-core", "versions": ["< 2.15.0"]},
            {"vendor": "Apache", "name": "Log4j", "versions": ["< 2.15.0"]},
        ],
    }
]


class _FakeCollection:
    def __init__(self, docs=None):
        self._docs = list(docs or [])

    def find(self, query):
        return list(self._docs)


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


class MatchSbomsTests(unittest.TestCase):
    def test_fetch_sboms_retries_transient_error_and_reads_wrapped_docs(self):
        fake_client = _FakeMongoClient(
            {
                "patch_radar": _FakeDatabase(
                    {
                        "sboms": _FakeCollection(
                            docs=[SAMPLE_WRAPPED_MONGO_DOC, {"_id": "ignored", "not_an_sbom": True}]
                        )
                    }
                )
            }
        )
        calls = [ConnectionError("mongo starting up"), fake_client]
        with patch.object(mongo_store, "create_mongo_client", side_effect=calls), \
             patch.object(mongo_store.time, "sleep"):
            payload = ms.fetch_sboms(mongo_uri="mongodb://mongo:27017", timeout=10, retries=2)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["sboms"][0]["name"], "sepa-payment-engine")
        self.assertNotIn("_id", payload["sboms"][0]["sbom"])

    def test_fetch_sboms_accepts_raw_cyclonedx_documents(self):
        fake_client = _FakeMongoClient(
            {"custom_db": _FakeDatabase({"custom_sboms": _FakeCollection(docs=[SAMPLE_RAW_MONGO_DOC])})}
        )
        with patch.object(mongo_store, "create_mongo_client", return_value=fake_client):
            payload = ms.fetch_sboms(
                mongo_uri="mongodb://mongo:27017",
                db_name="custom_db",
                collection_name="custom_sboms",
            )
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["sboms"][0]["sbom"]["bomFormat"], "CycloneDX")

    def test_fetch_sboms_does_not_retry_non_retryable_error(self):
        with patch.object(mongo_store, "create_mongo_client", side_effect=ValueError("invalid uri")) as mocked:
            with self.assertRaises(RuntimeError):
                ms.fetch_sboms(timeout=10, retries=3)
        self.assertEqual(mocked.call_count, 1)

    def test_match_cves_against_sboms_extracts_full_sbom_context(self):
        with patch.object(ms, "fetch_sboms", return_value=SAMPLE_API_PAYLOAD):
            report = ms.match_cves_against_sboms(SAMPLE_ADVISORIES, db_name="bank_sec", collection_name="sboms")
        self.assertEqual(report["summary"]["applications"], 1)
        self.assertEqual(report["summary"]["matches"], 1)
        self.assertEqual(report["input_files"]["software"], "mongodb://bank_sec/sboms")
        sw = report["matches"][0]["software"]
        self.assertEqual(sw["business_process"], "Payments & Transaction Processing")
        self.assertEqual(sw["maintenance_window"], "Saturday 22:00-02:00 Europe/Berlin")
        self.assertEqual(sw["owner_team"], "Team Zahlungsverkehr")
        self.assertFalse(sw["internet_facing"])

    def test_cli_matches_cve_json_and_writes_output(self):
        with TemporaryDirectory() as tmp:
            cve_path = Path(tmp) / "cve.json"
            out_path = Path(tmp) / "matches.json"
            cve_path.write_text(json.dumps(SAMPLE_ADVISORIES), encoding="utf-8")
            with patch.dict(os.environ, {}, clear=True), \
                 patch.object(ms, "fetch_sboms", return_value=SAMPLE_API_PAYLOAD) as mocked_sboms:
                rc = ms.main([
                    str(cve_path),
                    str(out_path),
                    "--mongo-uri", "mongodb://mongo:27017",
                    "--mongo-db", "sec_db",
                    "--sbom-collection", "app_sboms",
                ])
            self.assertEqual(rc, 0)
            mocked_sboms.assert_called_once_with(
                mongo_uri="mongodb://mongo:27017",
                db_name="sec_db",
                collection_name="app_sboms",
                timeout=ms.DEFAULT_MONGO_TIMEOUT,
                retries=3,
            )
            report = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(report["input_files"], {"software": "mongodb://sec_db/app_sboms", "cves": "cve.json"})
            self.assertEqual(report["summary"]["matches"], 1)


if __name__ == "__main__":
    unittest.main()
