import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from pipeline import seed_sboms
from shared import mongo_store


DATA_SBOMS_DIR = Path(__file__).resolve().parent.parent / "data" / "sboms"

SAMPLE_SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "metadata": {
        "timestamp": "2026-11-27T12:00:00Z",
        "component": {
            "name": "sepa-payment-engine",
            "version": "7.1.3",
            "properties": [
                {"name": "cgi:business-process:name", "value": "Payments & Transaction Processing"},
            ],
        },
    },
    "components": [],
}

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


def _matches_query(doc, query):
    for k, expected in (query or {}).items():
        val = doc.get(k)
        if isinstance(expected, dict) and "$in" in expected:
            if val not in expected["$in"]:
                return False
        elif val != expected:
            return False
    return True


class _FakeInsertResult:
    def __init__(self, inserted_id):
        self.inserted_id = inserted_id


class _FakeCollection:
    def __init__(self, docs=None):
        self.docs = list(docs or [])
        self.indexes = []

    def find(self, query):
        return list(self.docs)

    def find_one(self, query):
        for doc in self.docs:
            if _matches_query(doc, query):
                return doc
        return None

    def find_one_and_update(self, query, update, sort=None):
        candidates = [doc for doc in self.docs if _matches_query(doc, query)]
        if not candidates:
            return None
        if sort:
            key_name, direction = sort[0]
            candidates.sort(key=lambda d: str(d.get(key_name) or ""), reverse=direction < 0)
        chosen = candidates[0]
        for k, v in (update.get("$set") or {}).items():
            chosen[k] = v
        return chosen

    def update_one(self, query, update):
        doc = self.find_one(query)
        if doc is not None:
            for k, v in (update.get("$set") or {}).items():
                doc[k] = v

    def insert_one(self, doc):
        doc["_id"] = f"id-{len(self.docs) + 1}"
        self.docs.append(doc)
        return _FakeInsertResult(doc["_id"])

    def replace_one(self, flt, doc, upsert=False):
        for idx, existing in enumerate(self.docs):
            if all(existing.get(k) == v for k, v in flt.items()):
                self.docs[idx] = doc
                return
        if upsert:
            self.docs.append(doc)

    def create_index(self, keys, **kwargs):
        self.indexes.append((keys, kwargs))


class _FakeDatabase:
    def __init__(self):
        self.collections = {}

    def __getitem__(self, name):
        return self.collections.setdefault(name, _FakeCollection())


class _FakeMongoClient:
    def __init__(self):
        self.databases = {}

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def __getitem__(self, name):
        return self.databases.setdefault(name, _FakeDatabase())


class MongoStoreAndSeedTests(unittest.TestCase):
    def test_upsert_and_fetch_sbom_roundtrip(self):
        client = _FakeMongoClient()
        with patch.object(mongo_store, "create_mongo_client", return_value=client):
            saved = mongo_store.upsert_sbom_to_mongo(SAMPLE_SBOM, db_name="test_db", collection_name="sboms")
            # Upserting same (name, version) replaces instead of duplicating
            mongo_store.upsert_sbom_to_mongo(SAMPLE_SBOM, db_name="test_db", collection_name="sboms")
            fetched = mongo_store.fetch_sboms_from_mongo(db_name="test_db", collection_name="sboms")

        self.assertEqual(saved["name"], "sepa-payment-engine")
        self.assertEqual(saved["version"], "7.1.3")
        self.assertEqual(fetched["count"], 1)
        self.assertEqual(fetched["sboms"][0]["sbom"]["bomFormat"], "CycloneDX")

    def test_save_and_fetch_reports_orders_newest_first(self):
        client = _FakeMongoClient()
        with patch.object(mongo_store, "create_mongo_client", return_value=client):
            first = mongo_store.save_report_to_mongo(
                SAMPLE_REPORT, db_name="test_db", collection_name="security_reports", filename="first.json"
            )
            second = mongo_store.save_report_to_mongo(
                SAMPLE_REPORT, db_name="test_db", collection_name="security_reports", filename="second.json"
            )
            fetched = mongo_store.fetch_reports_from_mongo(db_name="test_db", collection_name="security_reports")

        self.assertEqual(fetched["count"], 2)
        self.assertEqual(fetched["reports"][0]["name"], second["name"])
        self.assertEqual(fetched["reports"][1]["name"], first["name"])
        self.assertEqual(fetched["reports"][0]["report"]["overall_severity_level"], 4)

    def test_save_report_skips_empty_or_unchanged_duplicates_when_enabled(self):
        client = _FakeMongoClient()
        empty_report = {"overall_severity_level": 1, "executive_summary": "None", "findings": []}
        with patch.object(mongo_store, "create_mongo_client", return_value=client):
            # First empty report is saved when collection is empty
            r1 = mongo_store.save_report_to_mongo(
                empty_report, db_name="test_db", skip_empty_if_reports_exist=True, skip_if_unchanged=True
            )
            # Second empty report is skipped
            r2 = mongo_store.save_report_to_mongo(
                empty_report, db_name="test_db", skip_empty_if_reports_exist=True, skip_if_unchanged=True
            )
            # Report with findings is saved
            r3 = mongo_store.save_report_to_mongo(
                SAMPLE_REPORT, db_name="test_db", skip_empty_if_reports_exist=True, skip_if_unchanged=True
            )
            # Identical findings report is skipped
            r4 = mongo_store.save_report_to_mongo(
                SAMPLE_REPORT, db_name="test_db", skip_empty_if_reports_exist=True, skip_if_unchanged=True
            )
            fetched = mongo_store.fetch_reports_from_mongo(db_name="test_db")

        self.assertFalse(r1["skipped"])
        self.assertTrue(r2["skipped"])
        self.assertFalse(r3["skipped"])
        self.assertTrue(r4["skipped"])
        self.assertEqual(fetched["count"], 2)

    def test_seed_all_bundled_example_sboms(self):
        client = _FakeMongoClient()
        with patch.dict(os.environ, {}, clear=True), \
             patch.object(mongo_store, "create_mongo_client", return_value=client):
            results = seed_sboms.seed_sboms(DATA_SBOMS_DIR, db_name="patch_radar", collection_name="sboms")
            fetched = mongo_store.fetch_sboms_from_mongo(db_name="patch_radar", collection_name="sboms")

        self.assertEqual(len(results), 30)
        self.assertEqual(fetched["count"], 30)
        sbom_col = client["patch_radar"]["sboms"]
        self.assertTrue(any(kwargs.get("unique") for _, kwargs in sbom_col.indexes))

    def test_validate_cyclonedx_rejects_invalid_sbom(self):
        with self.assertRaises(ValueError):
            mongo_store.validate_cyclonedx_sbom({"bomFormat": "SPDX"})
        with self.assertRaises(ValueError):
            mongo_store.validate_cyclonedx_sbom({"bomFormat": "CycloneDX", "metadata": {"component": {"name": "../bad", "version": "1.0"}}})

    def test_pipeline_run_queue_lifecycle(self):
        client = _FakeMongoClient()
        with patch.object(mongo_store, "create_mongo_client", return_value=client):
            req1 = mongo_store.request_pipeline_run(db_name="test_db", hours=24, use_cache=False)
            self.assertEqual(req1["status"], "queued")
            self.assertFalse(req1["already_active"])

            # Second request while queued returns existing active job
            req2 = mongo_store.request_pipeline_run(db_name="test_db", hours=48)
            self.assertTrue(req2["already_active"])
            self.assertEqual(req2["id"], req1["id"])

            claimed = mongo_store.claim_next_pipeline_run(db_name="test_db")
            self.assertIsNotNone(claimed)
            self.assertEqual(claimed["status"], "running")
            self.assertIsNone(mongo_store.claim_next_pipeline_run(db_name="test_db"))

            mongo_store.finish_pipeline_run(
                claimed["_raw_id"],
                status="completed",
                db_name="test_db",
                summary={"matches": 25, "findings": 4},
            )
            latest = mongo_store.fetch_latest_pipeline_run(db_name="test_db")
            self.assertEqual(latest["status"], "completed")
            self.assertEqual(latest["summary"]["matches"], 25)


if __name__ == "__main__":
    unittest.main()
