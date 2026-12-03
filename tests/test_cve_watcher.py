from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import patch

import cve_watcher as cw


class CveWatcherTests(unittest.TestCase):
    def test_euvd_epss_percentage_below_one_is_scaled_correctly(self):
        item = {
            "id": "EUVD-2026-1",
            "aliases": "CVE-2026-133311\nCVE-2026-133311",
            "baseScore": 5.9,
            "baseScoreVector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "epss": 0.99,
            "enisaIdVendor": [{"vendor": {"name": "Example"}}],
            "enisaIdProduct": [
                {"product": {"name": "Widget"}, "product_version": "1.0"},
                {"product": {"name": "Widget"}, "product_version": "2.0"},
                {"product": {"name": "n/a"}, "product_version": "n/a"},
            ],
        }
        adv = cw._parse_euvd_item(item, is_exploited=False)
        self.assertEqual(adv.epss_score, 0.0099)
        self.assertEqual(adv.related_cves, [])
        self.assertEqual(len(adv.affected), 1)
        self.assertEqual(adv.affected[0].versions, ["1.0", "2.0"])

    def test_euvd_epss_is_updated_by_first_org_with_percentile(self):
        adv = cw.Advisory(cve_id="CVE-2026-133311", source="EUVD", epss_score=0.0101, epss_percentile=None)
        fake_resp = {"data": [{"cve": "CVE-2026-133311", "epss": "0.0099", "percentile": "0.75"}]}
        with patch.object(cw, "http_get_json", return_value=fake_resp):
            cw.enrich_epss([adv])
        self.assertEqual(adv.epss_score, 0.0099)
        self.assertEqual(adv.epss_percentile, 0.75)

    def test_enrich_epss_skips_malformed_entries(self):
        adv = cw.Advisory(cve_id="CVE-2026-0002", source="NVD")
        fake_resp = {
            "data": [
                {"cve": "CVE-2026-0001", "epss": None, "percentile": None},
                {"cve": "CVE-2026-0002", "epss": "0.1234", "percentile": "0.88"},
            ]
        }
        with patch.object(cw, "http_get_json", return_value=fake_resp):
            cw.enrich_epss([adv])
        self.assertEqual(adv.epss_score, 0.1234)
        self.assertEqual(adv.epss_percentile, 0.88)

    def test_nvd_skips_non_vulnerable_cpes_unescapes_and_keeps_open_lower_bound(self):
        cve = {
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": r"cpe:2.3:a:siemens:opcenter_rd\&l:*:*:*:*:*:*:*:*",
                                    "versionStartIncluding": "2.0",
                                },
                                {
                                    "vulnerable": False,
                                    "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*",
                                },
                                {
                                    "vulnerable": True,
                                    "criteria": r"cpe:2.3:a:acme:foo\:bar:1.2:*:*:*:*:*:*:*",
                                },
                            ]
                        }
                    ]
                }
            ]
        }
        products = cw._parse_nvd_products(cve)
        self.assertEqual(len(products), 2)
        self.assertEqual(products[0].vendor, "Siemens")
        self.assertEqual(products[0].name, "Opcenter Rd&L")
        self.assertEqual(products[0].versions, [">= 2.0"])
        self.assertEqual(products[1].name, "Foo:Bar")
        self.assertEqual(products[1].versions, ["= 1.2"])

    def test_kev_date_cutoff_keeps_today_and_does_not_put_action_in_versions(self):
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        old_day = (datetime.now(timezone.utc) - timedelta(days=5)).strftime("%Y-%m-%d")
        fake_catalog = {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2026-1001",
                    "vendorProject": "OSGeo",
                    "product": "GeoServer",
                    "dateAdded": today,
                    "shortDescription": "Test KEV entry",
                    "requiredAction": "Apply vendor mitigations immediately.",
                },
                {
                    "cveID": "CVE-2026-1002",
                    "vendorProject": "OldVendor",
                    "product": "OldProduct",
                    "dateAdded": old_day,
                    "shortDescription": "Old KEV entry",
                },
            ]
        }
        with patch.object(cw, "_get_kev_catalog", return_value=fake_catalog):
            advisories = cw.fetch_kev(hours=1)
        self.assertEqual([a.cve_id for a in advisories], ["CVE-2026-1001"])
        self.assertEqual(advisories[0].affected[0].versions, [])

    def test_ghsa_moderate_severity_cursor_pagination_and_zero_cvss(self):
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        old_iso = (datetime.now(timezone.utc) - timedelta(hours=48)).strftime("%Y-%m-%dT%H:%M:%SZ")
        page1 = [
            {
                "ghsa_id": "GHSA-1111-2222-3333",
                "cve_id": "CVE-2026-2001",
                "severity": "moderate",
                "updated_at": now_iso,
                "published_at": now_iso,
                "summary": "Moderate bug",
                "cvss": {"score": 0.0, "vector_string": None},
                "vulnerabilities": [
                    {"package": {"name": "demo", "ecosystem": "npm"}, "vulnerable_version_range": "< 1.2.0"},
                    {"package": {"name": "demo", "ecosystem": "npm"}, "vulnerable_version_range": "< 2.1.0"},
                ],
            }
        ]
        page2 = [
            {
                "ghsa_id": "GHSA-4444-5555-6666",
                "cve_id": "CVE-2026-2002",
                "severity": "high",
                "updated_at": old_iso,
                "published_at": old_iso,
                "summary": "Too old",
                "cvss": {"score": 7.5, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
            }
        ]
        responses = [
            (page1, {"link": '<https://api.github.com/advisories?after=cursor2>; rel="next"'}),
            (page2, {}),
        ]
        with patch.object(cw, "_http_get_json_with_headers", side_effect=responses):
            advisories = cw.fetch_ghsa(hours=24, limit=10)
        self.assertEqual(len(advisories), 1)
        self.assertEqual(advisories[0].severity, "MEDIUM")
        self.assertIsNone(advisories[0].cvss_score)
        self.assertEqual(len(advisories[0].affected), 1)
        self.assertEqual(advisories[0].affected[0].versions, ["< 1.2.0", "< 2.1.0"])

    def test_cvss4_au_metric_is_not_treated_as_cvss2_no_auth(self):
        adv = cw.Advisory(
            cve_id="CVE-2026-3001",
            source="NVD",
            cvss_score=7.2,
            cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:N",
        )
        vec = cw._parse_cvss_vector(adv.cvss_vector)
        rating, details = cw._rate_reachability(adv, vec)
        self.assertEqual(rating, "MEDIUM")
        self.assertIn("PR:H", details)
        self.assertNotIn("Au:", details)

    def test_business_process_uses_word_boundaries(self):
        false_pos = cw.Advisory(
            cve_id="CVE-2026-4001",
            source="NVD",
            description="Metrics and graphics in central knowledge embargo pipeline for various users.",
            affected=[cw.AffectedProduct(name="Bagel", vendor="ToolJet")],
        )
        rating, cat, _ = cw._rate_business_process(false_pos, {})
        self.assertEqual(rating, "UNKNOWN")
        self.assertEqual(cat, "Manual classification required")

        true_pos = cw.Advisory(
            cve_id="CVE-2026-4002",
            source="NVD",
            description="Vulnerability in SAP NetWeaver",
            affected=[cw.AffectedProduct(name="NetWeaver", vendor="SAP")],
        )
        rating2, _, details2 = cw._rate_business_process(true_pos, {})
        self.assertEqual(rating2, "CRITICAL")
        self.assertIn("sap", details2)

    def test_cve5_prefers_higher_cvss_extracts_adp_cwes_and_merges_versions(self):
        rec = {
            "cveMetadata": {"cveId": "CVE-2026-5001"},
            "containers": {
                "cna": {
                    "descriptions": [{"lang": "en", "value": "A &amp; B &#8211; test"}],
                    "metrics": [
                        {"cvssV2_0": {"baseScore": 5.0, "vectorString": "AV:N/AC:L/Au:N/C:P/I:N/A:N"}},
                        {"cvssV3_1": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseSeverity": "CRITICAL"}},
                    ],
                    "problemTypes": [{"descriptions": [{"cweId": None}]}],
                    "affected": [
                        {"vendor": "Acme", "product": "App", "versions": [{"version": "1.0", "lessThan": "1.5", "status": "affected"}]},
                        {"vendor": "Acme", "product": "App", "versions": [{"version": "2.0", "lessThanOrEqual": "2.3", "status": "affected"}]},
                    ],
                },
                "adp": [
                    {"problemTypes": [{"descriptions": [{"cweId": "CWE-78"}]}]},
                ],
            },
        }
        adv = cw._extract_cve5_record(rec)
        self.assertIsNotNone(adv)
        self.assertEqual(adv.description, "A & B – test")
        self.assertEqual(adv.cvss_score, 9.8)
        self.assertEqual(adv.cwes, ["CWE-78"])
        self.assertEqual(len(adv.affected), 1)
        self.assertEqual(adv.affected[0].versions, [">= 1.0, < 1.5", ">= 2.0, <= 2.3"])

    def test_merge_advisories_syncs_cvss_vector_merges_versions_upgrades_url_and_ssvc(self):
        kev = cw.Advisory(
            cve_id="CVE-2026-6001",
            source="CISA-KEV",
            url=cw._KEV_CATALOG_URL,
            cvss_score=7.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            epss_score=0.05,
            epss_percentile=0.80,
            ssvc_exploitation="none",
            affected=[cw.AffectedProduct(name="Core", vendor="Drupal", versions=[])],
        )
        nvd = cw.Advisory(
            cve_id="CVE-2026-6001",
            source="NVD",
            url="https://nvd.nist.gov/vuln/detail/CVE-2026-6001",
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            epss_score=0.06,
            epss_percentile=None,
            ssvc_exploitation="active",
            affected=[cw.AffectedProduct(name="Core", vendor="Drupal", versions=["< 10.6.23"])],
        )
        merged = cw.merge_advisories([kev, nvd])
        self.assertEqual(len(merged), 1)
        m = merged[0]
        self.assertEqual(m.url, "https://nvd.nist.gov/vuln/detail/CVE-2026-6001")
        self.assertEqual(m.cvss_score, 9.8)
        self.assertEqual(m.cvss_vector, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(m.epss_percentile, 0.80)
        self.assertEqual(m.ssvc_exploitation, "active")
        self.assertEqual(m.affected[0].versions, ["< 10.6.23"])

    def test_parse_iso_dt_handles_euvd_english_months_locale_independently(self):
        dt = cw._parse_iso_dt("Oct 27, 2026, 4:27:10 PM")
        self.assertEqual(dt, datetime(2026, 10, 27, 16, 27, 10, tzinfo=timezone.utc))
        dt_midnight = cw._parse_iso_dt("Dec 1, 2026, 12:00:05 AM")
        self.assertEqual(dt_midnight, datetime(2026, 12, 1, 0, 0, 5, tzinfo=timezone.utc))


if __name__ == "__main__":
    unittest.main()
