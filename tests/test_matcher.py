import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from matcher import build_aliases, find_matches, load_json, normalize, records_from


class MatchingTests(unittest.TestCase):
    def setUp(self):
        self.software = {"system_id": "S-01", "vendor": "Example", "product": "DemoServer", "version": "1.0", "owner": "Team A"}
        self.cve = {"cve_id": "CVE-2099-0001", "vendor": "Example", "product": "DemoServer", "source_url": "https://example.invalid/1"}

    def test_normalized_match_preserves_evidence_and_unknown_version_status(self):
        cve = dict(self.cve, vendor=" EXAMPLE  ", product="demoserver")
        before = copy.deepcopy((self.software, cve))
        matches = find_matches([self.software], [cve])
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["software"]["owner"], "Team A")
        self.assertEqual(matches[0]["cve"]["source_url"], self.cve["source_url"])
        self.assertEqual(matches[0]["version_status"], "not_checked")
        self.assertEqual((self.software, cve), before)

    def test_same_vendor_different_product_is_not_a_match(self):
        self.assertEqual(find_matches([self.software], [dict(self.cve, product="DemoServer Pro")]), [])

    def test_same_product_different_vendor_is_not_a_match(self):
        self.assertEqual(find_matches([self.software], [dict(self.cve, vendor="OtherVendor")]), [])

    def test_significant_punctuation_is_preserved(self):
        self.assertNotEqual(normalize("C++"), normalize("C#"))

    def test_every_system_gets_every_matching_cve(self):
        second_system = dict(self.software, system_id="S-02")
        second_cve = dict(self.cve, cve_id="CVE-2099-0002")
        matches = find_matches([self.software, second_system], [self.cve, second_cve])
        pairs = {(m["software"]["system_id"], m["cve_id"]) for m in matches}
        self.assertEqual(len(pairs), 4)

    def test_explicit_alias_on_either_side(self):
        aliases = build_aliases([{"vendor": "Example Corp.", "product": "Demo Server", "canonical_vendor": "Example", "canonical_product": "DemoServer"}])
        variant_software = dict(self.software, vendor="Example Corp.", product="Demo Server")
        variant_cve = dict(self.cve, vendor="Example Corp.", product="Demo Server")
        for software, cve in ((variant_software, self.cve), (self.software, variant_cve)):
            matches = find_matches([software], [cve], aliases)
            self.assertEqual(matches[0]["match_method"], "explicit_alias")

    def test_missing_identity_is_an_error_even_with_empty_cve_list(self):
        with self.assertRaisesRegex(ValueError, "vendor"):
            find_matches([{"system_id": "S-01", "product": "DemoServer"}], [])

    def test_missing_cve_id_or_vendor_is_an_error(self):
        with self.assertRaises(ValueError):
            find_matches([self.software], [{"cve": {"id": "CVE-2099-0001"}}])
        with self.assertRaisesRegex(ValueError, "vendor"):
            find_matches([self.software], [{"cve_id": "CVE-2099-0001", "product": "DemoServer"}])

    def test_cisa_field_names_and_wrapper(self):
        raw = {"vulnerabilities": [{"cveID": "CVE-2099-0001", "vendorProject": "Example", "product": "DemoServer", "notes": "Example reference"}]}
        matches = find_matches([self.software], records_from(raw, "vulnerabilities"))
        self.assertEqual(matches[0]["cve"]["notes"], "Example reference")

    def test_alias_chains_and_conflicts_are_rejected(self):
        first = {"vendor": "A", "product": "X", "canonical_vendor": "B", "canonical_product": "X"}
        second = {"vendor": "B", "product": "X", "canonical_vendor": "C", "canonical_product": "X"}
        with self.assertRaises(ValueError):
            build_aliases([first, second])
        with self.assertRaises(ValueError):
            build_aliases([first, dict(first, canonical_vendor="C")])

    def test_empty_lists_have_no_matches(self):
        self.assertEqual(find_matches([], []), [])

    def test_identical_aliased_keys_report_normalized_exact(self):
        aliases = build_aliases([{"vendor": "Example Corp.", "product": "Demo Server", "canonical_vendor": "Example", "canonical_product": "DemoServer"}])
        variant_software = dict(self.software, vendor="Example Corp.", product="Demo Server")
        variant_cve = dict(self.cve, vendor="Example Corp.", product="Demo Server")
        matches = find_matches([variant_software], [variant_cve], aliases)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["match_method"], "normalized_exact")

    def test_lowercase_cve_id_is_normalized_to_uppercase(self):
        cve = dict(self.cve, cve_id="cve-2099-0001")
        matches = find_matches([self.software], [cve])
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["cve_id"], "CVE-2099-0001")
        self.assertEqual(cve["cve_id"], "cve-2099-0001")

    def test_null_cve_id_falls_back_to_cisa_cveID(self):
        cve = {"cve_id": None, "cveID": "CVE-2099-0001", "vendorProject": "Example", "product": "DemoServer"}
        matches = find_matches([self.software], [cve])
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["cve_id"], "CVE-2099-0001")

    def test_non_dict_aliases_raises_value_error(self):
        with self.assertRaises(ValueError):
            find_matches([self.software], [self.cve], aliases=[])

    def test_load_json_rejects_nan_and_infinity(self):
        with TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text('[{"score": NaN}]', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_json(bad)


if __name__ == "__main__":
    unittest.main()
