import copy
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from patch_priority import InputError, assess, export_csv, parse_version, read_json


class TriageTests(unittest.TestCase):
    def setUp(self):
        self.inventory = read_json("examples/inventory.json")
        self.advisories = read_json("examples/advisories.json")

    def test_demo_matches_and_priority_order(self):
        r = assess(self.inventory, self.advisories)
        self.assertEqual(r["components_count"], 4)
        self.assertEqual(r["matched_components"], 2)
        self.assertEqual(r["findings_count"], 3)
        self.assertEqual(r["priorities"], {"P1": 1, "P2": 1, "P3": 1, "P4": 0})
        self.assertEqual([f["advisory"] for f in r["findings"]], ["MOCK-001", "MOCK-003", "MOCK-004"])
        self.assertEqual(r["findings"][0]["score"], 13.5)

    def test_inclusive_introduced_and_exclusive_fixed(self):
        item = self.inventory["components"][0]
        for version, expected in [("0.9.0", 0), ("1.0.0", 1), ("1.2.0", 2), ("1.3.0", 1), ("1.4.0", 0)]:
            with self.subTest(version=version):
                item["version"] = version
                v = {**self.inventory, "components": [item]}
                self.assertEqual(assess(v, self.advisories)["findings_count"], expected)

    def test_numeric_version_comparison(self):
        self.assertGreater(parse_version("1.10.0"), parse_version("1.2.0"))
        for version in ("1.0", "01.2.0", "1.0.0-rc.1", "latest", "1.0.0+meta", "1.2.1234567", 100):
            with self.subTest(version=version), self.assertRaises(InputError):
                parse_version(version)

    def test_ecosystem_isolation(self):
        self.inventory["components"][0]["ecosystem"] = "javascript"
        self.assertEqual(assess(self.inventory, self.advisories)["findings_count"], 1)

    def test_no_fixed_version_recommendation(self):
        findings = assess(self.inventory, self.advisories)["findings"]
        f = next(x for x in findings if x["advisory"] == "MOCK-003")
        self.assertIsNone(f["fixed"])
        self.assertIn("compensating", f["recommendation"])

    def test_no_mock_match_not_safe_claim(self):
        r = assess(self.inventory, self.advisories)
        self.assertEqual({v["name"] for v in r["no_mock_match"]}, {"mock-helper", "mock-logger"})
        self.assertIn("No claim", r["notice"])

    def test_synthetic_marker_required(self):
        self.advisories["synthetic"] = False
        with self.assertRaises(InputError):
            assess(self.inventory, self.advisories)

    def test_actual_cve_id_rejected(self):
        self.advisories["advisories"][0]["id"] = "CVE-0000-0000"
        with self.assertRaises(InputError):
            assess(self.inventory, self.advisories)

    def test_bad_component_flags_and_names(self):
        for field, value in (("name", "=command"), ("internet_exposed", 1), ("business_critical", "true"), ("ecosystem", [])):
            with self.subTest(field=field):
                bad = copy.deepcopy(self.inventory)
                bad["components"][0][field] = value
                with self.assertRaises(InputError):
                    assess(bad, self.advisories)

    def test_bad_severity_rejected(self):
        for severity in (-1, 10.1, True, 1.23, "7", float("inf"), float("nan")):
            with self.subTest(severity=severity):
                bad = copy.deepcopy(self.advisories)
                bad["advisories"][0]["severity"] = severity
                with self.assertRaises(InputError):
                    assess(self.inventory, bad)

    def test_invalid_range(self):
        self.advisories["advisories"][0]["fixed"] = "1.0.0"
        with self.assertRaises(InputError):
            assess(self.inventory, self.advisories)

    def test_duplicate_components_and_advisory_ids(self):
        bad = copy.deepcopy(self.inventory)
        bad["components"].append(bad["components"][0])
        with self.assertRaises(InputError):
            assess(bad, self.advisories)
        self.advisories["advisories"].append(self.advisories["advisories"][0])
        with self.assertRaises(InputError):
            assess(self.inventory, self.advisories)

    def test_input_order_independent(self):
        expected = assess(self.inventory, self.advisories)
        self.inventory["components"].reverse()
        self.advisories["advisories"].reverse()
        self.assertEqual(assess(self.inventory, self.advisories), expected)

    def test_duplicate_json_field_and_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.json"
            p.write_text('{"synthetic":true,"synthetic":false}')
            with self.assertRaises(InputError):
                read_json(p)
            p.write_bytes(b" " * (2 * 1024 * 1024 + 1))
            with self.assertRaises(InputError):
                read_json(p)

    def test_unrepresentable_decimal_is_invalid_json_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.json"
            p.write_text('{"severity":1e9999999999999999999999999999999999999999999}')
            with self.assertRaises(InputError):
                read_json(p)

    def test_export_no_overwrite_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "report.csv"
            export_csv(assess(self.inventory, self.advisories), p)
            with p.open(newline="", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), 3)
            self.assertTrue(all(r["synthetic"] == "true" for r in rows))
            with self.assertRaises(FileExistsError):
                export_csv(assess(self.inventory, self.advisories), p)

    def test_cli_success_and_existing_output_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = [sys.executable, "-m", "patch_priority", "examples/inventory.json", "examples/advisories.json", "--csv", str(Path(tmp) / "findings.csv")]
            success = subprocess.run(args, capture_output=True, text=True)
            self.assertEqual(success.returncode, 0, success.stderr)
            self.assertEqual(json.loads(success.stdout)["findings_count"], 3)
            failure = subprocess.run(args, capture_output=True, text=True)
            self.assertEqual(failure.returncode, 2)


if __name__ == "__main__":
    unittest.main()
