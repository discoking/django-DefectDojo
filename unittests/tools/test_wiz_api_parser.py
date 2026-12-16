import datetime as dt
import json
from io import BytesIO

from dojo.models import Finding, Test
from dojo.tools.wiz_api.parser import WizApiParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestWizApiParser(DojoTestCase):

    def parse(self, name):
        with (get_unit_tests_scans_path("wiz_api") / name).open(encoding="utf-8") as testfile:
            return WizApiParser().get_findings(testfile, Test())

    def test_no_vuln(self):
        self.assertEqual(0, len(self.parse("no_vuln.json")))

    def test_one_vuln(self):
        findings = self.parse("one_vuln.json")
        self.validate_locations(findings)
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual("CVE-2024-0001 - web-01.example.com", finding.title)
        self.assertEqual("High", finding.severity)
        self.assertEqual("11111111-aaaa-4bbb-8ccc-000000000001", finding.unique_id_from_tool)
        self.assertEqual(["CVE-2024-0001"], finding.unsaved_vulnerability_ids)
        self.assertEqual("1.2.3", finding.component_version)
        self.assertTrue(finding.fix_available)
        self.assertEqual("Upgrade to 1.2.4", finding.mitigation)
        self.assertTrue(finding.known_exploited)
        self.assertEqual(8.1, finding.cvssv3_score)
        self.assertEqual(dt.date(2026, 1, 10), finding.date)
        self.assertTrue(finding.active)
        self.assertFalse(finding.is_mitigated)
        self.assertIn("AWS", finding.unsaved_tags)
        self.assertIn("**Resource:** web-01.example.com", finding.description)

    def test_many_vulns(self):
        findings = self.parse("many_vulns.json")
        self.validate_locations(findings)
        self.assertEqual(4, len(findings))
        for finding in findings:
            with self.subTest(title=finding.title):
                self.assertIn(finding.severity, Finding.SEVERITIES)
                self.assertTrue(finding.unique_id_from_tool)

        resolved = findings[1]
        self.assertEqual("Info", resolved.severity, "an unmapped severity falls back to Info")
        self.assertFalse(resolved.active)
        self.assertTrue(resolved.is_mitigated)
        self.assertEqual("CVE-2024-0002", resolved.title, "no asset: the title is the bare name")

        issue = findings[2]
        self.assertEqual("Publicly exposed storage bucket - example-bucket", issue.title)
        self.assertEqual("Critical", issue.severity)
        self.assertEqual("Block public access on the bucket.", issue.mitigation)
        self.assertIn("Payments", issue.unsaved_tags)

        bare = findings[3]
        self.assertEqual("Wiz issue", bare.title)
        self.assertEqual("Info", bare.severity)
        self.assertTrue(bare.active, "IN_PROGRESS stays active")
        self.assertIsNone(bare.mitigation, "nothing is inherited from the previous record")

    def test_wrong_format_raises(self):
        for content in (b"not json", b'{"a": 1}', b'[{"id": "x"}]'):
            with self.subTest(content=content), self.assertRaises(ValueError):
                WizApiParser().get_findings(BytesIO(content), Test())

    def test_round_trip_of_bytes_input(self):
        raw = json.dumps([{"_kind": "issue", "id": "i", "severity": "LOW"}]).encode()
        self.assertEqual(1, len(WizApiParser().get_findings(BytesIO(raw), Test())))
