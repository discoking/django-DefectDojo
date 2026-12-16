import datetime as dt
from io import BytesIO

from dojo.models import Finding, Test
from dojo.tools.tenable_io_api.parser import TenableIoApiParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestTenableIoApiParser(DojoTestCase):

    def parse(self, name):
        with (get_unit_tests_scans_path("tenable_io_api") / name).open(encoding="utf-8") as testfile:
            return TenableIoApiParser().get_findings(testfile, Test())

    def test_no_vuln(self):
        self.assertEqual(0, len(self.parse("no_vuln.json")))

    def test_one_vuln(self):
        findings = self.parse("one_vuln.json")
        self.validate_locations(findings)
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual("Example Service Remote Code Execution (db-01.example.com:8443/tcp)", finding.title)
        self.assertEqual("Critical", finding.severity)
        self.assertEqual("12345", finding.vuln_id_from_tool)
        self.assertIsNone(finding.service, "service is an import scope, not a port")
        self.assertEqual(["CVE-2024-1111", "CVE-2024-2222"], finding.unsaved_vulnerability_ids)
        self.assertEqual(9.8, finding.cvssv3_score)
        self.assertEqual("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", finding.cvssv3)
        self.assertEqual("Upgrade to version 2.0.", finding.mitigation)
        self.assertEqual(dt.date(2026, 3, 1), finding.date)
        self.assertTrue(finding.active)
        self.assertIn("The remote service is vulnerable.", finding.description)
        self.assertIn("Version 1.9 detected.", finding.description)
        self.assertIn("https://example.com/advisory", finding.references)

    def test_many_vulns(self):
        findings = self.parse("many_vulns.json")
        self.validate_locations(findings)
        self.assertEqual(3, len(findings))
        for finding in findings:
            with self.subTest(title=finding.title):
                self.assertIn(finding.severity, Finding.SEVERITIES)
                self.assertTrue(finding.vuln_id_from_tool)

        fixed = findings[1]
        self.assertEqual("SSL Certificate Expiry (192.0.2.20)", fixed.title, "port 0 means no port: nothing is appended")
        self.assertEqual("Info", fixed.severity, "an unmapped severity falls back to Info")
        self.assertFalse(fixed.active)
        self.assertTrue(fixed.is_mitigated)
        self.assertEqual([], fixed.unsaved_vulnerability_ids)
        self.assertIsNone(fixed.cvssv3, "no vector, nothing inherited from the previous record")

        reopened = findings[2]
        self.assertEqual("Host Information (unknown host)", reopened.title)
        self.assertTrue(reopened.active)
        self.assertIsNone(reopened.cvssv3_score)

    def test_wrong_format_raises(self):
        for content in (b"not json", b'{"a": 1}', b'[{"id": "x"}]'):
            with self.subTest(content=content), self.assertRaises(ValueError):
                TenableIoApiParser().get_findings(BytesIO(content), Test())
