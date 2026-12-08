import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dojo_agent.cli import build_parser
from dojo_agent.integrations import dependency_track, zap


class FakeResponse:
    def __init__(self, status_code=200, payload=None, text=""):
        self.status_code = status_code
        self.payload = payload
        self.text = text or (json.dumps(payload) if payload is not None else "")

    def json(self):
        return self.payload


class FakeSession:
    def __init__(self, response):
        self.response = response
        self.headers = {}
        self.calls = []

    def get(self, url, timeout=None):
        self.calls.append((url, self.headers.copy()))
        return self.response


class FakeDefectDojo:
    def __init__(self):
        self.calls = []

    def import_scan(self, scan_type, filename, content, **fields):
        self.calls.append((scan_type, filename, content, fields))
        return {"test_id": 1, "product_id": 1, "statistics": {"after": {"total": 2}}}


FINDINGS = [
    {
        "component": {"name": "urllib3", "version": "1.26.16"},
        "vulnerability": {"vulnId": "CVE-2023-45803", "source": "NVD", "severity": "MEDIUM"},
    },
]


class DependencyTrackTests(unittest.TestCase):
    def test_client_uses_api_key_and_returns_findings(self):
        session = FakeSession(FakeResponse(payload=FINDINGS))
        client = dependency_track.DependencyTrackClient(
            "http://dt",
            "secret",
            session=session,
        )
        findings = client.get_project_findings("project-uuid")
        self.assertEqual(findings, FINDINGS)
        self.assertEqual(session.headers["X-Api-Key"], "secret")
        self.assertTrue(session.calls[0][0].endswith("/api/v1/finding/project/project-uuid"))

    def test_build_fpf_report(self):
        report = dependency_track.build_fpf_report(FINDINGS, project_uuid="p1")
        self.assertEqual(report["findings"], FINDINGS)
        self.assertEqual(report["project"]["uuid"], "p1")

    def test_import_findings(self):
        dd = FakeDefectDojo()
        dependency_track.import_findings(
            dd,
            FINDINGS,
            product_name="DVWA",
            product_type_name="Demo",
            engagement_name="SCA",
        )
        scan_type, filename, content, fields = dd.calls[0]
        self.assertEqual(scan_type, dependency_track.SCAN_TYPE)
        self.assertEqual(filename, "dependency-track-findings.json")
        self.assertEqual(json.loads(content)["findings"], FINDINGS)
        self.assertEqual(fields["product_name"], "DVWA")
        self.assertEqual(fields["auto_create_context"], "true")


class ZapTests(unittest.TestCase):
    def test_import_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "zap.xml"
            report.write_text("<OWASPZAPReport/>", encoding="utf-8")
            dd = FakeDefectDojo()
            zap.import_report(dd, report, product_name="DVWA", product_type_name="Demo")
        scan_type, filename, content, fields = dd.calls[0]
        self.assertEqual(scan_type, "ZAP Scan")
        self.assertEqual(filename, "zap.xml")
        self.assertEqual(content, b"<OWASPZAPReport/>")
        self.assertEqual(fields["product_name"], "DVWA")

    def test_run_baseline_builds_container_command(self):
        captured = {}

        def fake_run(command, **kwargs):
            captured["command"] = command
            output = Path(command[4].split(":")[0])
            (output / "zap-baseline.xml").write_text("<OWASPZAPReport/>", encoding="utf-8")

            class Completed:
                returncode = 0

            return Completed()

        with tempfile.TemporaryDirectory() as tmp, patch(
            "dojo_agent.integrations.zap.shutil.which",
            return_value="/usr/bin/docker",
        ), patch("dojo_agent.integrations.zap.subprocess.run", side_effect=fake_run):
            report = zap.run_baseline("http://example.test", tmp)
            self.assertTrue(report.is_file())

        command = captured["command"]
        self.assertIn("zap-baseline.py", command)
        self.assertIn("-x", command)
        self.assertIn("zap-baseline.xml", command)


class CliParserTests(unittest.TestCase):
    def test_metrics(self):
        args = build_parser().parse_args(["metrics", "--product", "1", "--html", "d.html"])
        self.assertEqual(args.command, "metrics")
        self.assertEqual(args.product, 1)

    def test_sca(self):
        args = build_parser().parse_args(
            ["sca", "--file", "fpf.json", "--product-name", "DVWA"],
        )
        self.assertEqual(args.command, "sca")
        self.assertEqual(args.product_name, "DVWA")

    def test_dast(self):
        args = build_parser().parse_args(
            ["dast", "--target", "http://x", "--product-name", "DVWA"],
        )
        self.assertEqual(args.command, "dast")
        self.assertEqual(args.mode, "baseline")


if __name__ == "__main__":
    unittest.main()
