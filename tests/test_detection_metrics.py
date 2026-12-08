import unittest

from dojo_agent.detection_metrics import (
    classify_test_type,
    compute_detection_metrics,
    render_dashboard,
)

FINDINGS = [
    {
        "id": 1,
        "active": True,
        "false_p": False,
        "duplicate": False,
        "is_mitigated": False,
        "severity": "High",
        "test_type_name": "Semgrep JSON Report",
        "date": "2026-01-01",
        "created": "2026-01-01T10:00:00Z",
    },
    {
        "id": 2,
        "active": False,
        "false_p": True,
        "duplicate": False,
        "is_mitigated": True,
        "mitigated": "2026-01-03T00:00:00Z",
        "severity": "Low",
        "test_type_name": "Trivy Scan",
        "date": "2026-01-01",
        "created": "2026-01-01T10:00:00Z",
    },
    {
        "id": 3,
        "active": False,
        "false_p": False,
        "duplicate": True,
        "is_mitigated": False,
        "severity": "Medium",
        "test_type_name": "ZAP Scan",
        "date": "2026-01-01",
        "created": "2026-01-01T10:00:00Z",
    },
    {
        "id": 4,
        "active": False,
        "false_p": False,
        "duplicate": False,
        "is_mitigated": True,
        "mitigated": "2026-01-04T00:00:00Z",
        "severity": "High",
        "test_type_name": "Dependency Track Finding Packaging Format (FPF) Export",
        "date": "2026-01-01",
        "created": "2026-01-01T10:00:00Z",
    },
]

PRODUCTS = [{"id": 1}, {"id": 2}]
ENGAGEMENTS = [{"id": 10, "product": 1}, {"id": 11, "product": 2}]
TESTS = [{"id": 100, "engagement": 10}]


class DetectionMetricsTests(unittest.TestCase):
    def test_classify_test_type(self):
        self.assertEqual(classify_test_type("Semgrep JSON Report"), "SAST")
        self.assertEqual(classify_test_type("ZAP Scan"), "DAST")
        self.assertEqual(classify_test_type("Trivy Scan"), "SCA")
        self.assertEqual(classify_test_type("Burp API scan"), "API")
        self.assertEqual(classify_test_type("Unknown Tool"), "Other")

    def test_compute_metrics(self):
        metrics = compute_detection_metrics(FINDINGS, PRODUCTS, TESTS, ENGAGEMENTS)
        self.assertEqual(metrics["assets"]["total"], 2)
        self.assertEqual(metrics["assets"]["scanned"], 1)
        self.assertEqual(metrics["assets"]["coverage"], 0.5)
        self.assertEqual(metrics["findings"]["total"], 4)
        self.assertEqual(metrics["findings"]["false_positive"], 1)
        self.assertEqual(metrics["findings"]["false_positive_rate"], 0.25)
        self.assertEqual(metrics["findings"]["duplicate_rate"], 0.25)
        self.assertEqual(metrics["mttr_days"]["average"], 3.0)
        self.assertEqual(metrics["mttr_days"]["sample"], 1)
        self.assertEqual(metrics["tools"]["category_coverage"], 0.75)
        self.assertIn("SAST", metrics["tools"]["categories"])
        self.assertIn("SCA", metrics["tools"]["categories"])
        self.assertIn("DAST", metrics["tools"]["categories"])

    def test_render_dashboard(self):
        html = render_dashboard(compute_detection_metrics(FINDINGS, PRODUCTS, TESTS, ENGAGEMENTS))
        self.assertIn("Detection Metrics", html)
        self.assertIn("50.0%", html)
        self.assertIn("25.0%", html)
        self.assertIn("3.0", html)


if __name__ == "__main__":
    unittest.main()
