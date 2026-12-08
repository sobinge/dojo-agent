import tempfile
import unittest
from pathlib import Path

from dojo_agent.audit import AuditStore
from dojo_agent.metrics import compute_metrics


class AuditMetricsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AuditStore(Path(self.tmp.name) / "audit.db")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _record(
        self,
        task,
        output,
        confidence,
        needs_review=False,
        applied=False,
        retrieved=None,
    ):
        return self.store.record(
            task=task,
            finding_id=1,
            test_id=None,
            model="fake",
            prompt_version="v1",
            input_hash="hash",
            output=output,
            confidence=confidence,
            threshold=0.6,
            applied=applied,
            needs_review=needs_review,
            retrieved=retrieved,
        )

    def test_false_positive_metrics(self):
        self._record("false_positive", {"is_false_positive": True}, 0.9, applied=True)
        self._record("false_positive", {"is_false_positive": False}, 0.8)
        self._record("false_positive", {"is_false_positive": False}, 0.7)
        pending_id = self._record(
            "false_positive",
            {"is_false_positive": True},
            0.4,
            needs_review=True,
        )

        self.store.resolve(1, "fp")
        self.store.resolve(2, "fp")
        self.store.resolve(3, "not_fp")

        summary = compute_metrics(self.store.rows())
        fp = summary["by_task"]["false_positive"]
        self.assertEqual(summary["total"], 4)
        self.assertEqual(summary["resolved"], 3)
        self.assertEqual(summary["pending"], 1)
        self.assertEqual(summary["applied"], 1)
        self.assertEqual(fp["accuracy"], 0.6667)
        self.assertEqual(fp["fp_miss_rate"], 0.5)

        pending = self.store.pending()
        self.assertEqual([row["id"] for row in pending], [pending_id])

        self.store.resolve(pending_id, "fp")
        self.assertEqual(self.store.pending(), [])

    def test_judgement_metrics_for_other_tasks(self):
        self._record("analysis", {"confidence": 0.9}, 0.9)
        self._record("analysis", {"confidence": 0.9}, 0.9)
        self.store.resolve(1, "agree")
        self.store.resolve(2, "disagree")

        summary = compute_metrics(self.store.rows(task="analysis"))
        self.assertEqual(summary["by_task"]["analysis"]["accuracy"], 0.5)

    def test_disagreements(self):
        self._record("false_positive", {"is_false_positive": True}, 0.9)
        self._record("false_positive", {"is_false_positive": False}, 0.9)
        self._record("false_positive", {"is_false_positive": True}, 0.9)
        self.store.resolve(1, "not_fp")
        self.store.resolve(2, "fp")
        self.store.resolve(3, "fp")

        rows = self.store.disagreements("false_positive")
        self.assertEqual([row["id"] for row in rows], [1, 2])

    def test_resolve_validates_label_against_task(self):
        self._record("analysis", {"confidence": 0.9}, 0.9)
        with self.assertRaises(ValueError):
            self.store.resolve(1, "fp")

        self._record("false_positive", {"is_false_positive": True}, 0.9)
        with self.assertRaises(ValueError):
            self.store.resolve(2, "agree")

    def test_unresolved_includes_high_confidence_records(self):
        self._record("analysis", {"confidence": 0.9}, 0.9)
        self.assertEqual(self.store.pending(), [])
        self.assertEqual(len(self.store.unresolved()), 1)

    def test_retrieved_context_round_trip(self):
        self._record(
            "analysis",
            {"confidence": 0.9},
            0.9,
            retrieved=[{"source": "cdn.md", "title": "CDN", "score": 1.2}],
        )
        row = self.store.rows(task="analysis")[0]
        self.assertEqual(row["retrieved"][0]["source"], "cdn.md")

    def test_unknown_audit_id(self):
        with self.assertRaises(KeyError):
            self.store.resolve(999, "agree")


if __name__ == "__main__":
    unittest.main()
