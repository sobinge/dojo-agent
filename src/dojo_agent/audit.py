from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS triage_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task TEXT NOT NULL,
    finding_id INTEGER,
    test_id INTEGER,
    model TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    input_hash TEXT NOT NULL,
    output_json TEXT NOT NULL,
    confidence REAL NOT NULL,
    threshold REAL NOT NULL,
    applied INTEGER NOT NULL DEFAULT 0,
    needs_review INTEGER NOT NULL DEFAULT 0,
    human_label TEXT,
    retrieved_json TEXT,
    created_at TEXT NOT NULL,
    resolved_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_triage_audit_task ON triage_audit(task);
CREATE INDEX IF NOT EXISTS idx_triage_audit_pending ON triage_audit(needs_review, human_label);
"""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class AuditStore:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path)
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(SCHEMA)
        self._migrate()
        self.connection.commit()

    def _migrate(self) -> None:
        columns = {
            row["name"]
            for row in self.connection.execute("PRAGMA table_info(triage_audit)").fetchall()
        }
        if "retrieved_json" not in columns:
            self.connection.execute("ALTER TABLE triage_audit ADD COLUMN retrieved_json TEXT")

    def close(self) -> None:
        self.connection.close()

    def record(
        self,
        *,
        task: str,
        model: str,
        prompt_version: str,
        input_hash: str,
        output: dict[str, Any],
        confidence: float,
        threshold: float,
        applied: bool,
        needs_review: bool,
        finding_id: int | None = None,
        test_id: int | None = None,
        retrieved: list[dict[str, Any]] | None = None,
    ) -> int:
        cursor = self.connection.execute(
            """
            INSERT INTO triage_audit (
                task, finding_id, test_id, model, prompt_version, input_hash,
                output_json, confidence, threshold, applied, needs_review,
                retrieved_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                task,
                finding_id,
                test_id,
                model,
                prompt_version,
                input_hash,
                json.dumps(output, ensure_ascii=False, sort_keys=True),
                float(confidence),
                float(threshold),
                int(applied),
                int(needs_review),
                json.dumps(retrieved or [], ensure_ascii=False),
                _now(),
            ),
        )
        self.connection.commit()
        return int(cursor.lastrowid)

    def get(self, audit_id: int) -> dict[str, Any] | None:
        row = self.connection.execute(
            "SELECT * FROM triage_audit WHERE id = ?", (audit_id,),
        ).fetchone()
        return self._row_to_dict(row) if row else None

    def pending(self, task: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if task:
            rows = self.connection.execute(
                "SELECT * FROM triage_audit WHERE needs_review = 1 AND human_label IS NULL "
                "AND task = ? ORDER BY id DESC LIMIT ?",
                (task, limit),
            ).fetchall()
        else:
            rows = self.connection.execute(
                "SELECT * FROM triage_audit WHERE needs_review = 1 AND human_label IS NULL "
                "ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def resolve(self, audit_id: int, human_label: str) -> dict[str, Any]:
        row = self.get(audit_id)
        if row is None:
            raise KeyError(f"audit id not found: {audit_id}")
        allowed = {"fp", "not_fp"} if row["task"] == "false_positive" else {"agree", "disagree"}
        if human_label not in allowed:
            raise ValueError(
                f"label {human_label!r} is invalid for task {row['task']}; "
                f"expected one of {sorted(allowed)}",
            )
        self.connection.execute(
            "UPDATE triage_audit SET human_label = ?, resolved_at = ? WHERE id = ?",
            (human_label, _now(), audit_id),
        )
        self.connection.commit()
        updated = self.get(audit_id)
        assert updated is not None
        return updated

    def unresolved(self, task: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if task:
            rows = self.connection.execute(
                "SELECT * FROM triage_audit WHERE human_label IS NULL AND task = ? "
                "ORDER BY id DESC LIMIT ?",
                (task, limit),
            ).fetchall()
        else:
            rows = self.connection.execute(
                "SELECT * FROM triage_audit WHERE human_label IS NULL ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def disagreements(self, task: str) -> list[dict[str, Any]]:
        """Rows where the LLM conclusion and the human label disagree."""
        result: list[dict[str, Any]] = []
        for row in self.rows(task):
            label = row.get("human_label")
            if not label:
                continue
            if task == "false_positive":
                if label not in {"fp", "not_fp"}:
                    continue
                llm_fp = bool(row["output"].get("is_false_positive"))
                if llm_fp != (label == "fp"):
                    result.append(row)
            elif label == "disagree":
                result.append(row)
        return result

    def rows(self, task: str | None = None) -> list[dict[str, Any]]:
        if task:
            rows = self.connection.execute(
                "SELECT * FROM triage_audit WHERE task = ? ORDER BY id", (task,),
            ).fetchall()
        else:
            rows = self.connection.execute("SELECT * FROM triage_audit ORDER BY id").fetchall()
        return [self._row_to_dict(row) for row in rows]

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["output"] = json.loads(data.pop("output_json"))
        data["retrieved"] = json.loads(data.pop("retrieved_json") or "[]")
        data["applied"] = bool(data["applied"])
        data["needs_review"] = bool(data["needs_review"])
        return data
