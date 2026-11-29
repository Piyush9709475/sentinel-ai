"""SQLite-backed security audit and human approval persistence."""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from modules.policy_config import POLICY_DEFAULTS, validate_policy_settings


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB_PATH = Path(
    os.getenv("SENTINEL_DB_PATH") or str(PROJECT_ROOT / "data" / "sentinel.db")
)


class AuditStore:
    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(str(self.db_path), timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 10000")
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    recipient TEXT,
                    decision TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    reason TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    reviewer_decision TEXT
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    log_id INTEGER NOT NULL REFERENCES audit_logs(id),
                    request_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    created_at TEXT NOT NULL,
                    reviewer TEXT,
                    reviewer_decision TEXT,
                    FOREIGN KEY(log_id) REFERENCES audit_logs(id)
                );
                CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);
                CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_logs(decision);
                CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);
                CREATE TABLE IF NOT EXISTS policy_settings (
                    setting_key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    updated_by TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS policy_changes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    changed_by TEXT NOT NULL,
                    old_settings_json TEXT NOT NULL,
                    new_settings_json TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                );
                """
            )
            now = datetime.now(timezone.utc).isoformat()
            connection.executemany(
                """INSERT OR IGNORE INTO policy_settings
                   (setting_key, value_json, updated_at, updated_by) VALUES (?, ?, ?, ?)""",
                [(key, json.dumps(value), now, "system-default")
                 for key, value in POLICY_DEFAULTS.items()],
            )

    def log_action(self, request: dict, decision: str, risk_score: float, reason: str) -> int:
        with self._connect() as connection:
            cursor = connection.execute(
                """INSERT INTO audit_logs
                   (agent_id, tool, action, resource, recipient, decision, risk_score, reason, timestamp)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    request.get("agent_id", "unknown"), request.get("tool", "unknown"),
                    request.get("action", "unknown"), request.get("resource", "unknown"),
                    request.get("recipient"), decision, risk_score, reason,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            return int(cursor.lastrowid)

    def queue_approval(self, log_id: int, request: dict) -> int:
        safe_request = {
            key: value for key, value in request.items() if key not in {"token", "api_key"}
        }
        with self._connect() as connection:
            cursor = connection.execute(
                "INSERT INTO approvals (log_id, request_json, created_at) VALUES (?, ?, ?)",
                (log_id, json.dumps(safe_request), datetime.now(timezone.utc).isoformat()),
            )
            return int(cursor.lastrowid)

    def pending_approvals(self) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT p.id, p.created_at, l.agent_id, l.tool, l.action, l.resource,
                          l.recipient, l.risk_score, l.reason
                   FROM approvals p JOIN audit_logs l ON l.id = p.log_id
                   WHERE p.status = 'PENDING' ORDER BY p.created_at"""
            ).fetchall()
            return [dict(row) for row in rows]

    def approval(self, approval_id: int) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                """SELECT p.*, l.agent_id, l.tool, l.action, l.resource, l.recipient,
                          l.risk_score, l.reason, l.decision, l.id AS log_id
                   FROM approvals p JOIN audit_logs l ON l.id = p.log_id WHERE p.id = ?""",
                (approval_id,),
            ).fetchone()
            if not row:
                return None
            result = dict(row)
            result["request"] = json.loads(result.pop("request_json"))
            return result

    def resolve_approval(self, approval_id: int, approved: bool, reviewer: str,
                         decision: str, reason: str, risk_score: float) -> None:
        status = "APPROVED" if approved else "REJECTED"
        reviewer_decision = "APPROVE" if approved else "REJECT"
        with self._connect() as connection:
            cursor = connection.execute(
                """UPDATE approvals SET status = ?, reviewer = ?, reviewer_decision = ?
                   WHERE id = ? AND status = 'PENDING'""",
                (status, reviewer, reviewer_decision, approval_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("This approval has already been resolved.")
            row = connection.execute(
                "SELECT log_id FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            connection.execute(
                """UPDATE audit_logs SET decision = ?, reason = ?, risk_score = ?,
                   reviewer_decision = ? WHERE id = ?""",
                (decision, reason, risk_score, reviewer_decision, row["log_id"]),
            )

    def search_logs(self, query: str = "", decision: str | None = None,
                    limit: int = 100) -> list[dict[str, Any]]:
        clauses = []
        parameters: list[Any] = []
        if query:
            pattern = f"%{query}%"
            clauses.append(
                "(agent_id LIKE ? OR tool LIKE ? OR action LIKE ? OR resource LIKE ? OR reason LIKE ?)"
            )
            parameters.extend([pattern] * 5)
        if decision:
            clauses.append("decision = ?")
            parameters.append(decision)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        parameters.append(max(1, min(int(limit), 1000)))
        with self._connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM audit_logs {where} ORDER BY id DESC LIMIT ?", parameters
            ).fetchall()
            return [dict(row) for row in rows]

    def recent_action_count(self, agent_id: str, minutes: int = 1) -> int:
        since = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
        with self._connect() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS count FROM audit_logs WHERE agent_id = ? AND timestamp >= ?",
                (agent_id, since),
            ).fetchone()
            return int(row["count"])

    def get_policy_settings(self) -> dict[str, list[str]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT setting_key, value_json FROM policy_settings"
            ).fetchall()
        stored = {row["setting_key"]: json.loads(row["value_json"]) for row in rows}
        return validate_policy_settings(stored)

    def update_policy_settings(self, settings: dict, actor: str) -> None:
        validated = validate_policy_settings(settings)
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                "SELECT setting_key, value_json FROM policy_settings"
            ).fetchall()
            old_settings = {
                row["setting_key"]: json.loads(row["value_json"]) for row in rows
            }
            old_settings = validate_policy_settings(old_settings)
            for key, value in validated.items():
                connection.execute(
                    """INSERT INTO policy_settings (setting_key, value_json, updated_at, updated_by)
                       VALUES (?, ?, ?, ?)
                       ON CONFLICT(setting_key) DO UPDATE SET value_json = excluded.value_json,
                           updated_at = excluded.updated_at, updated_by = excluded.updated_by""",
                    (key, json.dumps(value), now, actor),
                )
            if old_settings != validated:
                connection.execute(
                    """INSERT INTO policy_changes
                       (changed_by, old_settings_json, new_settings_json, timestamp)
                       VALUES (?, ?, ?, ?)""",
                    (actor, json.dumps(old_settings), json.dumps(validated), now),
                )

    def policy_change_history(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM policy_changes ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit), 200)),),
            ).fetchall()
        history = []
        for row in rows:
            item = dict(row)
            item["old_settings"] = json.loads(item.pop("old_settings_json"))
            item["new_settings"] = json.loads(item.pop("new_settings_json"))
            history.append(item)
        return history
