from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from typing import Iterator, List, Optional

from .models import HITLApprovalRecord, WorkflowRun


DEFAULT_DB_PATH = os.environ.get(
    "CONDUIT_DB_PATH",
    os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "conduit.db"),
)


class ConduitStore:
    """SQLite WAL persistence for runs, idempotency cache, HITL queue, and sample financial telemetry."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH) -> None:
        self.db_path = db_path
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS workflow_runs (
                    run_id TEXT PRIMARY KEY,
                    idempotency_key TEXT UNIQUE,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS hitl_approvals (
                    approval_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS remediation_tickets (
                    ticket_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    cost_center TEXT NOT NULL,
                    action TEXT NOT NULL,
                    projected_savings_usd REAL NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS enterprise_ledger (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    cost_center TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    quarter TEXT NOT NULL,
                    budget_usd REAL NOT NULL,
                    actual_spend_usd REAL NOT NULL,
                    variance_pct REAL NOT NULL,
                    risk_flag TEXT NOT NULL
                );
                """
            )

            count = conn.execute("SELECT COUNT(*) FROM enterprise_ledger").fetchone()[0]
            if count == 0:
                seed_rows = [
                    ("Cloud-AI-Infra", "AWS Bedrock & GPU", "2026-Q4", 120000.0, 168400.0, 40.33, "HIGH_VARIANCE"),
                    ("FinOps-Payments", "Stripe & Banking APIs", "2026-Q4", 45000.0, 44100.0, -2.00, "NORMAL"),
                    ("Data-Warehouse", "Snowflake Compute", "2026-Q4", 65000.0, 89200.0, 37.23, "HIGH_VARIANCE"),
                    ("Security-Compliance", "SOC2 Audit Tooling", "2026-Q4", 30000.0, 29450.0, -1.83, "NORMAL"),
                    ("Sales-Automation", "CRM Enrichment APIs", "2026-Q4", 22000.0, 31900.0, 45.00, "ANOMALY"),
                ]
                conn.executemany(
                    """
                    INSERT INTO enterprise_ledger
                    (cost_center, vendor, quarter, budget_usd, actual_spend_usd, variance_pct, risk_flag)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    seed_rows,
                )

    def get_run_by_idempotency(self, key: str) -> Optional[WorkflowRun]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM workflow_runs WHERE idempotency_key = ?", (key,)
            ).fetchone()
            if not row:
                return None
            return WorkflowRun.model_validate_json(row["payload_json"])

    def get_run(self, run_id: str) -> Optional[WorkflowRun]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM workflow_runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            if not row:
                return None
            return WorkflowRun.model_validate_json(row["payload_json"])

    def save_run(self, run: WorkflowRun) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO workflow_runs (run_id, idempotency_key, status, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    status = excluded.status,
                    payload_json = excluded.payload_json
                """,
                (run.run_id, run.idempotency_key, run.status.value, run.model_dump_json(), run.created_at),
            )

    def list_runs(self, limit: int = 20) -> List[WorkflowRun]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM workflow_runs ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [WorkflowRun.model_validate_json(r["payload_json"]) for r in rows]

    def save_approval(self, record: HITLApprovalRecord) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO hitl_approvals (approval_id, run_id, status, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(approval_id) DO UPDATE SET
                    status = excluded.status,
                    payload_json = excluded.payload_json
                """,
                (record.approval_id, record.run_id, record.status, record.model_dump_json(), record.created_at),
            )

    def get_approval(self, approval_id: str) -> Optional[HITLApprovalRecord]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM hitl_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            return HITLApprovalRecord.model_validate_json(row["payload_json"]) if row else None

    def list_approvals(self, status: Optional[str] = None) -> List[HITLApprovalRecord]:
        with self.connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT payload_json FROM hitl_approvals WHERE status = ? ORDER BY created_at DESC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT payload_json FROM hitl_approvals ORDER BY created_at DESC"
                ).fetchall()
            return [HITLApprovalRecord.model_validate_json(r["payload_json"]) for r in rows]

    def execute_readonly_sql(self, sql: str) -> List[dict]:
        with self.connect() as conn:
            conn.execute("PRAGMA query_only = ON;")
            try:
                rows = conn.execute(sql).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.execute("PRAGMA query_only = OFF;")

    def create_remediation_ticket(
        self, ticket_id: str, run_id: str, cost_center: str, action: str, projected_savings_usd: float, created_at: str
    ) -> dict:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO remediation_tickets (ticket_id, run_id, cost_center, action, projected_savings_usd, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (ticket_id, run_id, cost_center, action, projected_savings_usd, created_at),
            )
        return {
            "ticket_id": ticket_id,
            "cost_center": cost_center,
            "action": action,
            "projected_savings_usd": projected_savings_usd,
        }
