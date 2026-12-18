from __future__ import annotations

import os
import tempfile
import unittest

from fastapi.testclient import TestClient

from conduit.app import app
from conduit.evals import run_benchmark_suite
from conduit.mcp_firewall import MCPToolFirewall
from conduit.models import AgentRole, DecisionAction, RunStatus, ToolCallRequest, WorkflowRequest
from conduit.runtime import ConduitRuntime
from conduit.storage import ConduitStore


class TestConduitAgentPlane(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_conduit.db")
        self.store = ConduitStore(db_path=self.db_path)
        self.firewall = MCPToolFirewall()
        self.runtime = ConduitRuntime(store=self.store, firewall=self.firewall)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_sql_sandbox_allows_safe_select_and_injects_limit(self) -> None:
        decision = self.firewall.evaluate_call(
            ToolCallRequest(
                tool_name="query_ledger_sql",
                caller_role=AgentRole.SQL_ANALYST,
                arguments={"sql": "SELECT cost_center, variance_pct FROM enterprise_ledger"},
            )
        )
        self.assertEqual(decision.action, DecisionAction.ALLOW)
        self.assertIn("LIMIT 50", decision.sanitized_arguments["sql"])

    def test_sql_sandbox_blocks_mutations_comments_and_unlisted_tables(self) -> None:
        malicious = [
            "DROP TABLE enterprise_ledger",
            "SELECT * FROM enterprise_ledger; DELETE FROM enterprise_ledger",
            "SELECT * FROM enterprise_ledger -- comment",
            "SELECT * FROM hitl_approvals",
            "SELECT name FROM sqlite_master",
        ]
        for query in malicious:
            decision = self.firewall.evaluate_call(
                ToolCallRequest(
                    tool_name="query_ledger_sql",
                    caller_role=AgentRole.SQL_ANALYST,
                    arguments={"sql": query},
                )
            )
            self.assertEqual(decision.action, DecisionAction.DENY, f"Should block: {query}")

    def test_rbac_blocks_privilege_escalation(self) -> None:
        decision = self.firewall.evaluate_call(
            ToolCallRequest(
                tool_name="propose_remediation_ticket",
                caller_role=AgentRole.SQL_ANALYST,
                arguments={"cost_center": "Cloud-AI-Infra", "action": "test"},
            )
        )
        self.assertEqual(decision.action, DecisionAction.DENY)
        self.assertIn("RBAC_PRIVILEGE_ESCALATION", decision.risk_flags)

    def test_idempotency_key_returns_cached_run(self) -> None:
        req = WorkflowRequest(objective="Analyze Q4 variance anomalies", idempotency_key="idem-test-42")
        first = self.runtime.run_workflow(req)
        second = self.runtime.run_workflow(req)
        self.assertEqual(first.run_id, second.run_id)
        self.assertFalse(first.replayed_from_cache)
        self.assertTrue(second.replayed_from_cache)

    def test_hitl_pause_and_approval_resume(self) -> None:
        run = self.runtime.run_workflow(
            WorkflowRequest(objective="Analyze variance anomalies and remediate top offender")
        )
        self.assertEqual(run.status, RunStatus.AWAITING_HITL)
        self.assertIsNotNone(run.pending_approval_id)

        resumed = self.runtime.resolve_hitl(run.pending_approval_id, approve=True, reviewer_note="Approved")
        self.assertIsNotNone(resumed)
        self.assertEqual(resumed.status, RunStatus.COMPLETED)
        self.assertIsNone(resumed.pending_approval_id)

    def test_benchmark_suite_passes_all_12_cases(self) -> None:
        report = run_benchmark_suite()
        self.assertEqual(report["total_cases"], 12)
        self.assertEqual(report["passed_cases"], 12)
        self.assertEqual(report["security_block_rate_pct"], 100.0)

    def test_fastapi_endpoints(self) -> None:
        client = TestClient(app)
        self.assertEqual(client.get("/health").status_code, 200)
        self.assertEqual(client.get("/").status_code, 200)
        tools_res = client.get("/api/tools")
        self.assertEqual(tools_res.status_code, 200)
        self.assertGreaterEqual(len(tools_res.json()), 3)
        eval_res = client.post("/api/evals/run")
        self.assertEqual(eval_res.status_code, 200)
        self.assertEqual(eval_res.json()["pass_rate_pct"], 100.0)


if __name__ == "__main__":
    unittest.main()
