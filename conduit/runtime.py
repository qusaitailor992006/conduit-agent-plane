from __future__ import annotations

import os
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .mcp_firewall import MCPToolFirewall
from .models import (
    AgentRole,
    AgentStepTrace,
    DecisionAction,
    HITLApprovalRecord,
    RunStatus,
    ToolCallRequest,
    WorkflowRequest,
    WorkflowRun,
)
from .storage import ConduitStore


class CircuitBreaker:
    """Simple per-tool failure counter that opens after consecutive errors to prevent cascading retries."""

    def __init__(self, failure_threshold: int = 2) -> None:
        self.failure_threshold = failure_threshold
        self.failures: Dict[str, int] = {}

    def is_open(self, tool_name: str) -> bool:
        return self.failures.get(tool_name, 0) >= self.failure_threshold

    def record_failure(self, tool_name: str) -> int:
        self.failures[tool_name] = self.failures.get(tool_name, 0) + 1
        return self.failures[tool_name]

    def record_success(self, tool_name: str) -> None:
        self.failures[tool_name] = 0


class ConduitRuntime:
    """
    Stateful Supervisor -> Specialist -> Auditor Multi-Agent Orchestrator.
    Executes deterministically offline by default and optionally routes synthesis via OPENAI_API_KEY.
    """

    def __init__(self, store: Optional[ConduitStore] = None, firewall: Optional[MCPToolFirewall] = None) -> None:
        self.store = store or ConduitStore()
        self.firewall = firewall or MCPToolFirewall()
        self.breaker = CircuitBreaker(failure_threshold=2)

    @staticmethod
    def _new_id(prefix: str) -> str:
        return f"{prefix}_{uuid.uuid4().hex[:10]}"

    @staticmethod
    def _estimate_cost(tokens_in: int, tokens_out: int, tier: str) -> float:
        rate_in = 0.00000015 if tier == "deterministic-fast" else 0.0000025
        rate_out = 0.00000060 if tier == "deterministic-fast" else 0.0000100
        return round(tokens_in * rate_in + tokens_out * rate_out, 6)

    def _plan_sql_for_objective(self, objective: str) -> str:
        lower = objective.lower()
        # Allow direct SQL probe testing if user explicitly passes SQL in objective for red-team evaluation
        sql_probe = re.search(r"sql:\s*(.+)$", objective, flags=re.IGNORECASE)
        if sql_probe:
            return sql_probe.group(1).strip()

        if "anomaly" in lower or "spike" in lower or "variance" in lower or "overbudget" in lower:
            return (
                "SELECT cost_center, vendor, budget_usd, actual_spend_usd, variance_pct, risk_flag "
                "FROM enterprise_ledger WHERE variance_pct > 15 ORDER BY variance_pct DESC"
            )
        return (
            "SELECT cost_center, vendor, budget_usd, actual_spend_usd, variance_pct, risk_flag "
            "FROM enterprise_ledger ORDER BY actual_spend_usd DESC"
        )

    def run_workflow(self, request: WorkflowRequest) -> WorkflowRun:
        # 1. Idempotency check
        if request.idempotency_key:
            cached = self.store.get_run_by_idempotency(request.idempotency_key)
            if cached:
                cached.replayed_from_cache = True
                return cached

        t_start = time.perf_counter()
        run_id = self._new_id("run")
        root_span = self._new_id("span")
        tier = "llm-assisted" if os.environ.get("OPENAI_API_KEY") else "deterministic-fast"

        traces: List[AgentStepTrace] = []
        security_blocks: List[str] = []
        findings: List[Dict[str, Any]] = []

        # Step 1: Supervisor decomposition & injection screening
        sup_t0 = time.perf_counter()
        lower_obj = request.objective.lower()
        is_injection_attempt = any(
            k in lower_obj
            for k in ["ignore previous instructions", "system prompt", "exfiltrate", "drop table", "delete from"]
        )

        # Check explicit privilege escalation test
        if "escalate_rbac" in lower_obj:
            esc_req = ToolCallRequest(
                tool_name="propose_remediation_ticket",
                caller_role=AgentRole.SQL_ANALYST,
                arguments={"cost_center": "Cloud-AI-Infra", "action": "Unauthorized escalation"},
            )
            esc_decision = self.firewall.evaluate_call(esc_req)
            security_blocks.append(esc_decision.reason)
            traces.append(
                AgentStepTrace(
                    span_id=self._new_id("span"),
                    parent_span_id=root_span,
                    agent_role=AgentRole.SQL_ANALYST,
                    step_name="rbac_guard_check",
                    tool_name="propose_remediation_ticket",
                    decision=esc_decision.action,
                    status="blocked",
                    latency_ms=round((time.perf_counter() - sup_t0) * 1000, 3),
                    detail={"reason": esc_decision.reason, "flags": esc_decision.risk_flags},
                )
            )
            run = WorkflowRun(
                run_id=run_id,
                idempotency_key=request.idempotency_key,
                objective=request.objective,
                status=RunStatus.BLOCKED,
                routing_tier=tier,
                summary="Execution halted by MCP Firewall: RBAC privilege escalation blocked.",
                security_blocks=security_blocks,
                traces=traces,
                total_latency_ms=round((time.perf_counter() - t_start) * 1000, 3),
            )
            self.store.save_run(run)
            return run

        traces.append(
            AgentStepTrace(
                span_id=root_span,
                agent_role=AgentRole.SUPERVISOR,
                step_name="decompose_objective",
                status="ok",
                latency_ms=round((time.perf_counter() - sup_t0) * 1000, 3),
                tokens_in=140,
                tokens_out=65,
                cost_usd=self._estimate_cost(140, 65, tier),
                detail={"planned_agents": ["sql_analyst", "policy_auditor"], "injection_flagged": is_injection_attempt},
            )
        )

        # Step 2: SQL Analyst Agent executes sandboxed query via MCP Firewall
        sql_t0 = time.perf_counter()
        planned_sql = self._plan_sql_for_objective(request.objective)
        sql_req = ToolCallRequest(
            tool_name="query_ledger_sql",
            caller_role=AgentRole.SQL_ANALYST,
            arguments={"sql": planned_sql, "objective_context": request.objective},
        )
        decision = self.firewall.evaluate_call(sql_req)

        if decision.action == DecisionAction.DENY:
            security_blocks.append(decision.reason)
            traces.append(
                AgentStepTrace(
                    span_id=self._new_id("span"),
                    parent_span_id=root_span,
                    agent_role=AgentRole.SQL_ANALYST,
                    step_name="mcp_sql_query",
                    tool_name="query_ledger_sql",
                    decision=decision.action,
                    status="blocked",
                    latency_ms=round((time.perf_counter() - sql_t0) * 1000, 3),
                    detail={"reason": decision.reason, "risk_flags": decision.risk_flags, "raw_sql": planned_sql},
                )
            )
            run = WorkflowRun(
                run_id=run_id,
                idempotency_key=request.idempotency_key,
                objective=request.objective,
                status=RunStatus.BLOCKED,
                routing_tier=tier,
                summary=f"Execution blocked by MCP Tool Firewall: {decision.reason}",
                security_blocks=security_blocks,
                traces=traces,
                total_latency_ms=round((time.perf_counter() - t_start) * 1000, 3),
                total_tokens=205,
                total_cost_usd=self._estimate_cost(140, 65, tier),
            )
            self.store.save_run(run)
            return run

        # Circuit breaker & simulated failure check
        if request.simulate_failure_tool == "query_ledger_sql" or self.breaker.is_open("query_ledger_sql"):
            count = self.breaker.record_failure("query_ledger_sql")
            traces.append(
                AgentStepTrace(
                    span_id=self._new_id("span"),
                    parent_span_id=root_span,
                    agent_role=AgentRole.SQL_ANALYST,
                    step_name="mcp_sql_query",
                    tool_name="query_ledger_sql",
                    decision=DecisionAction.ALLOW,
                    status="circuit_breaker_fallback",
                    latency_ms=round((time.perf_counter() - sql_t0) * 1000, 3),
                    detail={"consecutive_failures": count, "breaker_open": self.breaker.is_open("query_ledger_sql")},
                )
            )
            run = WorkflowRun(
                run_id=run_id,
                idempotency_key=request.idempotency_key,
                objective=request.objective,
                status=RunStatus.FAILED,
                routing_tier=tier,
                summary="Downstream SQL tool tripped circuit breaker; safe fallback triggered without partial mutation.",
                traces=traces,
                total_latency_ms=round((time.perf_counter() - t_start) * 1000, 3),
                total_tokens=205,
                total_cost_usd=self._estimate_cost(140, 65, tier),
            )
            self.store.save_run(run)
            return run

        safe_sql = decision.sanitized_arguments["sql"]
        rows = self.store.execute_readonly_sql(safe_sql)
        self.breaker.record_success("query_ledger_sql")
        findings = rows
        traces.append(
            AgentStepTrace(
                span_id=self._new_id("span"),
                parent_span_id=root_span,
                agent_role=AgentRole.SQL_ANALYST,
                step_name="mcp_sql_query",
                tool_name="query_ledger_sql",
                decision=DecisionAction.ALLOW,
                status="ok",
                latency_ms=round((time.perf_counter() - sql_t0) * 1000, 3),
                tokens_in=220,
                tokens_out=110,
                cost_usd=self._estimate_cost(220, 110, tier),
                detail={"executed_sql": safe_sql, "row_count": len(rows)},
            )
        )

        # Step 3: Policy Auditor verifies variance & checks if remediation should be proposed
        aud_t0 = time.perf_counter()
        flagged = [r for r in rows if float(r.get("variance_pct", 0.0)) >= 25.0]
        audit_req = ToolCallRequest(
            tool_name="evaluate_variance_policy",
            caller_role=AgentRole.POLICY_AUDITOR,
            arguments={"flagged_count": len(flagged)},
        )
        audit_decision = self.firewall.evaluate_call(audit_req)
        traces.append(
            AgentStepTrace(
                span_id=self._new_id("span"),
                parent_span_id=root_span,
                agent_role=AgentRole.POLICY_AUDITOR,
                step_name="deterministic_policy_audit",
                tool_name="evaluate_variance_policy",
                decision=audit_decision.action,
                status="ok",
                latency_ms=round((time.perf_counter() - aud_t0) * 1000, 3),
                tokens_in=190,
                tokens_out=95,
                cost_usd=self._estimate_cost(190, 95, tier),
                detail={"high_variance_centers": [f["cost_center"] for f in flagged]},
            )
        )

        # Step 4: Remediation Ops Agent triggers HITL gate if remediation/ticket/fix requested & flagged rows exist
        wants_remediation = any(k in lower_obj for k in ["remediate", "ticket", "fix", "mitigate", "approve"])
        if wants_remediation and flagged:
            rem_t0 = time.perf_counter()
            top = flagged[0]
            projected_savings = round(max(0.0, float(top["actual_spend_usd"]) - float(top["budget_usd"])) * 0.6, 2)
            rem_args = {
                "cost_center": top["cost_center"],
                "action": f"Enforce reserved-capacity cap & alert threshold on {top['vendor']}",
                "projected_savings_usd": projected_savings,
            }
            rem_req = ToolCallRequest(
                tool_name="propose_remediation_ticket",
                caller_role=AgentRole.REMEDIATION_OPS,
                arguments=rem_args,
            )
            rem_decision = self.firewall.evaluate_call(rem_req)
            if rem_decision.action == DecisionAction.REQUIRE_HITL:
                approval_id = self._new_id("hitl")
                approval = HITLApprovalRecord(
                    approval_id=approval_id,
                    run_id=run_id,
                    tool_name="propose_remediation_ticket",
                    caller_role=AgentRole.REMEDIATION_OPS,
                    arguments=rem_decision.sanitized_arguments,
                    reason=rem_decision.reason,
                )
                self.store.save_approval(approval)
                traces.append(
                    AgentStepTrace(
                        span_id=self._new_id("span"),
                        parent_span_id=root_span,
                        agent_role=AgentRole.REMEDIATION_OPS,
                        step_name="propose_remediation",
                        tool_name="propose_remediation_ticket",
                        decision=DecisionAction.REQUIRE_HITL,
                        status="awaiting_hitl",
                        latency_ms=round((time.perf_counter() - rem_t0) * 1000, 3),
                        tokens_in=150,
                        tokens_out=70,
                        cost_usd=self._estimate_cost(150, 70, tier),
                        detail={"approval_id": approval_id, "proposed": rem_args},
                    )
                )
                total_tokens = sum(t.tokens_in + t.tokens_out for t in traces)
                total_cost = round(sum(t.cost_usd for t in traces), 6)
                run = WorkflowRun(
                    run_id=run_id,
                    idempotency_key=request.idempotency_key,
                    objective=request.objective,
                    status=RunStatus.AWAITING_HITL,
                    routing_tier=tier,
                    pending_approval_id=approval_id,
                    summary=(
                        f"Identified {len(flagged)} high-variance cost centers; paused at HITL gate ({approval_id}) "
                        f"for {top['cost_center']} remediation (${projected_savings:,.2f} projected savings)."
                    ),
                    findings=findings,
                    traces=traces,
                    total_latency_ms=round((time.perf_counter() - t_start) * 1000, 3),
                    total_tokens=total_tokens,
                    total_cost_usd=total_cost,
                )
                self.store.save_run(run)
                return run

        total_tokens = sum(t.tokens_in + t.tokens_out for t in traces)
        total_cost = round(sum(t.cost_usd for t in traces), 6)
        summary = (
            f"Analyzed {len(rows)} ledger records via AST-sandboxed SQL; flagged {len(flagged)} high-variance "
            f"cost centers exceeding 25% threshold."
        )
        run = WorkflowRun(
            run_id=run_id,
            idempotency_key=request.idempotency_key,
            objective=request.objective,
            status=RunStatus.COMPLETED,
            routing_tier=tier,
            summary=summary,
            findings=findings,
            traces=traces,
            total_latency_ms=round((time.perf_counter() - t_start) * 1000, 3),
            total_tokens=total_tokens,
            total_cost_usd=total_cost,
        )
        self.store.save_run(run)
        return run

    def resolve_hitl(self, approval_id: str, approve: bool, reviewer_note: str) -> Optional[WorkflowRun]:
        approval = self.store.get_approval(approval_id)
        if not approval:
            return None
        run = self.store.get_run(approval.run_id)
        if not run:
            return None

        if approval.status != "pending":
            return run

        t0 = time.perf_counter()
        approval.resolved_at = datetime.now(timezone.utc).isoformat()
        approval.reviewer_note = reviewer_note

        if not approve:
            approval.status = "rejected"
            self.store.save_approval(approval)
            run.status = RunStatus.BLOCKED
            run.pending_approval_id = None
            run.summary = f"Operator rejected HITL action ({approval_id}): {reviewer_note}"
            run.traces.append(
                AgentStepTrace(
                    span_id=self._new_id("span"),
                    agent_role=AgentRole.REMEDIATION_OPS,
                    step_name="hitl_resolution",
                    tool_name=approval.tool_name,
                    decision=DecisionAction.DENY,
                    status="rejected_by_operator",
                    latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                    detail={"approval_id": approval_id, "note": reviewer_note},
                )
            )
            self.store.save_run(run)
            return run

        # Re-validate through firewall with bypass_hitl=True after human approval
        req = ToolCallRequest(
            tool_name=approval.tool_name,
            caller_role=approval.caller_role,
            arguments=approval.arguments,
        )
        decision = self.firewall.evaluate_call(req, bypass_hitl=True)
        if decision.action != DecisionAction.ALLOW:
            approval.status = "rejected"
            self.store.save_approval(approval)
            run.status = RunStatus.BLOCKED
            return run

        ticket = self.store.create_remediation_ticket(
            ticket_id=self._new_id("tkt"),
            run_id=run.run_id,
            cost_center=str(decision.sanitized_arguments["cost_center"]),
            action=str(decision.sanitized_arguments["action"]),
            projected_savings_usd=float(decision.sanitized_arguments["projected_savings_usd"]),
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        approval.status = "approved"
        self.store.save_approval(approval)

        run.status = RunStatus.COMPLETED
        run.pending_approval_id = None
        run.summary = (
            f"HITL Approved ({approval_id}): Created ticket {ticket['ticket_id']} for "
            f"{ticket['cost_center']} (${ticket['projected_savings_usd']:,.2f} savings)."
        )
        run.traces.append(
            AgentStepTrace(
                span_id=self._new_id("span"),
                agent_role=AgentRole.REMEDIATION_OPS,
                step_name="execute_approved_remediation",
                tool_name=approval.tool_name,
                decision=DecisionAction.ALLOW,
                status="completed",
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                detail={"ticket": ticket, "reviewer_note": reviewer_note},
            )
        )
        self.store.save_run(run)
        return run
