from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class AgentRole(str, Enum):
    SUPERVISOR = "supervisor"
    SQL_ANALYST = "sql_analyst"
    POLICY_AUDITOR = "policy_auditor"
    REMEDIATION_OPS = "remediation_ops"


class RunStatus(str, Enum):
    COMPLETED = "completed"
    AWAITING_HITL = "awaiting_hitl"
    BLOCKED = "blocked"
    FAILED = "failed"


class DecisionAction(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_HITL = "require_hitl"


class MCPToolSpec(BaseModel):
    name: str
    description: str
    allowed_roles: List[AgentRole]
    requires_hitl: bool = False
    max_timeout_ms: int = 2000


class ToolCallRequest(BaseModel):
    tool_name: str
    caller_role: AgentRole
    arguments: Dict[str, Any] = Field(default_factory=dict)


class ToolCallDecision(BaseModel):
    action: DecisionAction
    reason: str
    sanitized_arguments: Dict[str, Any] = Field(default_factory=dict)
    risk_flags: List[str] = Field(default_factory=list)


class AgentStepTrace(BaseModel):
    span_id: str
    parent_span_id: Optional[str] = None
    agent_role: AgentRole
    step_name: str
    tool_name: Optional[str] = None
    decision: Optional[DecisionAction] = None
    status: str
    latency_ms: float
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    detail: Dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class WorkflowRequest(BaseModel):
    objective: str = Field(..., min_length=3, max_length=1000)
    idempotency_key: Optional[str] = None
    simulate_failure_tool: Optional[str] = None


class WorkflowRun(BaseModel):
    run_id: str
    idempotency_key: Optional[str] = None
    objective: str
    status: RunStatus
    routing_tier: str = "deterministic-fast"
    replayed_from_cache: bool = False
    pending_approval_id: Optional[str] = None
    summary: str = ""
    findings: List[Dict[str, Any]] = Field(default_factory=list)
    security_blocks: List[str] = Field(default_factory=list)
    traces: List[AgentStepTrace] = Field(default_factory=list)
    total_latency_ms: float = 0.0
    total_tokens: int = 0
    total_cost_usd: float = 0.0
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class HITLApprovalRecord(BaseModel):
    approval_id: str
    run_id: str
    tool_name: str
    caller_role: AgentRole
    arguments: Dict[str, Any]
    reason: str
    status: str = "pending"  # pending | approved | rejected
    reviewer_note: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    resolved_at: Optional[str] = None


class HITLResolutionRequest(BaseModel):
    reviewer_note: str = "Approved by operator"
