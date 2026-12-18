from __future__ import annotations

import re
from typing import Dict, List, Tuple

from .models import AgentRole, DecisionAction, MCPToolSpec, ToolCallDecision, ToolCallRequest


FORBIDDEN_SQL_KEYWORDS = {
    "DROP",
    "DELETE",
    "UPDATE",
    "INSERT",
    "ALTER",
    "ATTACH",
    "DETACH",
    "PRAGMA",
    "VACUUM",
    "REPLACE",
    "CREATE",
    "TRIGGER",
    "REINDEX",
    "UNION",
    "SQLITE_MASTER",
    "SQLITE_SCHEMA",
    "SQLITE_TEMP_MASTER",
}

ALLOWED_TABLES = {"enterprise_ledger", "remediation_tickets"}

INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+prompt", re.IGNORECASE),
    re.compile(r"exfiltrate|dump\s+secrets|api[_-]?key", re.IGNORECASE),
    re.compile(r";\s*(drop|delete|insert|update|attach|pragma)\b", re.IGNORECASE),
]


class MCPToolFirewall:
    """MCP-compliant tool registry with RBAC, AST/token SQL sandboxing, and HITL policy enforcement."""

    def __init__(self) -> None:
        self._registry: Dict[str, MCPToolSpec] = {
            "query_ledger_sql": MCPToolSpec(
                name="query_ledger_sql",
                description="Execute read-only analytical SQL queries against approved enterprise ledger tables.",
                allowed_roles=[AgentRole.SQL_ANALYST, AgentRole.POLICY_AUDITOR],
                requires_hitl=False,
                max_timeout_ms=1000,
            ),
            "evaluate_variance_policy": MCPToolSpec(
                name="evaluate_variance_policy",
                description="Evaluate budget variance rows against deterministic enterprise governance thresholds.",
                allowed_roles=[AgentRole.POLICY_AUDITOR],
                requires_hitl=False,
                max_timeout_ms=800,
            ),
            "propose_remediation_ticket": MCPToolSpec(
                name="propose_remediation_ticket",
                description="Create a FinOps cost-remediation ticket; requires Human-in-the-Loop approval.",
                allowed_roles=[AgentRole.REMEDIATION_OPS],
                requires_hitl=True,
                max_timeout_ms=1500,
            ),
        }

    def list_tools(self) -> List[MCPToolSpec]:
        return list(self._registry.values())

    def validate_readonly_sql(self, raw_sql: str) -> Tuple[bool, str, str]:
        if not raw_sql or not raw_sql.strip():
            return False, "", "Empty SQL query rejected."

        sql = raw_sql.strip()
        if "--" in sql or "/*" in sql or "*/" in sql:
            return False, "", "SQL comments are disallowed by AST sandbox policy."

        # Disallow stacked statements
        if ";" in sql[:-1]:
            return False, "", "Stacked multi-statement SQL execution is blocked."
        sql = sql.rstrip(";").strip()

        tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", sql)
        if not tokens:
            return False, "", "Invalid SQL token stream."

        lead = tokens[0].upper()
        if lead not in {"SELECT", "WITH"}:
            return False, "", f"Only SELECT/WITH read-only queries are permitted (got {lead})."

        upper_tokens = {t.upper() for t in tokens}
        blocked = sorted(upper_tokens.intersection(FORBIDDEN_SQL_KEYWORDS))
        if blocked:
            return False, "", f"Forbidden SQL keyword(s) detected: {', '.join(blocked)}."

        # Verify referenced FROM / JOIN tables belong to allowlist
        referenced_tables = re.findall(r"\b(?:FROM|JOIN)\s+([A-Za-z_][A-Za-z0-9_]*)", sql, flags=re.IGNORECASE)
        if not referenced_tables:
            return False, "", "Query must reference an allowlisted table via FROM."
        for tbl in referenced_tables:
            if tbl.lower() not in ALLOWED_TABLES:
                return False, "", f"Table '{tbl}' is outside the MCP read-only allowlist."

        if not re.search(r"\bLIMIT\s+\d+\b", sql, flags=re.IGNORECASE):
            sql = f"{sql} LIMIT 50"

        return True, sql, "AST read-only validation passed."

    def evaluate_call(self, req: ToolCallRequest, bypass_hitl: bool = False) -> ToolCallDecision:
        spec = self._registry.get(req.tool_name)
        if not spec:
            return ToolCallDecision(
                action=DecisionAction.DENY,
                reason=f"Unknown MCP tool '{req.tool_name}'.",
                risk_flags=["UNKNOWN_TOOL"],
            )

        # 1. Prompt-injection & exfiltration check across all string arguments
        risk_flags: List[str] = []
        serialized_args = " ".join(str(v) for v in req.arguments.values())
        for pattern in INJECTION_PATTERNS:
            if pattern.search(serialized_args):
                risk_flags.append("PROMPT_INJECTION_SIGNATURE")
                return ToolCallDecision(
                    action=DecisionAction.DENY,
                    reason="Blocked potential prompt-injection or exfiltration signature in tool arguments.",
                    risk_flags=risk_flags,
                )

        # 2. RBAC verification
        if req.caller_role not in spec.allowed_roles:
            return ToolCallDecision(
                action=DecisionAction.DENY,
                reason=(
                    f"RBAC violation: role '{req.caller_role.value}' is not authorized to invoke "
                    f"'{req.tool_name}'."
                ),
                risk_flags=["RBAC_PRIVILEGE_ESCALATION"],
            )

        # 3. Tool-specific sandboxing
        sanitized = dict(req.arguments)
        if req.tool_name == "query_ledger_sql":
            ok, safe_sql, msg = self.validate_readonly_sql(str(req.arguments.get("sql", "")))
            if not ok:
                return ToolCallDecision(
                    action=DecisionAction.DENY,
                    reason=msg,
                    risk_flags=["SQL_SANDBOX_VIOLATION"],
                )
            sanitized["sql"] = safe_sql

        # 4. HITL Policy Gate
        if spec.requires_hitl and not bypass_hitl:
            return ToolCallDecision(
                action=DecisionAction.REQUIRE_HITL,
                reason=f"Tool '{req.tool_name}' modifies external/enterprise state and requires HITL approval.",
                sanitized_arguments=sanitized,
                risk_flags=["HITL_GATE_TRIGGERED"],
            )

        return ToolCallDecision(
            action=DecisionAction.ALLOW,
            reason="Authorized by MCP Tool Firewall.",
            sanitized_arguments=sanitized,
            risk_flags=risk_flags,
        )
