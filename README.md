# CONDUIT — Stateful Multi-Agent Orchestration Plane & MCP Tool Firewall

Production-grade multi-agent runtime that enforces **Model Context Protocol (MCP) tool governance**, **AST/token read-only SQL sandboxing**, **RBAC privilege-escalation prevention**, **idempotency-key replay**, **circuit breakers**, **Human-in-the-Loop (HITL) approval gates**, and an **automated 12-case adversarial evaluation harness**.

## Architecture

- `conduit/mcp_firewall.py` — Tool registry with RBAC, prompt-injection pattern firewall, read-only SQL AST/token validation, and HITL policy triggers.
- `conduit/runtime.py` — Stateful Supervisor → SQL Analyst → Policy Auditor → Remediation Ops orchestrator with span-level latency/token/cost telemetry and per-tool circuit breakers.
- `conduit/storage.py` — SQLite WAL persistence (`workflow_runs`, `hitl_approvals`, `remediation_tickets`, `enterprise_ledger`) with read-only `PRAGMA query_only` execution.
- `conduit/evals.py` — Isolated 12-case reliability, SQL injection, RBAC, HITL, idempotency, and p95 latency benchmark suite.
- `conduit/app.py` + `conduit/static/index.html` — FastAPI control plane and interactive telemetry dashboard.

## Quickstart

```bash
pip install -r requirements.txt
uvicorn conduit.app:app --reload --port 8000
```

Open `http://localhost:8000` for the Control Plane UI or `http://localhost:8000/docs` for Swagger API docs.

## Run Tests & Benchmark Suite

```bash
python -m unittest discover -s tests -v
python -m conduit.evals
```
