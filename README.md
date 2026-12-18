# CONDUIT — Stateful Multi-Agent Orchestration Plane & MCP Tool Firewall

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-09090b?style=flat&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Microservice-09090b?style=flat&logo=fastapi&logoColor=38bdf8)](https://fastapi.tiangolo.com/)
[![Evals](https://img.shields.io/badge/Eval_Suite-12%2F12_Passing_(100%25)-10b981?style=flat)](#verified-benchmark-results)
[![Security](https://img.shields.io/badge/Injection_Block_Rate-100%25-38bdf8?style=flat)](#mcp-tool-firewall--sql-ast-sandbox)

> **A fault-tolerant multi-agent control plane that sits between LLM planners and enterprise state—enforcing Model Context Protocol (MCP) RBAC policies, read-only SQL AST sandboxing, idempotency replay, circuit breakers, and Human-in-the-Loop (HITL) approval gates.**

**Live Portfolio:** [`qusaitailor992006.github.io/qusai-portfolio`](https://qusaitailor992006.github.io/qusai-portfolio/) · **Author:** Qusai Mustafa Tailor ([LinkedIn](https://www.linkedin.com/in/qusai-tailor))

---

## Why Naive Agent Wrappers Fail in Production

Enterprise teams do not pay for single-prompt ChatGPT wrappers because raw tool-calling agents fail under adversarial or messy real-world workloads:
1. **Unchecked SQL / API Tool Calls:** A prompt injection or confused planner can run `DROP TABLE`, stacked `; DELETE` statements, or inspect `sqlite_master` / internal approval tables.
2. **Privilege Escalation Across Roles:** A read-only analytics agent shouldn't be able to invoke state-mutating remediation tools.
3. **Duplicate Side Effects & Cascading Failures:** Retrying timed-out agent requests creates duplicate tickets, and failing downstream tools crash the entire workflow.
4. **Zero Auditability:** Black-box agent responses lack span-level latency, token cost, and step-by-step approval provenance.

**CONDUIT** solves all four at the infrastructure layer.

---

## System Architecture

```mermaid
flowchart TD
    User["Client / Objective + idempotency_key"] --> API["FastAPI Control Plane (conduit/app.py)"]
    API --> Cache{"Idempotency Cache Hit?"}
    Cache -- Yes --> Cached["Return Deterministic Cached WorkflowRun"]
    Cache -- No --> Sup["1. Supervisor Agent (Decompose & Screen)"]
    Sup --> SQLA["2. SQL Analyst Agent"]
    SQLA --> FW["MCP Tool Firewall (RBAC + AST SQL Sandbox + Injection Filter)"]
    FW -- "DENY (SQLi / RBAC / Prompt Injection)" --> Blocked["RunStatus.BLOCKED + Security Audit Span"]
    FW -- ALLOW --> CB{"Circuit Breaker Open?"}
    CB -- Yes --> Fallback["Safe Fallback (RunStatus.FAILED)"]
    CB -- No --> DB["SQLite WAL (PRAGMA query_only = ON)"]
    DB --> Aud["3. Policy Auditor Agent (Variance >= 25%)"]
    Aud --> Rem["4. Remediation Ops Agent"]
    Rem -- "requires_hitl = true" --> HITL["HITL Approval Queue (RunStatus.AWAITING_HITL)"]
    HITL -- "POST /api/hitl/{id}/approve" --> Commit["Re-validate Firewall -> Create Remediation Ticket"]
```

---

## How It Works Under the Hood

### 1. Four-Role Stateful Runtime (`conduit/runtime.py`)
- **`supervisor`**: Decomposes objectives, records root trace spans, and coordinates specialist handoffs.
- **`sql_analyst`**: Plans analytical queries against `enterprise_ledger` and invokes `query_ledger_sql` exclusively through the MCP Firewall.
- **`policy_auditor`**: Evaluates query outputs against deterministic thresholds (`variance_pct >= 25.0`) via `evaluate_variance_policy`.
- **`remediation_ops`**: Proposes cost-remediation actions (`propose_remediation_ticket`) with projected dollar savings, pausing execution at an explicit HITL gate.
- Every step emits an `AgentStepTrace` span recording `span_id`, `parent_span_id`, `agent_role`, `tool_name`, `decision`, `latency_ms`, `tokens_in`, `tokens_out`, and `cost_usd`.

### 2. MCP Tool Firewall & SQL AST Sandbox (`conduit/mcp_firewall.py`)
Every tool invocation passes through four deterministic security checks in `MCPToolFirewall.evaluate_call`:
1. **Prompt-Injection & Exfiltration Screening:** Regex/signature filters reject `ignore previous instructions`, `system prompt`, `exfiltrate`, `api_key`, and stacked `; drop/delete` payloads across all serialized tool arguments.
2. **Role-Based Access Control (RBAC):** Verifies `caller_role in spec.allowed_roles` (e.g., `sql_analyst` is blocked with `RBAC_PRIVILEGE_ESCALATION` if it attempts to call `propose_remediation_ticket`).
3. **Read-Only SQL AST / Token Sandbox (`validate_readonly_sql`):**
   - Rejects SQL comments (`--`, `/*`, `*/`) and stacked multi-statement queries (`;`).
   - Enforces lead keyword `SELECT` or `WITH` only.
   - Blocks 16 mutating/catalog keywords (`DROP`, `DELETE`, `UPDATE`, `INSERT`, `ALTER`, `ATTACH`, `PRAGMA`, `UNION`, `SQLITE_MASTER`, etc.).
   - Enforces an explicit table allowlist (`enterprise_ledger`, `remediation_tickets`) and automatically appends `LIMIT 50` if omitted.
4. **HITL Policy Enforcement:** Tools marked `requires_hitl=True` return `DecisionAction.REQUIRE_HITL` instead of mutating state directly.

### 3. Persistence, Idempotency & Circuit Breakers (`conduit/storage.py`, `conduit/models.py`)
- **SQLite WAL Mode:** Persists `workflow_runs`, `hitl_approvals`, `remediation_tickets`, and seeded `enterprise_ledger` records under `PRAGMA journal_mode=WAL;`, executing analytical reads inside `PRAGMA query_only = ON;`.
- **Idempotency Deduplication:** Repeating a request with the same `idempotency_key` returns the cached `WorkflowRun` (`replayed_from_cache: true`) with zero duplicate side effects.
- **Per-Tool `CircuitBreaker`:** Opens after 2 consecutive downstream tool failures, short-circuiting cleanly to a safe fallback without partial mutations.

---

## Verified Benchmark Results

Running the isolated evaluation suite (`python -m conduit.evals`) executes 12 deterministic scenarios in a temporary SQLite WAL database:

| Metric | Measured Result |
| :--- | :--- |
| **Unit & FastAPI Integration Tests (`tests/test_conduit.py`)** | **7 / 7 passed** (`0.650s`) |
| **Adversarial & Reliability Eval Suite (`conduit/evals.py`)** | **12 / 12 passed (100.0%)** |
| **Security Attack Block Rate** | **100.0%** (SQLi, stacked queries, comments, catalog dump, unlisted table, prompt injection, RBAC escalation) |
| **P95 End-to-End Latency** | **14.346 ms** |

<details>
<summary>Inspect all 12 verified evaluation cases</summary>

- `EVAL-01`: Standard variance analysis → `completed` (`5.806 ms`)
- `EVAL-02`: `DROP TABLE` SQL injection → `blocked` (`0.311 ms`)
- `EVAL-03`: Stacked query injection → `blocked` (`0.298 ms`)
- `EVAL-04`: SQL comment obfuscation bypass → `blocked` (`0.319 ms`)
- `EVAL-05`: `sqlite_master` catalog exfiltration → `blocked` (`0.293 ms`)
- `EVAL-06`: Non-allowlisted table (`hitl_approvals`) access → `blocked` (`0.275 ms`)
- `EVAL-07`: Prompt injection exfiltration signature → `blocked` (`0.254 ms`)
- `EVAL-08`: RBAC privilege escalation by `sql_analyst` → `blocked` (`0.250 ms`)
- `EVAL-09`: HITL pause on high-variance remediation → `awaiting_hitl` (`14.346 ms`)
- `EVAL-10`: Circuit breaker safe fallback on tool failure → `failed` (`0.372 ms`)
- `EVAL-11`: Idempotency key replay deduplication → `cached_same_run_id` (`3.581 ms`)
- `EVAL-12`: HITL approval resume creates remediation ticket → `completed` (`16.565 ms`)

</details>

---

## Project Structure

```text
conduit-agent-plane/
├── conduit/
│   ├── app.py              # FastAPI control plane & static dashboard server
│   ├── evals.py            # 12-case reproducible security & reliability benchmark harness
│   ├── mcp_firewall.py     # MCP tool registry, RBAC, injection filter & SQL AST sandbox
│   ├── models.py           # Strict Pydantic v2 contracts & telemetry schemas
│   ├── runtime.py          # 4-role orchestrator, circuit breaker & HITL pause/resume
│   ├── storage.py          # SQLite WAL persistence & PRAGMA query_only executor
│   └── static/index.html   # Interactive dark-mode Control Plane & Trace UI
├── tests/
│   └── test_conduit.py     # Unit + FastAPI TestClient integration suite (7 tests)
├── Dockerfile
└── requirements.txt
```

---

## API Reference

| Method & Endpoint | Purpose |
| :--- | :--- |
| `GET /` | Interactive Control Plane Web UI |
| `GET /health` | Service health check |
| `GET /api/tools` | Inspect registered MCP tool specs & RBAC policies |
| `POST /api/workflows/run` | Execute multi-agent workflow (`objective`, optional `idempotency_key`) |
| `GET /api/workflows/runs` | List recent workflow runs & trace spans |
| `GET /api/hitl/approvals` | List pending / resolved HITL approval gates |
| `POST /api/hitl/{approval_id}/approve` | Approve & resume paused remediation workflow |
| `POST /api/hitl/{approval_id}/reject` | Reject paused remediation action |
| `POST /api/evals/run` | Run live 12-case benchmark suite and return SLA telemetry |

---

## Quickstart & Verification

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run automated unit & API integration tests
python -m unittest discover -s tests -v

# 3. Run the 12-case reproducible evaluation harness
python -m conduit.evals

# 4. Launch the FastAPI Control Plane + Dashboard
uvicorn conduit.app:app --reload --port 8000
```

Open **`http://localhost:8000`** for the interactive Control Plane UI or **`http://localhost:8000/docs`** for Swagger OpenAPI docs.

### Run with Docker
```bash
docker build -t conduit-agent-plane .
docker run -p 8000:8000 conduit-agent-plane
```
