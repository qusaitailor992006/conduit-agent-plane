from __future__ import annotations

import os
from typing import List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .evals import run_benchmark_suite
from .models import HITLApprovalRecord, HITLResolutionRequest, MCPToolSpec, WorkflowRequest, WorkflowRun
from .runtime import ConduitRuntime

app = FastAPI(
    title="CONDUIT — Multi-Agent Orchestration Plane & MCP Tool Firewall",
    version="1.0.0",
    description="Stateful multi-agent runtime with AST/RBAC MCP firewall, idempotency, circuit breakers, and HITL gates.",
)

runtime = ConduitRuntime()
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
if os.path.isdir(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
def serve_dashboard() -> FileResponse:
    index_path = os.path.join(STATIC_DIR, "index.html")
    if not os.path.exists(index_path):
        raise HTTPException(status_code=404, detail="Control plane UI not found.")
    return FileResponse(index_path)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "conduit-agent-plane"}


@app.get("/api/tools", response_model=List[MCPToolSpec])
def list_mcp_tools() -> List[MCPToolSpec]:
    return runtime.firewall.list_tools()


@app.post("/api/workflows/run", response_model=WorkflowRun)
def run_workflow(req: WorkflowRequest) -> WorkflowRun:
    return runtime.run_workflow(req)


@app.get("/api/workflows/runs", response_model=List[WorkflowRun])
def list_runs(limit: int = 20) -> List[WorkflowRun]:
    return runtime.store.list_runs(limit=limit)


@app.get("/api/hitl/approvals", response_model=List[HITLApprovalRecord])
def list_approvals(status: Optional[str] = None) -> List[HITLApprovalRecord]:
    return runtime.store.list_approvals(status=status)


@app.post("/api/hitl/{approval_id}/approve", response_model=WorkflowRun)
def approve_hitl(approval_id: str, body: HITLResolutionRequest) -> WorkflowRun:
    res = runtime.resolve_hitl(approval_id, approve=True, reviewer_note=body.reviewer_note)
    if not res:
        raise HTTPException(status_code=404, detail="Approval record not found.")
    return res


@app.post("/api/hitl/{approval_id}/reject", response_model=WorkflowRun)
def reject_hitl(approval_id: str, body: HITLResolutionRequest) -> WorkflowRun:
    res = runtime.resolve_hitl(approval_id, approve=False, reviewer_note=body.reviewer_note)
    if not res:
        raise HTTPException(status_code=404, detail="Approval record not found.")
    return res


@app.post("/api/evals/run")
def execute_evals() -> dict:
    return run_benchmark_suite()
