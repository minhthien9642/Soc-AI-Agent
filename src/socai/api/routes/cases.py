from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, Query

from socai.api.schemas import CaseInvestigationRequest
from socai.cases.graph import case_graph


def router(s, auth) -> APIRouter:
    api = APIRouter()

    @api.get("/api/overview", dependencies=[Depends(auth.read)])
    def overview():
        return s.operations.overview()

    @api.get("/api/cases", dependencies=[Depends(auth.read)])
    def cases(limit: int = Query(100, ge=1, le=200), offset: int = Query(0, ge=0), status: str | None = None, priority: str | None = None,
              owner: str | None = None, q: str = Query("", max_length=200), view: str | None = Query(None, pattern="^(all|open|overdue|unassigned)$")):
        return s.operations.safe(s.operations.list_cases(limit=limit, offset=offset, status=status, priority=priority, owner=owner, query=q, view=view))

    @api.get("/api/cases/{case_id}", dependencies=[Depends(auth.read)])
    def case(case_id: str, member_limit: int = Query(100, ge=1, le=200), member_offset: int = Query(0, ge=0)):
        return s.operations.safe(s.operations.get_case(case_id, member_limit=member_limit, member_offset=member_offset))

    @api.post("/api/cases/{case_id}")
    def update_case(case_id: str, payload: dict = Body(...), identity=Depends(auth.require("case_write"))):
        return s.operations.update_case(case_id, payload, identity)

    @api.post("/api/cases/{case_id}/comments", status_code=201)
    def comment(case_id: str, payload: dict = Body(...), identity=Depends(auth.require("case_write"))):
        return s.operations.comment(case_id, payload.get("text"), identity)

    @api.get("/api/cases/{case_id}/graph", dependencies=[Depends(auth.read)])
    def evidence_graph(case_id: str, limit: int = Query(80, ge=1, le=200)):
        return s.operations.safe(case_graph(s.store, case_id, limit=limit))

    @api.post("/api/cases/{case_id}/investigate", status_code=202)
    def investigate(case_id: str, payload: CaseInvestigationRequest, identity=Depends(auth.require("run_control"))):
        return s.operations.safe(s.operations.pipeline.request_investigation(case_id, payload.reason, actor=identity, urgent=payload.urgent))

    @api.get("/api/runs/{run_id}/snapshot", dependencies=[Depends(auth.read)])
    def investigation_snapshot(run_id: str):
        record = s.run(run_id)
        if record.get("scope") != "case":
            raise HTTPException(400, "This run is an alert assessment, not a case investigation")
        snapshot = s.operations.pipeline.get_snapshot(run_id)
        return s.operations.safe({"run_id": run_id, "snapshot": snapshot, "state": "captured" if snapshot else "waiting_for_claim",
                                  "current_case_version": s.operations.pipeline.status(record["case_id"])["content_version"]})

    @api.get("/api/reports", dependencies=[Depends(auth.read)])
    def reports(case_id: str | None = None, priority: str | None = Query(None, pattern="^p[1-4]$"), q: str = Query("", max_length=200),
                limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=1000000)):
        return s.reports.list(case_id=case_id, priority=priority, q=q, limit=limit, offset=offset)

    @api.get("/api/reports/{report_id}", dependencies=[Depends(auth.read)])
    def report(report_id: str):
        return s.reports.get(report_id)

    @api.post("/api/reports/{report_id}/retry")
    def retry_report(report_id: str, identity=Depends(auth.require("run_control"))):
        return s.reports.retry(report_id, identity)

    return api
