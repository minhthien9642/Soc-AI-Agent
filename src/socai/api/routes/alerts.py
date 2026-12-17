from __future__ import annotations

import json

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request

from socai.api.schemas import Review


def router(s, auth) -> APIRouter:
    api = APIRouter()

    @api.post("/api/alerts", status_code=202)
    def ingest(request: Request, payload: dict = Body(...), identity=Depends(auth.require("ingest"))):
        key = request.headers.get("Idempotency-Key") or None
        if key and len(key) > 200:
            raise HTTPException(400, "Idempotency-Key is too long")
        # The n8n playbook enriches externally: the run waits for its reputation results (bounded by a timeout).
        external = request.headers.get("X-SOC-Enrichment", "").lower() == "external" and identity.can("playbook")
        ack = s.store.create_alert(payload, idempotency_key=key, actor=identity,
                                   hold_seconds=s.settings.external_enrichment_wait if external else None)
        if external:
            ack["enrichment"] = s.playbook.plan(ack["run_id"]) if not ack["duplicate"] else {"mode": "external", "lookups": [], "cached": 0}
        return ack

    @api.get("/api/alerts", dependencies=[Depends(auth.read)])
    def alert_inbox(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), status: str | None = None,
                    priority: str | None = None, review: str | None = None, q: str = Query("", max_length=200), case_id: str | None = None,
                    since: str | None = Query(None, max_length=64), until: str | None = Query(None, max_length=64),
                    sort: str = Query("received_desc", pattern="^(received_desc|received_asc|priority|ai_priority)$"), ready_review: bool = False,
                    verdict: str | None = Query(None, pattern="^(malicious|benign|inconclusive|none)$"),
                    effective_priority: str | None = Query(None, pattern="^(p1|p2|p3|p4|urgent)$")):
        return s.operations.safe(s.operations.list_alerts(limit=limit, offset=offset, status=status, priority=priority, review=review, query=q,
                                                          case_id=case_id, since=since, until=until, sort=sort, ready_review=ready_review,
                                                          verdict=verdict, effective_priority=effective_priority))

    @api.get("/api/runs", dependencies=[Depends(auth.read)])
    def runs(limit: int = Query(100, ge=1, le=200), offset: int = Query(0, ge=0), status: str | None = None, priority: str | None = None,
             verdict: str | None = None, review: str | None = None, q: str = Query("", max_length=200), case_id: str | None = None):
        return s.operations.safe(s.operations.list_runs(limit=limit, offset=offset, status=status, priority=priority, verdict=verdict,
                                                        review=review, query=q, case_id=case_id))

    @api.get("/api/runs/{run_id}", dependencies=[Depends(auth.read)])
    def run_detail(run_id: str):
        return s.run(run_id)

    @api.get("/api/runs/{run_id}/events", dependencies=[Depends(auth.read)])
    def events(run_id: str, after: int = Query(0, ge=0), limit: int = Query(500, ge=1, le=1000)):
        s.run(run_id)
        items = s.store.list_events(run_id, after=after, limit=limit)
        return {"items": s.operations.safe(items), "cursor": items[-1]["event_id"] if items else after}

    @api.get("/api/runs/{run_id}/evidence", dependencies=[Depends(auth.read)])
    def evidence(run_id: str):
        s.run(run_id)
        return {"items": s.operations.safe(s.store.get_evidence(run_id))}

    @api.get("/api/runs/{run_id}/report", dependencies=[Depends(auth.read)])
    def report(run_id: str):
        record = s.run(run_id)
        result = s.store.get_report(run_id)
        if not isinstance(result, dict):
            result = {"markdown": result or ""}
        result["analyst_review"] = {"status": record["review_status"], "verdict": record["analyst_verdict"]}
        with s.store._connect() as db:
            result["review_history"] = [json.loads(row[0]) | {"created_at": row[1]}
                                        for row in db.execute("SELECT body,created_at FROM reviews WHERE run_id=? ORDER BY created_at", (run_id,))]
        return s.operations.safe(result)

    @api.post("/api/runs/{run_id}/review")
    def review(run_id: str, payload: Review, identity=Depends(auth.require("review"))):
        s.run(run_id)
        return s.operations.review(run_id, payload.model_dump(), identity)

    @api.post("/api/runs/{run_id}/cancel")
    def cancel(run_id: str, identity=Depends(auth.require("run_control"))):
        s.run(run_id)
        record = s.store.cancel_run(run_id)
        s.operations.audit(identity, "analysis.cancel_requested", "run", run_id, {"actual_status": record["analysis_status"]})
        return s.operations.safe(record)

    @api.post("/api/runs/{run_id}/reanalyze", status_code=202)
    def reanalyze(run_id: str, identity=Depends(auth.require("run_control"))):
        s.run(run_id)
        return s.store.create_reanalysis(run_id, actor=identity)

    return api
