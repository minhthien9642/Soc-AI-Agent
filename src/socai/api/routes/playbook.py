from __future__ import annotations

from fastapi import APIRouter, Body, Depends


def router(s, auth) -> APIRouter:
    """Endpoints the n8n alert playbook calls: external reputation results in, routing decision recorded."""
    api = APIRouter()
    playbook_actor = auth.require("playbook")

    @api.post("/api/runs/{run_id}/enrichment")
    def enrichment(run_id: str, payload: dict = Body(...), identity=Depends(playbook_actor)):
        if "results" not in payload or not set(payload) <= {"results", "callback_url"}:
            raise ValueError("Body must be {results: [...], callback_url?}")
        return s.playbook.submit(run_id, payload["results"], identity, payload.get("callback_url"))

    @api.post("/api/runs/{run_id}/playbook")
    def route(run_id: str, payload: dict = Body(...), identity=Depends(playbook_actor)):
        if not set(payload) <= {"route", "notified", "message_id", "error"}:
            raise ValueError("Unsupported playbook fields")
        return s.playbook.record(run_id, payload, identity)

    return api
