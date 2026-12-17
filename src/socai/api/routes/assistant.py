from __future__ import annotations

from fastapi import APIRouter, Depends

from socai.assistant.schemas import AssistantRequest


def router(s, auth) -> APIRouter:
    api = APIRouter()

    @api.get("/api/assistant/status")
    def status(identity=Depends(auth.require("review"))):
        return s.assistant.status()

    @api.post("/api/assistant/chat")
    def chat(payload: AssistantRequest, identity=Depends(auth.require("review"))):
        with s.admission.work():
            return s.assistant.chat(payload, identity)

    return api
