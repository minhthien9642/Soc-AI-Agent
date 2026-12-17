from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response

from socai.api.schemas import Login
from socai.auth.access import AccessDenied, LoginLocked
from socai.inference.client import probe_model


def router(s, auth) -> APIRouter:
    api = APIRouter()

    @api.get("/api/health")
    def health():
        lanes = s.lanes()
        return {"status": "ok", "service": "soc-runtime", "worker": "split_lanes" if len(lanes) > 1 else "single",
                "worker_alive": all(lanes.values()), "worker_lanes": lanes,
                "model_configured": s.settings.public_config()["model_configured"], "version": "soc-v3"}

    @api.post("/api/session")
    def login(payload: Login, request: Request, response: Response):
        auth.same_origin(request)
        try:
            token, identity = s.access.login(api_key=payload.api_key, username=payload.username, password=payload.password,
                                             source=request.client.host if request.client else "local")
        except LoginLocked as error:
            raise HTTPException(429, str(error), headers={"Retry-After": "900"})
        except AccessDenied:
            raise HTTPException(401, "Invalid credentials")
        response.set_cookie("soc_session", token, httponly=True, samesite="strict", secure=request.url.scheme == "https",
                            max_age=s.settings.session_hours * 3600, path="/")
        return {"authenticated": True, "identity": identity.public()}

    @api.delete("/api/session")
    def logout(request: Request, response: Response):
        auth.same_origin(request)
        s.access.logout(request.cookies.get("soc_session", ""))
        response.delete_cookie("soc_session", path="/")
        return {"authenticated": False}

    @api.get("/api/me")
    def me(identity=Depends(auth.authorize)):
        return identity.public()

    @api.get("/api/config", dependencies=[Depends(auth.read)])
    def configuration():
        return s.settings.public_config()

    @api.get("/api/system", dependencies=[Depends(auth.read)])
    def system():
        lanes = s.lanes()
        return s.operations.system() | {"worker_alive": all(lanes.values()), "worker_lanes": lanes, "inference_scheduler": s.store.inference_gate.status()}

    @api.get("/api/workflow", dependencies=[Depends(auth.read)])
    def workflow():
        return s.operations.workflow_info()

    @api.post("/api/model/check", dependencies=[Depends(auth.require("admin"))])
    def model_check():
        return probe_model(s.settings)

    @api.get("/api/model/runtime", dependencies=[Depends(auth.read)])
    def model_runtime_status():
        return s.model_runtime.status() | {"admission": s.admission.status()}

    @api.post("/api/model/runtime", status_code=202)
    def select_model(payload: dict = Body(...), identity=Depends(auth.require("admin"))):
        if set(payload) != {"candidate", "context_tokens"} or not isinstance(payload.get("candidate"), str):
            raise HTTPException(422, "Choose candidate and context_tokens only")
        result = s.model_runtime.request_selection(payload["candidate"], payload["context_tokens"])
        s.access.audit(identity, "model.selection_requested", "model", payload["candidate"],
                       {"context_tokens": payload["context_tokens"], "request_id": result.get("request_id")})
        return result

    return api
