from __future__ import annotations

from fastapi import APIRouter, Body, Depends, Query


def router(s, auth) -> APIRouter:
    api = APIRouter()

    @api.get("/api/assets", dependencies=[Depends(auth.read)])
    def assets():
        return s.operations.list_assets()

    @api.post("/api/assets", status_code=201)
    def upsert_asset(payload: dict = Body(...), identity=Depends(auth.require("admin"))):
        return s.operations.upsert_asset(payload, identity)

    @api.post("/api/changes", status_code=201)
    def approve_change(payload: dict = Body(...), identity=Depends(auth.require("change_approve"))):
        return s.operations.approve_change(payload, identity)

    @api.post("/api/changes/{change_id}/revoke")
    def revoke_change(change_id: str, identity=Depends(auth.require("change_approve"))):
        return s.operations.revoke_change(change_id, identity)

    @api.get("/api/audit", dependencies=[Depends(auth.require("audit_read"))])
    def audit(after: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=500), offset: int | None = Query(None, ge=0)):
        return s.operations.list_audit(after, limit, offset)

    @api.get("/api/audit/verify", dependencies=[Depends(auth.require("audit_read"))])
    def verify_audit():
        return s.operations.verify_audit()

    @api.post("/api/admin/backup")
    def backup(identity=Depends(auth.require("admin"))):
        return s.operations.backup(identity)

    @api.get("/api/users", dependencies=[Depends(auth.read)])
    def users():
        return {"items": s.access.list_users()}

    @api.post("/api/users", status_code=201)
    def create_user(payload: dict = Body(...), identity=Depends(auth.require("admin"))):
        return s.access.create_user(identity, payload)

    @api.post("/api/users/{user_id}")
    def update_user(user_id: str, payload: dict = Body(...), identity=Depends(auth.require("admin"))):
        return s.access.update_user(identity, user_id, payload)

    @api.get("/api/keys")
    def keys(identity=Depends(auth.authorize)):
        return {"items": s.access.list_keys(identity)}

    @api.post("/api/keys", status_code=201)
    def create_key(payload: dict = Body(...), identity=Depends(auth.authorize)):
        return s.access.issue_key(identity, payload.get("name", ""))

    @api.delete("/api/keys/{key_id}")
    def revoke_key(key_id: str, identity=Depends(auth.authorize)):
        s.access.revoke_key(identity, key_id)
        return {"revoked": True}

    return api
