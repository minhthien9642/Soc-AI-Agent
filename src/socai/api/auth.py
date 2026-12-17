from __future__ import annotations

from fastapi import Depends, HTTPException, Request

from socai.auth.access import AccessDenied


class Auth:
    """Request authentication (personal/API key, service key, session cookie) and permission checks."""

    def __init__(self, services):
        self.services = services
        self.read = self.require("read")

    @staticmethod
    def same_origin(request: Request) -> None:
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/") != str(request.base_url).rstrip("/"):
            raise HTTPException(403, "Cross-origin browser request denied")

    def authorize(self, request: Request):
        access = self.services.access
        actor_key = request.headers.get("X-SOC-Actor-Key")
        api_key = request.headers.get("X-SOC-API-Key")
        service_key = request.headers.get("X-SOC-Service-Key")
        if actor_key is not None:
            identity = access.from_key(actor_key)
        elif api_key is not None:
            identity = access.from_key(api_key)
        elif service_key is not None:
            identity = access.from_key(service_key, service=True)
        else:
            identity = access.from_session(request.cookies.get("soc_session", ""))
        if identity is None:
            raise HTTPException(401, "Sign in or provide X-SOC-API-Key")
        if identity.method == "session" and request.method not in {"GET", "HEAD", "OPTIONS"}:
            self.same_origin(request)
        request.state.principal = identity
        return identity

    def require(self, permission: str):
        def check(request: Request, identity=Depends(self.authorize)):
            if not identity.can(permission):
                self.services.operations.audit(identity, "authorization.denied", "api", request.url.path, {"permission": permission})
                raise AccessDenied("Permission required: " + permission)
            return identity
        return check
