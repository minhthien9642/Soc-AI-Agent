from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from socai.auth.access import AccessDenied
from socai.inference.admission import RuntimeBusy
from socai.inference.runtime import ModelRuntimeError
from socai.storage.store import QueueFull

MAX_BODY_BYTES = 1_048_576


class BodySizeLimit:
    """Bounds the bytes actually received, including requests without Content-Length."""

    def __init__(self, app, limit: int = MAX_BODY_BYTES):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("method") not in {"POST", "PUT", "PATCH"}:
            return await self.app(scope, receive, send)
        chunks, total = [], 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            total += len(chunk)
            if total > self.limit:
                return await JSONResponse({"detail": "Request exceeds 1 MiB"}, status_code=413)(scope, receive, send)
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        first = True

        async def buffered_receive():
            nonlocal first
            if first:
                first = False
                return {"type": "http.request", "body": b"".join(chunks), "more_body": False}
            return await receive()

        return await self.app(scope, buffered_receive, send)


def install(app: FastAPI) -> None:
    app.add_middleware(BodySizeLimit)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "[::1]", "testserver"])

    @app.middleware("http")
    async def request_limits(request: Request, call_next):
        if request.method in {"POST", "PUT", "PATCH"}:
            try:
                length = int(request.headers.get("content-length", "0"))
            except ValueError:
                return JSONResponse({"detail": "Invalid content length"}, status_code=400)
            if length > MAX_BODY_BYTES:
                return JSONResponse({"detail": "Request exceeds 1 MiB"}, status_code=413)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(RuntimeBusy)
    async def runtime_busy(_request, error):
        return JSONResponse({"detail": str(error), "code": "model_runtime_busy"}, status_code=409)

    @app.exception_handler(ModelRuntimeError)
    async def model_runtime_error(_request, error):
        return JSONResponse({"detail": str(error), "code": error.code}, status_code=error.status_code)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, error: RequestValidationError):
        return JSONResponse({"detail": [{"loc": list(item["loc"]), "msg": item["msg"], "type": item["type"]} for item in error.errors()]}, status_code=422)

    @app.exception_handler(KeyError)
    async def missing_record(_request: Request, _error: KeyError):
        return JSONResponse({"detail": "Record not found"}, status_code=404)

    @app.exception_handler(ValueError)
    async def invalid_value(_request: Request, error: ValueError):
        message = str(error)
        status = 409 if any(word in message.lower() for word in ("conflict", "already", "cannot", "terminal", "not completed")) else 400
        return JSONResponse({"detail": message[:500]}, status_code=status)

    @app.exception_handler(QueueFull)
    async def queue_full(_request: Request, error: QueueFull):
        return JSONResponse({"detail": str(error)}, status_code=429, headers={"Retry-After": "10"})

    @app.exception_handler(AccessDenied)
    async def access_denied(_request: Request, error: AccessDenied):
        return JSONResponse({"detail": str(error)}, status_code=403)
