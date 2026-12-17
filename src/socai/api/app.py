from __future__ import annotations

import asyncio
import os
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from socai.api import middleware
from socai.api.auth import Auth
from socai.api.routes import admin, alerts, assistant, cases, playbook, system
from socai.api.services import Services
from socai.api.worker import Worker
from socai.assistant.model import QAModel
from socai.assistant.service import AnalystAssistant
from socai.auth.access import AccessControl
from socai.cases.reports import CaseReports
from socai.config import PROJECT_ROOT, Settings
from socai.inference.admission import RuntimeAdmission
from socai.inference.gate import GatedModel, InferenceGate
from socai.inference.runtime import ManagedModelRuntime, pinned_profiles
from socai.integrations.playbook import PlaybookBridge
from socai.operations.service import SOCOperations
from socai.storage.store import Store
from socai.triage.agent import AgentEngine
from socai.triage.engines import PipelineEngine

MAINTENANCE_INTERVAL_SECONDS = 900


def _workers(store, engine, operations, admission, slots):
    lanes = [Worker(store, engine, operations, workloads=("alert_triage",), runtime_control=admission)]
    # one more alert-triage lane per extra model slot; claims stay atomic through the SQLite lease
    for index in range(1, slots):
        lanes.append(Worker(store, lanes[0].engine, operations, workloads=("alert_triage",), name=f"worker-{index + 1}", runtime_control=admission))
    lanes.append(Worker(store, lanes[0].engine, operations, workloads=("case_investigation",), name="case-worker", runtime_control=admission))
    return lanes


def _model_runtime(settings, services, admission, *, configured_from_env, manage_models, log_root):
    enabled = bool(manage_models) if manage_models is not None else configured_from_env and os.environ.get("SOC_RUNTIME_MANAGED_MODEL", "").lower() in {"1", "true", "yes"}
    candidate = os.environ.get("SOC_RUNTIME_INITIAL_CANDIDATE") if enabled else None
    roots = {candidate: Path(os.environ["SOC_RUNTIME_MANAGED_MODEL_ROOT"])} if enabled and candidate and os.environ.get("SOC_RUNTIME_MANAGED_MODEL_ROOT") else {}
    manifests = {candidate: Path(os.environ["SOC_RUNTIME_MANAGED_MANIFEST"])} if enabled and candidate and os.environ.get("SOC_RUNTIME_MANAGED_MANIFEST") else None
    profiles = pinned_profiles(model_roots=roots, runtime_root=os.environ.get("SOC_RUNTIME_MANAGED_RUNTIME_ROOT") if enabled else None, manifests=manifests)

    def apply_model_settings(updated):
        # runs while the admission reservation excludes active requests and worker claims
        replacement = AgentEngine(services.store, updated)
        dispatcher = PipelineEngine(services.store, updated, engine=replacement, operations=services.operations)
        services.settings, services.engine = updated, replacement
        services.operations.settings, services.operations.engine = updated, replacement
        services.operations.pipeline.settings = updated
        services.reports.settings = updated
        services.assistant.settings = updated
        services.assistant.model = GatedModel(QAModel(updated), services.store.inference_gate, "qa", updated.request_timeout)
        for lane in services.workers:
            lane.engine = dispatcher
        if services.app is not None:
            services.app.state.settings, services.app.state.engine = updated, replacement

    runtime = ManagedModelRuntime(settings, enabled=enabled, apply_settings=apply_model_settings, quiesce=admission.switch,
                                  profiles=profiles, initial_candidate=candidate, log_root=log_root)
    return runtime, enabled


def create_app(settings: Settings | None = None, store: Any = None, engine: Any = None, *, start_worker: bool = True,
               manage_models: bool | None = None, model_log_root: Path | None = None) -> FastAPI:
    configured_from_env = settings is None
    settings = settings or Settings.from_env()
    settings.validate()
    store = store or Store(settings.db_path)
    if not hasattr(store, "inference_gate"):
        store.inference_gate = InferenceGate(settings.model_slots)
    engine = engine or AgentEngine(store, settings)
    access = AccessControl(store, settings)
    operations = SOCOperations(store, settings, engine, access)
    assistant_service = AnalystAssistant(store, settings, operations)
    assistant_service.model = GatedModel(assistant_service.model, store.inference_gate, "qa", settings.request_timeout)
    admission = RuntimeAdmission()
    services = Services(settings=settings, store=store, engine=engine, access=access, operations=operations,
                        playbook=PlaybookBridge(store, settings, operations), reports=CaseReports(store, settings, operations),
                        assistant=assistant_service, admission=admission)
    services.workers = _workers(store, engine, operations, admission, settings.model_slots)
    services.model_runtime, managed = _model_runtime(settings, services, admission, configured_from_env=configured_from_env,
                                                     manage_models=manage_models, log_root=model_log_root)
    maintenance_stop = threading.Event()

    def maintenance_loop():
        while not maintenance_stop.wait(MAINTENANCE_INTERVAL_SECONDS):
            try:
                operations.maintenance()
            except Exception:
                pass

    housekeeping = threading.Thread(target=maintenance_loop, name="soc-maintenance", daemon=True)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            if managed:
                await asyncio.to_thread(services.model_runtime.start)
            if start_worker:
                for lane in services.workers:
                    lane.start()
                services.reports.start()
                services.playbook.start()
                housekeeping.start()
            yield
        finally:
            if start_worker:
                maintenance_stop.set()
                services.reports.close()
                services.playbook.close()
                for lane in services.workers:
                    lane.stop_event.set()
                for lane in services.workers:
                    if lane.thread.ident is not None:
                        lane.close()
            await asyncio.to_thread(services.model_runtime.close)

    app = FastAPI(title="SOC AI", version="1.0.0", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    services.app = app
    app.state.services = services
    app.state.store, app.state.engine, app.state.settings = store, engine, settings
    app.state.access, app.state.operations = access, operations
    app.state.worker, app.state.workers = services.workers[0], services.workers
    app.state.playbook, app.state.case_reports, app.state.assistant = services.playbook, services.reports, services.assistant
    app.state.model_runtime, app.state.runtime_admission = services.model_runtime, admission
    middleware.install(app)
    auth = Auth(services)
    for module in (system, alerts, playbook, cases, assistant, admin):
        app.include_router(module.router(services, auth))
    viewer = PROJECT_ROOT / "viewer" / "dist"
    if (viewer / "index.html").exists():
        app.mount("/", StaticFiles(directory=str(viewer), html=True), name="viewer")
    else:
        @app.get("/")
        def viewer_pending():
            return JSONResponse({"service": "soc-runtime", "viewer": "Build viewer with npm run build in viewer/", "health": "/api/health"})
    return app
