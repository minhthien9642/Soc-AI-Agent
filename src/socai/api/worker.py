from __future__ import annotations

import threading
import time
import uuid
from contextlib import nullcontext
from typing import Any

from socai.inference.admission import RuntimeBusy
from socai.triage.engines import PipelineEngine

TERMINAL_STATES = {"cancelled", "completed", "failed", "needs_context"}


class Worker:
    """One durable execution lane; lanes share the model slots through the inference gate."""

    def __init__(self, store: Any, engine: Any, operations=None, *, workloads=None, name="worker", runtime_control=None):
        self.store, self.engine, self.operations = store, engine, operations
        self.runtime_control = runtime_control
        self.workloads, self.name = workloads, name
        if operations is not None and not isinstance(engine, PipelineEngine):
            self.engine = PipelineEngine(store, operations.settings, engine=engine, operations=operations)
        self.owner = uuid.uuid4().hex
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run, name="soc-" + name, daemon=True)
        self._heartbeat_at = 0.0

    def start(self) -> None:
        self.thread.start()

    def close(self) -> None:
        self.stop_event.set()
        self.thread.join(timeout=3)

    def _run(self) -> None:
        while not self.stop_event.is_set():
            try:
                with self.runtime_control.work() if self.runtime_control else nullcontext():
                    did_work = self._run_once()
            except RuntimeBusy:
                self.stop_event.wait(0.25)
                continue
            except Exception as error:
                print(f"SOC queue error: {type(error).__name__}", flush=True)
                self.stop_event.wait(2)
                continue
            if not did_work:
                self.stop_event.wait(0.4)

    def _run_once(self) -> bool:
        if self.operations and time.monotonic() - self._heartbeat_at >= 5:
            self.operations.heartbeat(self.name, {"owner": self.owner, "status": "running", "workloads": self.workloads})
            self._heartbeat_at = time.monotonic()
        run = self.store.claim_next(self.owner, lease_seconds=60, **({"workloads": self.workloads} if self.workloads else {}))
        if run is None:
            return False
        self._process_claim(run)
        return True

    def _lease(self, run):
        return self.store.lease_context(run["run_id"], run.get("lease_token")) if hasattr(self.store, "lease_context") else nullcontext()

    def _process_claim(self, run) -> None:
        run_id = run["run_id"]
        heartbeat_stop = threading.Event()

        def heartbeat() -> None:
            while not heartbeat_stop.wait(15):
                try:
                    if not self.store.renew_lease(run_id, self.owner, lease_seconds=60, lease_token=run.get("lease_token")):
                        return
                except Exception:
                    return

        lease_thread = threading.Thread(target=heartbeat, daemon=True)
        lease_thread.start()
        try:
            with self._lease(run):
                self.engine.process(run_id)
            current = self.store.get_run(run_id)
            if self.operations and current and current.get("workload") == "alert_triage" and current["analysis_status"] in TERMINAL_STATES - {"cancelled"}:
                self.operations.pipeline.after_triage(run_id)
        except Exception as error:
            current = self.store.get_run(run_id)
            owns_lease = current and current.get("lease_owner") == self.owner and current.get("lease_token") == run.get("lease_token")
            if owns_lease and current["analysis_status"] not in TERMINAL_STATES:
                try:
                    with self._lease(run):
                        self.store.append_event(run_id, "runtime.failed", "runtime", "failed", {"error_code": "runtime_error", "error_type": type(error).__name__})
                        self.store.update_run(run_id, analysis_status="failed", ai_verdict=None, error_code="runtime_error")
                except Exception:
                    pass  # a newer lease owns the run
            print(f"SOC run {run_id}: {type(error).__name__}", flush=True)
        finally:
            heartbeat_stop.set()
            lease_thread.join(timeout=1)
