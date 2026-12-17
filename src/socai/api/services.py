from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from fastapi import HTTPException


@dataclass
class Services:
    settings: Any
    store: Any
    engine: Any
    access: Any
    operations: Any
    playbook: Any
    reports: Any
    assistant: Any
    admission: Any
    workers: list = field(default_factory=list)
    model_runtime: Any = None
    app: Any = None

    def run(self, run_id: str) -> dict:
        record = self.store.get_run(run_id)
        if record is None:
            raise HTTPException(404, "Run not found")
        return self.operations.safe(record)

    def lanes(self) -> dict:
        return {lane.name: lane.thread.is_alive() for lane in self.workers}
