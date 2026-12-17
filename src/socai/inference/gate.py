from __future__ import annotations

from contextlib import contextmanager
import threading
import time

from socai.inference.client import ModelError


class InferenceGate:
    """At most `slots` concurrent calls (one per model server slot); an active call is not preempted."""
    def __init__(self, slots=1):
        self.slots = max(1, int(slots))
        self._condition = threading.Condition()
        self._waiting = []
        self._active = 0
        self._sequence = 0
        self._foreground_streak = 0

    def _next(self):
        now = time.monotonic()
        # Ageing and a foreground quota keep sustained alert traffic from
        # indefinitely starving a case or an analyst question.
        background = [item for item in self._waiting if item["lane"] != "triage"]
        if self._foreground_streak >= 4 and background:
            return min(background, key=lambda item: item["sequence"])
        return min(self._waiting, key=lambda item: (
            max(0, {"triage": 0, "case": 1, "qa": 2}.get(item["lane"], 2) - int((now-item["at"])/10)),
            item["sequence"]))

    @contextmanager
    def reserve(self, lane, timeout):
        began = time.monotonic()
        with self._condition:
            self._sequence += 1
            item = {"lane": lane, "at": began, "sequence": self._sequence}
            self._waiting.append(item)
            while self._active >= self.slots or self._next() is not item:
                remaining = timeout - (time.monotonic()-began)
                if remaining <= 0:
                    self._waiting.remove(item)
                    self._condition.notify_all()
                    raise ModelError("model_queue_timeout", "The shared model slot was busy; no assessment was generated")
                self._condition.wait(min(remaining, .25))
            self._waiting.remove(item)
            self._active += 1
            self._foreground_streak = self._foreground_streak+1 if lane == "triage" else 0
        try:
            yield max(.001, timeout-(time.monotonic()-began))
        finally:
            with self._condition:
                self._active -= 1
                self._condition.notify_all()

    def status(self):
        with self._condition:
            return {"slots": self.slots, "active": self._active, "waiting": len(self._waiting),
                    "lanes": {lane: sum(item["lane"]==lane for item in self._waiting) for lane in ("triage","case","qa")},
                    "active_call_preemptible": False}


class GatedModel:
    """Preserve provider metadata and apply one combined wait+transport budget."""
    def __init__(self, model, gate, lane, default_timeout=45):
        self.model, self.gate, self.lane, self.default_timeout = model, gate, lane, default_timeout

    def __getattr__(self, name):
        return getattr(self.model, name)

    def __call__(self, messages, *, timeout=None):
        import inspect
        seconds = max(.001, timeout if timeout is not None else self.default_timeout)
        with self.gate.reserve(self.lane, seconds) as remaining:
            try:
                signature = inspect.signature(self.model)
                accepts_timeout = "timeout" in signature.parameters or any(
                    parameter.kind == inspect.Parameter.VAR_KEYWORD for parameter in signature.parameters.values())
            except (TypeError, ValueError):
                accepts_timeout = True
            return self.model(messages, timeout=remaining) if accepts_timeout else self.model(messages)
