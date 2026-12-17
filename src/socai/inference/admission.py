from contextlib import contextmanager
import threading


class RuntimeBusy(RuntimeError):
    pass


class RuntimeAdmission:
    def __init__(self):
        self._lock = threading.Lock()
        self._active = 0
        self._switching = False

    @contextmanager
    def work(self):
        with self._lock:
            if self._switching:
                raise RuntimeBusy("Model is changing; retry after it becomes ready")
            self._active += 1
        try:
            yield
        finally:
            with self._lock:
                self._active -= 1

    @contextmanager
    def switch(self):
        with self._lock:
            if self._active or self._switching:
                raise RuntimeBusy("An investigation or analyst question is active; wait before changing model")
            self._switching = True
        try:
            yield
        finally:
            with self._lock:
                self._switching = False

    def status(self):
        with self._lock:
            return {"active_workloads": self._active, "switching": self._switching}
