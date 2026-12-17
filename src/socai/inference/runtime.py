from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import socket
import sys
import threading
import time
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener
from urllib.parse import urlsplit
import uuid

from socai.config import PROJECT_ROOT

CONTEXT_CHOICES = (4096, 8192, 16384, 32768)
PROFILE_LABELS = {"gemma": "Gemma 4 E4B · Q4_0", "qwen": "Qwen3 4B Instruct · Q4_K_M", "tini": "Tini Cybersec 8B A1B · Q4_K_M"}
MODEL_ROOTS = {"gemma": Path(r"D:\AI_model\soc-gemma4-e4b"), "qwen": Path(r"D:\AI_model\soc-qwen3-4b"), "tini": Path(r"D:\AI_model\soc-tiny-cybersec-8B-A1B")}


class ModelRuntimeError(RuntimeError):
    def __init__(self, code, message, status_code=409):
        super().__init__(message)
        self.code, self.status_code = code, status_code


@dataclass(frozen=True)
class ModelProfile:
    candidate: str
    label: str
    alias: str
    base_url: str
    model_root: Path
    runtime_root: Path
    manifest: Path
    model_path: Path
    runtime_path: Path

    @property
    def port(self):
        return urlsplit(self.base_url).port

    def public(self):
        installed = self.model_path.is_file() and self.runtime_path.is_file()
        return {"id": self.candidate, "label": self.label, "model_name": self.alias,
                "installed": installed, "context_choices": list(CONTEXT_CHOICES),
                "context_min_tokens": 2048, "context_max_tokens": 32768,
                "default_context_tokens": 16384, "thinking": "off",
                "artifact": self.model_path.name,
                "size_bytes": self.model_path.stat().st_size if self.model_path.is_file() else None}


def pinned_profiles(*, root=PROJECT_ROOT, model_roots=None, runtime_root=None, manifests=None):
    """Read only the repository's reviewed candidate files, never client paths."""
    registry = Path(root).resolve() / "config/models"
    roots = MODEL_ROOTS | (model_roots or {})
    runtime_root = Path(runtime_root or roots["qwen"]).absolute()
    runtime = json.loads((registry / "runtime.json").read_text(encoding="utf-8-sig"))
    result = {}
    for candidate, label in PROFILE_LABELS.items():
        manifest = Path((manifests or {}).get(candidate) or registry / ("qwen-gemma.json" if candidate == "gemma" else "candidates.json")).resolve()
        if not manifest.is_relative_to(registry.resolve()):
            raise ValueError("Candidate manifest must stay inside config/models")
        entries = json.loads(manifest.read_text(encoding="utf-8-sig"))["candidates"]
        selected = [entry for entry in entries if entry.get("id") == candidate]
        if len(selected) != 1:
            raise ValueError("Pinned candidate registry is ambiguous")
        row = selected[0]
        endpoint = urlsplit(row.get("base_url", ""))
        alias = "soc-" + candidate
        if (endpoint.scheme != "http" or endpoint.hostname != "127.0.0.1" or endpoint.path != "/v1"
                or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment
                or endpoint.port is None or not 1024 <= endpoint.port <= 65535 or row.get("model") != alias):
            raise ValueError("Pinned candidate must use its reviewed loopback alias")
        filename = row["artifact"]["filename"]
        if Path(filename).name != filename or not filename.endswith(".gguf") or any(char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-" for char in filename):
            raise ValueError("Pinned model filename is invalid")
        model_root = Path(roots[candidate]).absolute()
        model_path = model_root / runtime["model_directory"] / filename
        executable = runtime_root / runtime["install_directory"] / "llama-server.exe"
        if not model_path.resolve().is_relative_to(model_root.resolve()) or not executable.resolve().is_relative_to(runtime_root.resolve()):
            raise ValueError("Pinned runtime paths cannot escape their storage roots")
        result[candidate] = ModelProfile(candidate, label, alias, row["base_url"], model_root, runtime_root,
                                         manifest, model_path, executable)
    return result


def listening(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=.2):
            return True
    except OSError:
        return False


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def _get_json(url):
    try:
        response = build_opener(ProxyHandler({}), _NoRedirect()).open(url, timeout=2)
    except HTTPError as error:
        response = error
    with response:
        content = response.read(262145)
        if len(content) > 262144:
            raise ModelRuntimeError("invalid_health_response", "Local model health response exceeded its limit", 502)
        return response.status, json.loads(content.decode("utf-8"))


def serves_soc_model(port):
    """True only for a local OpenAI-compatible server exposing a soc-* alias.

    Unrelated listeners (an SSH port forward, another app) are not a second GPU model.
    """
    try:
        status, models = _get_json(f"http://127.0.0.1:{port}/v1/models")
        return status == 200 and any(str(row.get("id", "")).startswith("soc-") for row in models.get("data", []))
    except (OSError, ValueError, AttributeError, ModelRuntimeError):
        return False


def probe_profile(profile, context_tokens):
    origin = profile.base_url.removesuffix("/v1")
    status, health = _get_json(origin + "/health")
    if status == 503:
        return False
    if status != 200 or health.get("status") != "ok":
        raise ModelRuntimeError("unexpected_model_service", "The candidate port is occupied by an unexpected service")
    status, models = _get_json(profile.base_url + "/models")
    if status != 200 or profile.alias not in {row.get("id") for row in models.get("data", [])}:
        raise ModelRuntimeError("model_alias_mismatch", "The running model alias does not match this candidate; existing service was preserved")
    status, props = _get_json(origin + "/props")
    actual = props.get("default_generation_settings", {}).get("n_ctx")
    if status != 200 or actual != context_tokens:
        raise ModelRuntimeError("model_context_mismatch", "The running model context differs from the selection; existing service was preserved")
    return True


def _windows_job():
    if os.name != "nt":
        raise ModelRuntimeError("unsupported_platform", "Managed GGUF loading requires the installed Windows runtime")
    name = "_soc_managed_windows_job"
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, PROJECT_ROOT / "scripts/windows_job.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module.WindowsJob()


def _ps_literal(value):
    return "'" + str(value).replace("'", "''") + "'"


class WindowsModelServer:
    """Own one verified launcher tree; never open or kill an arbitrary PID."""
    def __init__(self, profile, context_tokens, log_root, *, stop_event=None, timeout=240):
        self.profile, self.context_tokens = profile, context_tokens
        self.job, self.process = _windows_job(), None
        self.closed = False
        stop_event = stop_event or threading.Event()
        log_root = Path(log_root)
        log_root.mkdir(parents=True, exist_ok=False)
        receipt = log_root / "launch.json"
        script = PROJECT_ROOT / "scripts/models/start_local_model.ps1"
        powershell = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        # Every interpolated value is a trusted registry path, integer or enum.
        code = ("$ErrorActionPreference='Stop'; $launch=& " + _ps_literal(script)
                + " -Candidate " + profile.candidate + " -StorageRoot " + _ps_literal(profile.model_root)
                + " -RuntimeStorageRoot " + _ps_literal(profile.runtime_root) + " -ManifestPath " + _ps_literal(profile.manifest)
                + " -Port " + str(profile.port) + " -ContextTokens " + str(context_tokens)
                + " -ReasoningMode off -Parallel " + str(max(1, min(2, int(os.environ.get("SOC_RUNTIME_MODEL_SLOTS", "1") or 1))))
                + "; $launch | ConvertTo-Json | Set-Content -LiteralPath " + _ps_literal(receipt) + " -Encoding UTF8")
        environment = {key: value for key, value in os.environ.items()
                       if not key.upper().endswith("_KEY")
                       and not any(token in key.upper() for token in ("API_KEY", "TOKEN", "SECRET", "PASSWORD", "TRACING"))}
        for key in list(environment):
            if key.upper() in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"}:
                environment.pop(key)
        environment.update(NO_PROXY="127.0.0.1,localhost,::1")
        try:
            starter = self.job.spawn([str(powershell), "-NoProfile", "-NonInteractive", "-Command", code], cwd=PROJECT_ROOT,
                                     env=environment, stdout_path=log_root / "launcher.stdout.log", stderr_path=log_root / "launcher.stderr.log")
            deadline = time.monotonic() + timeout
            while starter.poll() is None and time.monotonic() < deadline:
                if stop_event.wait(.2):
                    raise ModelRuntimeError("model_start_cancelled", "Model loading stopped during service shutdown")
            if starter.poll() != 0 or not receipt.is_file():
                raise ModelRuntimeError("model_launch_failed", "The verified local launcher failed; inspect the model runtime log", 502)
            document = json.loads(receipt.read_text(encoding="utf-8-sig"))
            self.process = self.job.track(int(document["server_pid"]))
            while time.monotonic() < deadline:
                if stop_event.is_set():
                    raise ModelRuntimeError("model_start_cancelled", "Model loading stopped during service shutdown")
                if self.process.poll() is not None:
                    raise ModelRuntimeError("model_exited", "The selected local model exited while loading", 502)
                try:
                    if probe_profile(profile, context_tokens):
                        return
                except (OSError, ValueError):
                    pass
                stop_event.wait(.3)
            raise ModelRuntimeError("model_start_timeout", "The selected local model did not become ready within the loading deadline", 504)
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            self.job.terminate()
            deadline = time.monotonic() + 8
            while self.job.live_pids() and time.monotonic() < deadline:
                time.sleep(.05)
            if self.job.live_pids():
                raise ModelRuntimeError("model_shutdown_failed", "Owned model processes have not stopped yet", 502)
        finally:
            self.job.close()


class ManagedModelRuntime:
    """Stateful service-owned selection, with a quiescence hook from the API.

    ``quiesce`` must pause worker claims and reject new inference for its entire
    context, refusing entry if work is active. ``apply_settings`` swaps all
    engine/QA adapters while that context is held. No client can pass callables.
    """
    def __init__(self, settings, *, enabled=False, apply_settings=None, quiesce=None, profiles=None,
                 initial_candidate=None, launcher=None, probe=None, port_check=None, log_root=None, model_check=None):
        self.settings = settings
        self.enabled = bool(enabled)
        self.profiles = profiles if profiles is not None else pinned_profiles()
        self.apply_settings = apply_settings or (lambda _settings: None)
        self.quiesce = quiesce or nullcontext
        self.launcher = launcher or WindowsModelServer
        self.probe = probe or probe_profile
        self.port_check = port_check or listening
        # An injected port check (tests) treats every listener as a model service.
        self.model_check = model_check or (serves_soc_model if port_check is None else (lambda _port: True))
        self.log_root = Path(log_root or PROJECT_ROOT / "logs/model-runtime")
        inferred = next((key for key, profile in self.profiles.items() if profile.alias == settings.model_name), None)
        self.initial_candidate = initial_candidate or inferred or "gemma"
        self._lock = threading.RLock()
        self._operation = threading.Lock()
        self._thread = None
        self._stop = threading.Event()
        self._owned = None
        self._active = None
        self._context = None
        self._borrowed = False
        self._phase = "idle" if self.enabled else "disabled"
        self._error = None
        self._request_id = None
        self._requested = None
        self._changed_at = None

    def _selection(self, candidate, context_tokens):
        if candidate not in self.profiles:
            raise ModelRuntimeError("unknown_model", "Choose an installed allowlisted model", 422)
        if isinstance(context_tokens, bool) or not isinstance(context_tokens, int) or not 2048 <= context_tokens <= 32768:
            raise ModelRuntimeError("invalid_context", "Context must be an integer between 2048 and 32768 tokens", 422)
        profile = self.profiles[candidate]
        if not profile.model_path.is_file() or not profile.runtime_path.is_file():
            raise ModelRuntimeError("model_not_installed", "The selected GGUF or runtime file is missing; no download was attempted", 422)
        return profile

    def status(self):
        with self._lock:
            current = self.profiles.get(self._active)
            return {"enabled": self.enabled, "phase": self._phase, "switching": self._phase in {"starting", "switching"},
                    "active_candidate": self._active,
                    "active_model": current.alias if current else (self.settings.model_name or None) if not self.enabled else None,
                    "configured_model": self.settings.model_name or None,
                    "context_tokens": self._context or self.settings.model_context_tokens,
                    "owned": self._owned is not None, "borrowed": self._borrowed,
                    "thinking": "off", "request_id": self._request_id, "requested": self._requested,
                    "changed_at": self._changed_at, "error": self._error,
                    "models": [profile.public() for profile in self.profiles.values()],
                    "selection_scope": "All subsequent alert, case and assistant model calls; historical reports stay unchanged"}

    def _set_settings(self, profile, context_tokens):
        configured = replace(self.settings, model_provider="openai_compatible", model_base_url=profile.base_url,
                             model_name=profile.alias, model_api_key="", allow_remote_model=False,
                             model_context_tokens=context_tokens)
        configured.validate()
        self.apply_settings(configured)
        self.settings = configured

    def _assert_single_slot(self, target):
        for port in {profile.port for profile in self.profiles.values()}:
            if port != target.port and self.port_check(port) and self.model_check(port):
                raise ModelRuntimeError("other_model_running", "Another candidate service is already running; it was preserved. Stop it before loading a second GPU model")

    def _load(self, profile, context_tokens):
        self._assert_single_slot(profile)
        if self.port_check(profile.port):
            if not self.probe(profile, context_tokens):
                raise ModelRuntimeError("borrowed_model_loading", "An existing candidate is still loading; it was preserved")
            return None, True
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        server = self.launcher(profile, context_tokens, self.log_root / stamp, stop_event=self._stop)
        return server, False

    def start(self):
        if not self.enabled:
            return self.status()
        self._switch(self.initial_candidate, int(self.settings.model_context_tokens), initial=True)
        return self.status()

    def request_selection(self, candidate, context_tokens):
        if not self.enabled:
            raise ModelRuntimeError("model_management_disabled", "Start the workspace with run.ps1 to enable service-owned model selection")
        self._selection(candidate, context_tokens)
        with self._lock:
            if self._stop.is_set():
                raise ModelRuntimeError("runtime_stopping", "The model service is shutting down")
            if self._phase in {"starting", "switching"}:
                raise ModelRuntimeError("model_switch_busy", "A model selection is already in progress")
            if self._active == candidate and self._context == context_tokens and self._phase == "ready":
                return self.status()
            if self._borrowed and self._active is not None:
                old = self.profiles[self._active]
                if self.port_check(old.port):
                    raise ModelRuntimeError("borrowed_model_protected", "The active model was started outside this service and cannot be stopped by the dashboard. Stop it in its owning session first")
            # Admission leases store flags/counters, not thread-owned locks. The
            # API can reject active work here before returning an accepted switch.
            lease = self.quiesce()
            lease.__enter__()
            self._request_id = uuid.uuid4().hex
            self._requested = {"candidate": candidate, "context_tokens": context_tokens}
            self._phase, self._error = "switching", None
            self._thread = threading.Thread(target=self._background_switch, args=(candidate, context_tokens, lease), name="soc-model-switch", daemon=True)
            try:
                self._thread.start()
            except BaseException:
                lease.__exit__(*sys.exc_info())
                self._phase = "error"
                raise
            return self.status()

    def _background_switch(self, candidate, context_tokens, lease):
        try:
            self._switch(candidate, context_tokens, admission_reserved=True)
        except Exception as error:
            # Cover a file disappearing between admission and background launch,
            # as well as a failure while cleaning up the attempted model.
            with self._lock:
                if self._phase in {"starting", "switching"}:
                    self._phase = "error"
                    self._error = {"code": getattr(error, "code", "model_switch_failed"),
                                   "message": str(error) if isinstance(error, ModelRuntimeError) else "The local model change failed; inspect the runtime log",
                                   "previous_model_restored": False,
                                   "previous_model_preserved": self._owned is not None or self._borrowed}
        finally:
            lease.__exit__(None, None, None)

    def _switch(self, candidate, context_tokens, *, initial=False, admission_reserved=False):
        profile = self._selection(candidate, context_tokens)
        with self._operation:
            old_profile, old_context = self.profiles.get(self._active), self._context
            old_owned, old_borrowed = self._owned, self._borrowed
            stopped_old, new_owned = False, None
            with self._lock:
                self._phase = "starting" if initial else "switching"
                self._error = None
            try:
                with (nullcontext() if admission_reserved else self.quiesce()):
                    if self._stop.is_set():
                        raise ModelRuntimeError("runtime_stopping", "The model service is shutting down")
                    if old_borrowed and old_profile and self.port_check(old_profile.port):
                        raise ModelRuntimeError("borrowed_model_protected", "An existing model is not owned by this service and was preserved")
                    # A target-port conflict must be checked before stopping a working owned model.
                    if old_profile and profile.port != old_profile.port and self.port_check(profile.port):
                        raise ModelRuntimeError("candidate_port_occupied", "The target candidate port is occupied; the current model was preserved")
                    if old_owned:
                        old_owned.close()
                        stopped_old = True
                        with self._lock:
                            self._owned = None
                    new_owned, borrowed = self._load(profile, context_tokens)
                    self._set_settings(profile, context_tokens)
                    with self._lock:
                        self._owned, self._borrowed = new_owned, borrowed
                        self._active, self._context = candidate, context_tokens
                        self._phase, self._error = "ready", None
                        self._changed_at = datetime.now(timezone.utc).isoformat()
            except Exception as error:
                if new_owned:
                    new_owned.close()
                restored = False
                if stopped_old and old_profile and not self._stop.is_set():
                    try:
                        # Keep the old profile explicit in status if rollback succeeds.
                        restored_server, borrowed = self._load(old_profile, old_context)
                        self._set_settings(old_profile, old_context)
                        with self._lock:
                            self._owned, self._borrowed = restored_server, borrowed
                            self._active, self._context = old_profile.candidate, old_context
                        restored = True
                    except Exception:
                        with self._lock:
                            self._owned, self._borrowed, self._active, self._context = None, False, None, None
                with self._lock:
                    self._phase = "error"
                    self._error = {"code": getattr(error, "code", "model_switch_failed"),
                                   "message": str(error) if isinstance(error, ModelRuntimeError) else "The local model change failed; inspect the runtime log",
                                   "previous_model_restored": restored,
                                   "previous_model_preserved": not stopped_old and old_profile is not None}
                raise

    def wait(self, timeout=240):
        thread = self._thread
        if thread:
            thread.join(timeout)
        return self.status()

    def close(self):
        self._stop.set()
        if self._thread and self._thread is not threading.current_thread():
            self._thread.join(timeout=250)
        with self._operation:
            if self._owned:
                self._owned.close()
            with self._lock:
                self._owned = None
                self._phase = "stopped"
