"""One foreground owner for a pinned local model + Python/dashboard + npm n8n.

No installs, downloads, workflow deployment, test alerts, or .env edits. Health
checks use loopback only. Existing n8n/model services are borrowed, never killed.
Starting the real backend resumes its existing durable SQLite queue normally.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from socai.config import load_env_file
from windows_job import OwnedProcess, WindowsJob

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("Local health endpoint tried to redirect; no redirect was followed.")


HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
STOP = threading.Event()


class Cancelled(Exception):
    pass


@dataclass(frozen=True)
class ModelConfig:
    candidate: str
    model_root: Path
    runtime_root: Path
    manifest: Path
    context_tokens: int
    port: int
    alias: str

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"


def model_config(*, candidate="gemma", model_root=None, runtime_root=None,
                 manifest=None, context_tokens=16384) -> ModelConfig:
    if candidate not in {"gemma", "qwen", "tini"}:
        raise ValueError("Unknown pinned model candidate")
    if not isinstance(context_tokens, int) or isinstance(context_tokens, bool) or not 2048 <= context_tokens <= 32768:
        raise ValueError("Context tokens must be between 2048 and 32768")
    registry = ROOT / "config/models"
    manifest = Path(manifest) if manifest is not None else registry / (
        "qwen-gemma.json" if candidate == "gemma" else "candidates.json")
    if not manifest.resolve().is_relative_to(registry.resolve()):
        raise ValueError("Candidate manifest must stay inside config/models")
    candidates = json.loads(manifest.read_text(encoding="utf-8-sig"))["candidates"]
    selected = [item for item in candidates if item.get("id") == candidate]
    if len(selected) != 1:
        raise ValueError("Candidate manifest must select exactly one pinned model")
    item = selected[0]
    endpoint = urlsplit(item.get("base_url", ""))
    if (endpoint.scheme != "http" or endpoint.hostname != "127.0.0.1" or endpoint.path != "/v1"
            or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment
            or endpoint.port is None or not 1024 <= endpoint.port <= 65535
            or item.get("model") != "soc-" + candidate):
        raise ValueError("Pinned candidate must use its expected alias and a loopback endpoint")
    defaults = {"gemma": r"D:\AI_model\soc-gemma4-e4b", "qwen": r"D:\AI_model\soc-qwen3-4b",
                "tini": r"D:\AI_model\soc-tiny-cybersec-8B-A1B"}
    return ModelConfig(candidate, Path(model_root or defaults[candidate]).absolute(),
                       Path(runtime_root or defaults["qwen"]).absolute(), manifest.absolute(),
                       int(context_tokens), endpoint.port, item["model"])


def say(message: str) -> None:
    print(message, flush=True)


def get_json(url: str) -> tuple[int, dict]:
    try:
        response = HTTP.open(url, timeout=1)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        payload = response.read(262145)
        if len(payload) > 262144:
            raise ValueError("Unexpectedly large local health response")
        return response.status, json.loads(payload.decode("utf-8"))


def listening(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
            return True
    except OSError:
        return False


def require_available(port: int) -> None:
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            listener.bind(("127.0.0.1", port))
        except OSError:
            raise RuntimeError(f"Port {port} is occupied. Stop that service yourself before running .\\run.ps1; nothing was killed.") from None


def wait_for(label: str, ready, *, timeout: float = 180,
             guard: OwnedProcess | None = None) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if STOP.is_set():
            raise Cancelled()
        if guard is not None and guard.poll() is not None:
            raise RuntimeError(f"{label} exited during startup. See its stderr/stdout log.")
        try:
            if ready():
                return
        except (OSError, ValueError, urllib.error.URLError):
            pass
        STOP.wait(0.4)
    raise RuntimeError(f"{label} did not become ready within {timeout:g}s. See the log folder.")


def model_ready(config: ModelConfig) -> bool:
    origin = config.base_url.removesuffix("/v1")
    status, health = get_json(origin + "/health")
    if status == 503:  # A previously started model may still be loading.
        return False
    if status != 200 or health.get("status") != "ok":
        raise RuntimeError(f"Port {config.port} is not the expected healthy llama.cpp server; it was left untouched.")
    status, models = get_json(config.base_url + "/models")
    if status != 200 or config.alias not in {model.get("id") for model in models.get("data", [])}:
        raise RuntimeError(f"Port {config.port} does not expose model alias {config.alias}; it was left untouched.")
    status, props = get_json(origin + "/props")
    actual_context = props.get("default_generation_settings", {}).get("n_ctx")
    if status != 200 or actual_context != config.context_tokens:
        raise RuntimeError(f"Model context is {actual_context!r}, expected {config.context_tokens}. Existing server was left untouched.")
    return True


def n8n_ready() -> bool:
    status, health = get_json("http://127.0.0.1:5678/healthz/readiness")
    if status != 200 or health.get("status") != "ok":
        return False
    status, settings = get_json("http://127.0.0.1:5678/rest/settings")
    # Logged-out n8n intentionally returns only this limited public settings set.
    if status != 200 or not {"authCookie", "userManagement", "settingsMode"}.issubset(settings.get("data", {})):
        raise RuntimeError("Port 5678 is not the expected n8n instance; it was left untouched.")
    return True


EMBEDDING_PORT = 8090
DEFAULT_EMBEDDING_MODEL = r"D:\AI_model\embeddings\Qwen3-Embedding-0.6B-Q8_0.gguf"


def embeddings_ready() -> bool:
    status, health = get_json(f"http://127.0.0.1:{EMBEDDING_PORT}/health")
    return status == 200 and health.get("status") == "ok"


def start_embeddings(stack, config, base_env: dict[str, str], runtime_env: dict[str, str]) -> str:
    """Local embedding server (same pinned llama.cpp build) for the assistant's hybrid search; optional."""
    if runtime_env.get("SOC_EMBEDDING_ENABLED", "true").lower() not in {"1", "true", "yes", "on"}:
        return "OFF (SOC_EMBEDDING_ENABLED=false); keyword search only"
    if listening(EMBEDDING_PORT):
        stack.borrowed.append(f"embeddings :{EMBEDDING_PORT}")
        return f"ON (existing server :{EMBEDDING_PORT})"
    model = Path(runtime_env.get("SOC_EMBEDDING_MODEL", DEFAULT_EMBEDDING_MODEL))
    runtime = json.loads((ROOT / "config/models/runtime.json").read_text(encoding="utf-8-sig"))
    executable = config.runtime_root / runtime["install_directory"] / "llama-server.exe"
    if not model.is_file() or not executable.is_file():
        runtime_env["SOC_EMBEDDING_ENABLED"] = "false"
        return f"OFF (missing {model if not model.is_file() else executable}); keyword search only"
    process = stack.spawn("embeddings", [str(executable), "-m", str(model), "--embedding", "--pooling", "last", "--host", "127.0.0.1",
                                         "--port", str(EMBEDDING_PORT), "-c", "4096", "-b", "2048", "-ub", "2048", "-ngl", "99", "-np", "2",
                                         "--alias", "soc-embed"], base_env)
    stack.services["Embeddings"] = process
    wait_for("Embedding model", embeddings_ready, guard=process, timeout=120)
    return f"ON ({model.name}, hybrid BM25 + vector search)"


def opensearch_ready(url: str) -> bool:
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url + "/_cluster/health", timeout=3) as response:
            return response.status == 200
    except (OSError, ValueError):
        return False


def backend_ready() -> bool:
    status, health = get_json("http://127.0.0.1:8000/api/health")
    return status == 200 and health.get("service") == "soc-runtime" and health.get("worker_alive") is True


def n8n_command() -> list[str]:
    node = shutil.which("node")
    if not node:
        raise RuntimeError("Node.js is not on PATH. Open the PowerShell window where n8n start works.")
    shim = shutil.which("n8n")
    candidates = [Path(shim).parent / "node_modules/n8n/bin/n8n"] if shim else []
    candidates.append(Path(os.environ.get("APPDATA", "")) / "npm/node_modules/n8n/bin/n8n")
    cli = next((path for path in candidates if path.is_file()), None)
    if cli is None:
        raise RuntimeError("Cannot find the existing npm n8n CLI. No installation was attempted.")
    return [node, str(ROOT / "scripts/run_n8n.cjs"), str(cli)]


def preflight(config: ModelConfig) -> tuple[dict[str, str], dict[str, str], bool, bool, list[str]]:
    # Do not inject project secrets into model/npm child environments. The npm
    # CLI may itself load .env, matching the user's existing `n8n start` behavior.
    base_env = dict(os.environ)
    load_env_file()
    runtime_env = dict(os.environ)
    runtime_env.update({
        "SOC_RUNTIME_MODEL_PROVIDER": "openai_compatible",
        "SOC_RUNTIME_MODEL_BASE_URL": config.base_url,
        "SOC_RUNTIME_MODEL_NAME": config.alias,
        "SOC_RUNTIME_MODEL_API_KEY": "",
        "SOC_RUNTIME_EXTERNAL_ENABLED": runtime_env.get("SOC_RUNTIME_EXTERNAL_ENABLED", "false"),
        "SOC_RUNTIME_ALLOW_REMOTE_MODEL": "false",
        # Two model slots share the GPU: one call can take twice as long, and a format repair is a second call.
        "SOC_RUNTIME_REQUEST_TIMEOUT": "90",
        "SOC_RUNTIME_TRIAGE_DEADLINE": runtime_env.get("SOC_RUNTIME_TRIAGE_DEADLINE", "150"),
        "SOC_RUNTIME_MAX_PROMPT_CHARS": str(min(96000, max(32000, config.context_tokens * 3))),
        "SOC_RUNTIME_QA_MAX_PROMPT_CHARS": runtime_env.get("SOC_RUNTIME_QA_MAX_PROMPT_CHARS", str(min(96000, max(32000, config.context_tokens * 3)))),
        "SOC_RUNTIME_MODEL_CONTEXT_TOKENS": str(config.context_tokens),
        "SOC_RUNTIME_MANAGED_MODEL": "1",
        "SOC_RUNTIME_INITIAL_CANDIDATE": config.candidate,
        "SOC_RUNTIME_MANAGED_MODEL_ROOT": str(config.model_root),
        "SOC_RUNTIME_MANAGED_RUNTIME_ROOT": str(config.runtime_root),
        "SOC_RUNTIME_MANAGED_MANIFEST": str(config.manifest),
        "SOC_RUNTIME_OUTPUT_MAX_TOKENS": "1800",
        # Two model slots and two alert-triage lanes (measured +30% throughput on a 12 GB GPU); set 1 to save VRAM.
        "SOC_RUNTIME_MODEL_SLOTS": runtime_env.get("SOC_RUNTIME_MODEL_SLOTS", "2"),
        "LANGSMITH_TRACING": "false", "LANGCHAIN_TRACING_V2": "false",
        "NO_PROXY": "127.0.0.1,localhost,::1",
        "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8",
    })
    for name in ("SOC_RUNTIME_API_KEY", "SOC_RUNTIME_SERVICE_KEY"):
        if len(runtime_env.get(name, "")) < 24:
            raise RuntimeError(f"Missing/short {name}. Run .venv\\Scripts\\python.exe scripts\\run_soc_runtime.py --bootstrap once first.")
    for name in ("uvicorn", "fastapi", "langgraph"):
        if importlib.util.find_spec(name) is None:
            raise RuntimeError(f"Missing {name} dependency. Run uv sync --frozen first.")
    if not (ROOT / "viewer/dist/index.html").is_file():
        raise RuntimeError("Missing built dashboard. Run npm run build in viewer first.")
    # Reject backend conflicts before launching any new service. Its database and
    # model configuration cannot be inferred safely from an unauthenticated GET.
    require_available(8000)
    borrow_model, borrow_n8n = listening(config.port), listening(5678)
    if borrow_model:
        say(f"{config.alias} already running: checking alias/context/health (this session will not stop it).")
        wait_for("Existing model", lambda: model_ready(config))
    else:
        require_available(config.port)
        manifest_root = ROOT / "config/models"
        runtime = json.loads((manifest_root / "runtime.json").read_text(encoding="utf-8-sig"))
        candidates = json.loads(config.manifest.read_text(encoding="utf-8-sig"))
        candidate = next(item for item in candidates["candidates"] if item["id"] == config.candidate)
        for path in (config.runtime_root / runtime["install_directory"] / "llama-server.exe",
                     config.model_root / runtime["model_directory"] / candidate["artifact"]["filename"]):
            if not path.is_file():
                raise RuntimeError(f"Missing local model/runtime file: {path}. No download was attempted.")
    command = []
    if borrow_n8n:
        say("n8n already running: checking health (this session will not stop it).")
        wait_for("Existing n8n", n8n_ready, timeout=30)
    else:
        require_available(5678)
        command = n8n_command()
    return base_env, runtime_env, borrow_model, borrow_n8n, command


def ps_literal(value: Path | str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


class Stack:
    def __init__(self, log_dir: Path):
        self.log_dir = log_dir
        self.job = WindowsJob()
        self.services: dict[str, OwnedProcess] = {}
        self.borrowed: list[str] = []
        self.model_pids: set[int] = set()
        self.closed = False

    def spawn(self, name: str, argv: list[str], env: dict[str, str]) -> OwnedProcess:
        return self.job.spawn(argv, cwd=ROOT, env=env,
                              stdout_path=self.log_dir / f"{name}.stdout.log",
                              stderr_path=self.log_dir / f"{name}.stderr.log")

    def start_model(self, config: ModelConfig, env: dict[str, str]) -> None:
        powershell = Path(env.get("SYSTEMROOT", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        receipt = self.log_dir / "model-launch.json"
        script = ROOT / "scripts/models/start_local_model.ps1"
        # Fixed PowerShell code, quoted literal paths only; no evaluated user code.
        code = ("$ErrorActionPreference = 'Stop'; "
                f"$launch = & {ps_literal(script)} -Candidate {config.candidate} "
                f"-StorageRoot {ps_literal(config.model_root)} -RuntimeStorageRoot {ps_literal(config.runtime_root)} "
                f"-ManifestPath {ps_literal(config.manifest)} -Port {config.port} "
                f"-ContextTokens {config.context_tokens} -ReasoningMode off; "
                f"$launch | ConvertTo-Json | Set-Content -LiteralPath {ps_literal(receipt)} -Encoding UTF8")
        starter = self.spawn("model-starter", [str(powershell), "-NoProfile", "-NonInteractive", "-Command", code], env)
        wait_for("Model hash check / launch", lambda: starter.poll() is not None, timeout=180)
        if starter.poll() != 0 or not receipt.is_file():
            raise RuntimeError("Model launcher failed. See model-starter.stderr.log; model files were preserved.")
        details = json.loads(receipt.read_text(encoding="utf-8-sig"))
        self.services[config.alias] = self.job.track(int(details["server_pid"]))
        wait_for("Model loading", lambda: model_ready(config), guard=self.services[config.alias])
        self.model_pids = self.job.live_pids()
        say(f"{config.alias} ready: {config.base_url}, context {config.context_tokens} (owned by this session)")

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        say("Stopping services started by this session...")
        # Keep the model alive while API/n8n flush their state. This is targeted
        # Ctrl+Break, not a console-wide Ctrl+C or a kill by executable name.
        graceful = [self.services[name] for name in ("Python/dashboard", "n8n", "SIEM connector") if name in self.services]
        try:
            for process in graceful:
                process.send_break()
            deadline = time.monotonic() + (15 if graceful else 0)
            while self.job.live_pids() - self.model_pids and time.monotonic() < deadline:
                time.sleep(0.1)
            if self.job.live_pids() - self.model_pids:
                say("Grace period elapsed; stopping remaining owned processes. Pending SQLite work can resume next launch.")
        finally:
            try:
                self.job.terminate()
                deadline = time.monotonic() + 5
                # The model starter/venv redirector can exit before descendants.
                # Verify the complete job is empty, including hidden model
                # children never reached by a successful launch receipt.
                while True:
                    remaining = self.job.live_pids()
                    running_handles = [process.pid for process in self.job.processes if process.poll() is None]
                    if not remaining and not running_handles:
                        break
                    if time.monotonic() >= deadline:
                        raise RuntimeError("Owned processes have not finished stopping; the job handle will still be closed.")
                    time.sleep(0.05)
                shutdown = {
                    "owned_job_empty": True,
                    "all_owned_processes_stopped": True,
                    "owned_processes": {name: process.pid for name, process in self.services.items()},
                    "borrowed_services_preserved": self.borrowed,
                    "model_files_and_databases_preserved": True,
                }
                (self.log_dir / "shutdown.json").write_text(json.dumps(shutdown, indent=2), encoding="utf-8")
            finally:
                self.job.close()
        say("Stopped. Model files and databases were kept.")
        if self.borrowed:
            say("Left running (started before this session): " + ", ".join(self.borrowed))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", choices=("gemma", "qwen", "tini"), default="gemma")
    parser.add_argument("--model-root", type=Path)
    parser.add_argument("--runtime-root", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--context-tokens", type=int, default=16384)
    parser.add_argument("--check", action="store_true", help="Read-only preflight; do not launch services")
    args = parser.parse_args()
    for signum in (signal.SIGINT, signal.SIGBREAK):
        signal.signal(signum, lambda *_: STOP.set())
    stack = None
    try:
        config = model_config(candidate=args.candidate, model_root=args.model_root,
                              runtime_root=args.runtime_root, manifest=args.manifest,
                              context_tokens=args.context_tokens)
        say(f"SOC L1 | {config.alias}, context {config.context_tokens} + Python/LangGraph/RAG + n8n")
        base_env, runtime_env, borrow_model, borrow_n8n, n8n_argv = preflight(config)
        if args.check:
            say("Preflight passed. No services started, no files changed.")
            return 0
        if STOP.is_set():
            raise Cancelled()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        log_dir = ROOT / "logs/launcher" / stamp
        log_dir.mkdir(parents=True, exist_ok=False)
        say(f"Session logs: {log_dir}")
        stack = Stack(log_dir)
        if borrow_model:
            stack.borrowed.append(f"{config.alias} :{config.port}")
        else:
            say(f"Python/dashboard will own {config.alias}; models can be changed in the UI.")
        python = ROOT / ".venv/Scripts/python.exe"
        embeddings = start_embeddings(stack, config, base_env, runtime_env)
        backend = stack.spawn("python", [str(python), "-B", str(ROOT / "scripts/run_soc_runtime.py"), "--port", "8000"], runtime_env)
        stack.services["Python/dashboard"] = backend
        wait_for("Python/dashboard and local model", backend_ready, guard=backend, timeout=240)
        say("Python/dashboard ready: http://127.0.0.1:8000")
        if borrow_n8n:
            stack.borrowed.append("n8n :5678")
        else:
            n8n_env = base_env | {"N8N_PORT": "5678", "N8N_LISTEN_ADDRESS": "127.0.0.1"}
            n8n = stack.spawn("n8n", n8n_argv, n8n_env)
            stack.services["n8n"] = n8n
            wait_for("n8n", n8n_ready, guard=n8n, timeout=180)
        siem = "OFF"
        if runtime_env.get("SOC_OPENSEARCH_ENABLED", "false").lower() in {"1", "true", "yes", "on"}:
            url = runtime_env.get("SOC_OPENSEARCH_URL", "http://127.0.0.1:9200").rstrip("/")
            interval = runtime_env.get("SOC_SIEM_PULL_SECONDS", "5")
            if not opensearch_ready(url):
                siem = f"OpenSearch not reachable at {url}; start it (lab/opensearch-local/start-opensearch.ps1) and run .\\run.ps1 again"
            elif interval.isdecimal() and int(interval) > 0:
                # Security Analytics findings -> n8n alert webhook, the same path an external SIEM uses.
                stack.services["SIEM connector"] = stack.spawn("siem", [str(python), "-B", str(ROOT / "scripts/pull_security_analytics.py"),
                                                                        "--loop", interval], runtime_env)
                siem = f"ON ({url}, findings every {interval}s -> n8n)"
            else:
                siem = f"context only ({url}); findings connector disabled"
        external_on = runtime_env.get("SOC_RUNTIME_EXTERNAL_ENABLED", "false").lower() in {"1", "true", "yes", "on"}
        providers = [name for name, key in (("AbuseIPDB", "ABUSEIPDB_API_KEY"), ("VirusTotal", "VIRUSTOTAL_API_KEY")) if runtime_env.get(key)]
        telegram = all(runtime_env.get(key) for key in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID")) and             runtime_env.get("SOC_TELEGRAM_ENABLED", "false").lower() in {"1", "true", "yes", "on"}
        manifest = {"started_at": stamp, "owned": {name: process.pid for name, process in stack.services.items()},
                    "borrowed": stack.borrowed, "dashboard": "http://127.0.0.1:8000",
                    "external_tools_enabled": external_on, "model": config.alias,
                    "model_base_url": config.base_url, "model_context_tokens": config.context_tokens,
                    "model_reasoning": "off", "candidate_manifest": str(config.manifest)}
        (log_dir / "session.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        say(f"n8n: http://127.0.0.1:5678 | model API: {config.base_url}")
        say("Login: use SOC_RUNTIME_API_KEY from .env, or your existing analyst account.")
        ti = ("ON (" + ", ".join(providers) + ")" if providers else "ON, no provider key yet") if external_on else "OFF"
        say(f"Existing SQLite queue resumes normally. No test alerts submitted. Threat intel: {ti}. Telegram: {'ON' if telegram else 'not configured'}.")
        say(f"OpenSearch / SIEM: {siem}.")
        say(f"Assistant semantic search: {embeddings}.")
        say("READY. Keep this window open. Press Ctrl+C here to stop this session.")
        while not STOP.wait(0.5):
            for name, process in stack.services.items():
                if process.poll() is not None:
                    raise RuntimeError(f"{name} stopped unexpectedly. See session logs.")
        return 0
    except Cancelled:
        return 0
    except Exception as error:
        say(f"ERROR: {error}")
        return 1
    finally:
        if stack is not None:
            stack.close()


if __name__ == "__main__":
    sys.exit(main())
