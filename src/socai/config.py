from __future__ import annotations

import os
import hashlib
import secrets
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def load_env_file(path: str | Path | None = None, *, override: bool = False) -> dict[str, str]:
    """Read literal dotenv values without shell expansion or logging their contents."""
    env_path = Path(path) if path is not None else PROJECT_ROOT / ".env"
    values: dict[str, str] = {}
    if not env_path.exists():
        return values
    for line in env_path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        name, separator, value = line.partition("=")
        name, value = name.strip(), value.strip()
        if not separator or not name or not name.replace("_", "a").isalnum():
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        else:
            value = value.split(" #", 1)[0].rstrip()
        values[name] = value
        if override or name not in os.environ:
            os.environ[name] = value
    return values


def ensure_local_secrets(path: str | Path | None = None) -> list[str]:
    """Append missing local service keys, preserving every existing user setting."""
    env_path = Path(path) if path is not None else PROJECT_ROOT / ".env"
    values = load_env_file(env_path)
    additions: dict[str, str] = {}
    for name in ("SOC_RUNTIME_API_KEY", "SOC_INGEST_API_KEY", "SOC_RUNTIME_SERVICE_KEY", "SOC_RUNTIME_AUDIT_KEY"):
        if not os.environ.get(name) and not values.get(name):
            additions[name] = secrets.token_urlsafe(36)
    if additions:
        with env_path.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write("\n# Local SOC runtime service keys; do not share or commit.\n")
            for name, value in additions.items():
                stream.write(f"{name}={value}\n")
                os.environ[name] = value
    return list(additions)


def _flag(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    db_path: Path = PROJECT_ROOT / "data" / "runtime" / "soc.sqlite3"
    api_key: str = field(default="", repr=False)
    model_provider: str = "none"
    model_base_url: str = "http://127.0.0.1:11434"
    model_name: str = ""
    model_api_key: str = field(default="", repr=False)
    request_timeout: float = 45.0
    max_rounds: int = 6
    max_tool_attempts: int = 5
    run_deadline: float = 300.0
    external_enabled: bool = False
    vt_api_key: str = field(default="", repr=False)
    abuseipdb_api_key: str = field(default="", repr=False)
    allow_remote_model: bool = False
    service_key: str = field(default="", repr=False)
    audit_key: str = field(default="", repr=False)
    session_hours: int = 8
    correlation_minutes: int = 30
    max_pending: int = 10000
    store_redacted_prompts: bool = False
    max_prompt_chars: int = 32000
    model_context_tokens: int = 8192
    output_max_tokens: int = 1800
    qa_output_max_tokens: int = 1800
    qa_max_prompt_chars: int = 48000
    triage_debounce_seconds: float = 2.0
    triage_output_max_tokens: int = 1200
    triage_max_prompt_chars: int = 20000
    triage_deadline: float = 60.0
    repeat_window_seconds: float = 300.0
    case_repeat_threshold: int = 10
    case_min_automatic_alerts: int = 2
    case_max_snapshot_alerts: int = 32
    case_max_span_minutes: int = 240
    case_debounce_seconds: float = 30.0
    case_cooldown_seconds: float = 120.0
    case_max_rounds: int = 3
    case_max_tool_attempts: int = 3
    case_output_max_tokens: int = 4096
    case_max_prompt_chars: int = 48000
    case_deadline: float = 180.0
    reference_tools_enabled: bool = True
    ti_cache_seconds: int = 3600
    ti_daily_limit: int = 400
    ti_vt_interval: float = 15.0
    ti_abuse_interval: float = 1.0
    triage_ti_lookups: int = 1
    authorized_source_guard: bool = True
    telegram_enabled: bool = False
    telegram_timeout: float = 10.0
    telegram_cooldown: int = 300
    telegram_max_age: int = 1800
    telegram_max_attempts: int = 5
    dashboard_public_url: str = ""
    notify_webhook_url: str = ""
    notify_webhook_key: str = field(default="", repr=False)
    external_enrichment_wait: int = 45
    playbook_handoff_seconds: int = 300
    opensearch_enabled: bool = False
    opensearch_url: str = ""
    opensearch_username: str = ""
    opensearch_password: str = field(default="", repr=False)
    opensearch_api_key: str = field(default="", repr=False)
    opensearch_index: str = "logs-*"
    opensearch_time_field: str = "@timestamp"
    opensearch_verify_tls: bool = True
    opensearch_ca_cert: str = ""
    opensearch_timeout: float = 10.0
    opensearch_window_minutes: int = 30
    opensearch_max_events: int = 20
    opensearch_max_chars: int = 8000
    opensearch_triage_context: bool = True
    model_slots: int = 1
    embedding_enabled: bool = False
    embedding_url: str = "http://127.0.0.1:8090/v1"
    embedding_model_name: str = "soc-embed"

    @classmethod
    def from_env(cls) -> "Settings":
        load_env_file()
        # The local runtime never enables cloud tracing implicitly.
        os.environ["LANGSMITH_TRACING"] = "false"
        os.environ["LANGCHAIN_TRACING_V2"] = "false"
        db_path = Path(os.environ.get("SOC_RUNTIME_DB", "data/runtime/soc.sqlite3"))
        if not db_path.is_absolute():
            db_path = PROJECT_ROOT / db_path
        settings = cls(
            db_path=db_path,
            api_key=os.environ.get("SOC_RUNTIME_API_KEY", ""),
            model_provider=os.environ.get("SOC_RUNTIME_MODEL_PROVIDER", "none").strip(),
            model_base_url=os.environ.get("SOC_RUNTIME_MODEL_BASE_URL", "http://127.0.0.1:11434").rstrip("/"),
            model_name=os.environ.get("SOC_RUNTIME_MODEL_NAME", "").strip(),
            model_api_key=os.environ.get("SOC_RUNTIME_MODEL_API_KEY", ""),
            request_timeout=float(os.environ.get("SOC_RUNTIME_REQUEST_TIMEOUT", "45")),
            max_rounds=int(os.environ.get("SOC_RUNTIME_MAX_ROUNDS", "6")),
            max_tool_attempts=int(os.environ.get("SOC_RUNTIME_MAX_TOOL_ATTEMPTS", "5")),
            run_deadline=float(os.environ.get("SOC_RUNTIME_RUN_DEADLINE", "300")),
            external_enabled=_flag("SOC_RUNTIME_EXTERNAL_ENABLED"),
            vt_api_key=os.environ.get("VIRUSTOTAL_API_KEY", ""),
            abuseipdb_api_key=os.environ.get("ABUSEIPDB_API_KEY", ""),
            allow_remote_model=_flag("SOC_RUNTIME_ALLOW_REMOTE_MODEL"),
            service_key=os.environ.get("SOC_RUNTIME_SERVICE_KEY", ""),
            audit_key=os.environ.get("SOC_RUNTIME_AUDIT_KEY", ""),
            session_hours=int(os.environ.get("SOC_RUNTIME_SESSION_HOURS", "8")),
            correlation_minutes=int(os.environ.get("SOC_RUNTIME_CORRELATION_MINUTES", "30")),
            max_pending=int(os.environ.get("SOC_RUNTIME_MAX_PENDING", "10000")),
            store_redacted_prompts=_flag("SOC_RUNTIME_STORE_REDACTED_PROMPTS"),
            max_prompt_chars=int(os.environ.get("SOC_RUNTIME_MAX_PROMPT_CHARS", "32000")),
            qa_output_max_tokens=int(os.environ.get("SOC_RUNTIME_QA_OUTPUT_MAX_TOKENS", "1800")),
            qa_max_prompt_chars=int(os.environ.get("SOC_RUNTIME_QA_MAX_PROMPT_CHARS", "48000")),
            model_context_tokens=int(os.environ.get("SOC_RUNTIME_MODEL_CONTEXT_TOKENS", "8192")),
            output_max_tokens=int(os.environ.get("SOC_RUNTIME_OUTPUT_MAX_TOKENS", "1800")),
            triage_debounce_seconds=float(os.environ.get("SOC_RUNTIME_TRIAGE_DEBOUNCE_SECONDS", "2")),
            triage_output_max_tokens=int(os.environ.get("SOC_RUNTIME_TRIAGE_OUTPUT_MAX_TOKENS", "1200")),
            triage_max_prompt_chars=int(os.environ.get("SOC_RUNTIME_TRIAGE_MAX_PROMPT_CHARS", "20000")),
            triage_deadline=float(os.environ.get("SOC_RUNTIME_TRIAGE_DEADLINE", "60")),
            repeat_window_seconds=float(os.environ.get("SOC_RUNTIME_REPEAT_WINDOW_SECONDS", "300")),
            case_repeat_threshold=int(os.environ.get("SOC_RUNTIME_CASE_REPEAT_THRESHOLD", "10")),
            case_min_automatic_alerts=int(os.environ.get("SOC_RUNTIME_CASE_MIN_AUTOMATIC_ALERTS", "2")),
            case_max_snapshot_alerts=int(os.environ.get("SOC_RUNTIME_CASE_MAX_SNAPSHOT_ALERTS", "32")),
            case_max_span_minutes=int(os.environ.get("SOC_RUNTIME_CASE_MAX_SPAN_MINUTES", "240")),
            case_debounce_seconds=float(os.environ.get("SOC_RUNTIME_CASE_DEBOUNCE_SECONDS", "30")),
            case_cooldown_seconds=float(os.environ.get("SOC_RUNTIME_CASE_COOLDOWN_SECONDS", "120")),
            case_max_rounds=int(os.environ.get("SOC_RUNTIME_CASE_MAX_ROUNDS", "3")),
            case_max_tool_attempts=int(os.environ.get("SOC_RUNTIME_CASE_MAX_TOOL_ATTEMPTS", "3")),
            case_output_max_tokens=int(os.environ.get("SOC_RUNTIME_CASE_OUTPUT_MAX_TOKENS", "4096")),
            case_max_prompt_chars=int(os.environ.get("SOC_RUNTIME_CASE_MAX_PROMPT_CHARS", "48000")),
            case_deadline=float(os.environ.get("SOC_RUNTIME_CASE_DEADLINE", "180")),
            reference_tools_enabled=_flag("SOC_RUNTIME_REFERENCE_TOOLS_ENABLED", False),
            ti_cache_seconds=int(os.environ.get("SOC_TI_CACHE_SECONDS", "3600")),
            ti_daily_limit=int(os.environ.get("SOC_TI_DAILY_LIMIT", "400")),
            ti_vt_interval=float(os.environ.get("SOC_TI_VIRUSTOTAL_INTERVAL_SECONDS", "15")),
            ti_abuse_interval=float(os.environ.get("SOC_TI_ABUSEIPDB_INTERVAL_SECONDS", "1")),
            triage_ti_lookups=int(os.environ.get("SOC_RUNTIME_TRIAGE_TI_LOOKUPS", "1")),
            authorized_source_guard=_flag("SOC_RUNTIME_AUTHORIZED_SOURCE_GUARD", True),
            telegram_enabled=_flag("SOC_TELEGRAM_ENABLED"),
            telegram_timeout=float(os.environ.get("SOC_TELEGRAM_TIMEOUT_SECONDS", "10")),
            telegram_cooldown=int(os.environ.get("SOC_TELEGRAM_COOLDOWN_SECONDS", "300")),
            telegram_max_age=int(os.environ.get("SOC_TELEGRAM_MAX_AGE_SECONDS", "1800")),
            telegram_max_attempts=int(os.environ.get("SOC_TELEGRAM_MAX_ATTEMPTS", "5")),
            dashboard_public_url=os.environ.get("SOC_DASHBOARD_PUBLIC_URL", "").rstrip("/"),
            notify_webhook_url=(os.environ.get("SOC_NOTIFY_WEBHOOK_URL") or (os.environ.get("N8N_BASE_URL", "").rstrip("/") + "/webhook/soc-notify" if os.environ.get("N8N_BASE_URL") else "")).strip(),
            notify_webhook_key=os.environ.get("SOC_NOTIFY_WEBHOOK_KEY") or os.environ.get("SOC_INGEST_API_KEY", ""),
            external_enrichment_wait=int(os.environ.get("SOC_EXTERNAL_ENRICHMENT_WAIT_SECONDS", "45")),
            playbook_handoff_seconds=int(os.environ.get("SOC_PLAYBOOK_HANDOFF_SECONDS", "300")),
            opensearch_enabled=_flag("SOC_OPENSEARCH_ENABLED"),
            opensearch_url=os.environ.get("SOC_OPENSEARCH_URL", "").strip().rstrip("/"),
            opensearch_username=os.environ.get("SOC_OPENSEARCH_USERNAME", ""),
            opensearch_password=os.environ.get("SOC_OPENSEARCH_PASSWORD", ""),
            opensearch_api_key=os.environ.get("SOC_OPENSEARCH_API_KEY", ""),
            opensearch_index=os.environ.get("SOC_OPENSEARCH_INDEX", "logs-*").strip(),
            opensearch_time_field=os.environ.get("SOC_OPENSEARCH_TIME_FIELD", "@timestamp").strip(),
            opensearch_verify_tls=_flag("SOC_OPENSEARCH_VERIFY_TLS", True),
            opensearch_ca_cert=os.environ.get("SOC_OPENSEARCH_CA_CERT", "").strip(),
            opensearch_timeout=float(os.environ.get("SOC_OPENSEARCH_TIMEOUT_SECONDS", "10")),
            opensearch_window_minutes=int(os.environ.get("SOC_OPENSEARCH_WINDOW_MINUTES", "30")),
            opensearch_max_events=int(os.environ.get("SOC_OPENSEARCH_MAX_EVENTS", "20")),
            opensearch_max_chars=int(os.environ.get("SOC_OPENSEARCH_MAX_CHARS", "8000")),
            opensearch_triage_context=_flag("SOC_OPENSEARCH_TRIAGE_CONTEXT", True),
            model_slots=max(1, min(4, int(os.environ.get("SOC_RUNTIME_MODEL_SLOTS", "1") or 1))),
            embedding_enabled=_flag("SOC_EMBEDDING_ENABLED", True),
            embedding_url=os.environ.get("SOC_EMBEDDING_URL", "http://127.0.0.1:8090/v1").strip().rstrip("/"),
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        if not 60 <= self.ti_cache_seconds <= 86400 or not 1 <= self.ti_daily_limit <= 100000:
            raise ValueError("Invalid threat intelligence cache or daily limit")
        if not all(math.isfinite(v) and 0 <= v <= 3600 for v in (self.ti_vt_interval, self.ti_abuse_interval)):
            raise ValueError("Invalid threat intelligence provider interval")
        if not 0 <= self.triage_ti_lookups <= 2:
            raise ValueError("Triage allows at most two AI-selected TI lookups")
        if not math.isfinite(self.telegram_timeout) or not 1 <= self.telegram_timeout <= 30 or not 0 <= self.telegram_cooldown <= 86400 or not 1 <= self.telegram_max_attempts <= 10:
            raise ValueError("Invalid Telegram delivery limits")
        if self.notify_webhook_url:
            target = urlsplit(self.notify_webhook_url)
            if target.scheme not in {"http", "https"} or not target.hostname or target.username or target.password or target.query or target.fragment                     or (target.scheme == "http" and target.hostname not in {"localhost", "127.0.0.1", "::1"}):
                raise ValueError("Notify webhook must be a local HTTP or remote HTTPS URL without credentials")
        if not 5 <= self.external_enrichment_wait <= 300 or not 30 <= self.playbook_handoff_seconds <= 3600:
            raise ValueError("Invalid playbook timing limits")
        if self.dashboard_public_url:
            public = urlsplit(self.dashboard_public_url)
            if public.scheme not in {"http", "https"} or not public.hostname or public.username or public.password or public.query or public.fragment:
                raise ValueError("Dashboard URL must be HTTP(S) without credentials, query or fragment")
        if self.opensearch_enabled:
            from socai.ingest.opensearch import valid_index_setting, is_loopback
            target = urlsplit(self.opensearch_url)
            if target.scheme not in {"http", "https"} or not target.hostname or target.username or target.password or target.query or target.fragment or target.path not in {"", "/"}:
                raise ValueError("SOC_OPENSEARCH_URL must be an http(s) origin such as https://127.0.0.1:9200")
            if target.scheme == "http" and (self.opensearch_password or self.opensearch_api_key) and not is_loopback(self.opensearch_url):
                raise ValueError("OpenSearch credentials over plain HTTP are only allowed on loopback; use https")
            if not valid_index_setting(self.opensearch_index) or not re.fullmatch(r"[A-Za-z0-9@_.]{1,128}", self.opensearch_time_field):
                raise ValueError("Invalid SOC_OPENSEARCH_INDEX or SOC_OPENSEARCH_TIME_FIELD")
            if not 1 <= self.opensearch_window_minutes <= 1440 or not 1 <= self.opensearch_max_events <= 50                     or not 1000 <= self.opensearch_max_chars <= 40000 or not 1 <= self.opensearch_timeout <= 60:
                raise ValueError("Invalid OpenSearch window, event, size or timeout limit")
        if len(self.api_key) < 24:
            raise ValueError("Set SOC_RUNTIME_API_KEY (at least 24 characters), or run bootstrap first.")
        if self.model_provider not in {"none", "ollama", "openai_compatible"}:
            raise ValueError("SOC_RUNTIME_MODEL_PROVIDER must be none, ollama or openai_compatible")
        if not 1 <= self.max_rounds <= 12 or not 0 <= self.max_tool_attempts <= 12:
            raise ValueError("Runtime limits are 1..12 decision rounds and 0..12 tool attempts")
        if not 1 <= self.request_timeout <= 120 or not 5 <= self.run_deadline <= 600:
            raise ValueError("Invalid request timeout or investigation deadline")
        if not 1 <= self.session_hours <= 24 or not 1 <= self.correlation_minutes <= 1440 or not 1 <= self.max_pending <= 100000:
            raise ValueError("Invalid session, correlation or queue limits")
        if not 8000 <= self.max_prompt_chars <= 128000 or not 2048 <= self.model_context_tokens <= 65536 or not 256 <= self.output_max_tokens <= 8192:
            raise ValueError("Invalid prompt, model context or generation limits")
        if not 8000 <= self.qa_max_prompt_chars <= 128000 or not 256 <= self.qa_output_max_tokens <= 4096:
            raise ValueError("Invalid QA prompt or output budget")
        for name in ("triage_debounce_seconds", "case_debounce_seconds", "case_cooldown_seconds"):
            value = getattr(self, name)
            if not math.isfinite(value) or not 0 <= value <= 3600:
                raise ValueError("Invalid pipeline debounce or cooldown")
        if not math.isfinite(self.repeat_window_seconds) or not 1 <= self.repeat_window_seconds <= 86400:
            raise ValueError("Invalid repeat window")
        if not 1 <= self.case_min_automatic_alerts <= 200 or not 2 <= self.case_repeat_threshold <= 100000 or not 1 <= self.case_max_snapshot_alerts <= 200 or not 1 <= self.case_max_span_minutes <= 10080:
            raise ValueError("Invalid case snapshot, repetition threshold or episode span")
        if not 1 <= self.case_max_rounds <= 6 or not 0 <= self.case_max_tool_attempts <= 6:
            raise ValueError("Invalid case investigation budget")
        for prefix in ("triage", "case"):
            if not 256 <= getattr(self, prefix + "_output_max_tokens") <= 8192 or not 8000 <= getattr(self, prefix + "_max_prompt_chars") <= 128000:
                raise ValueError("Invalid workload prompt or output budget")
            deadline = getattr(self, prefix + "_deadline")
            if not math.isfinite(deadline) or not 5 <= deadline <= 600:
                raise ValueError("Invalid workload deadline")
        parsed = urlsplit(self.model_base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Model base URL must be an HTTP(S) endpoint without embedded credentials")
        if self.model_provider != "none" and not self.allow_remote_model and parsed.hostname.lower() not in {"localhost", "127.0.0.1", "::1"}:
            raise ValueError("Remote model endpoint requires SOC_RUNTIME_ALLOW_REMOTE_MODEL=true")
        if self.model_provider != "none" and parsed.scheme == "http" and parsed.hostname.lower() not in {"localhost", "127.0.0.1", "::1"} and self.model_api_key:
            raise ValueError("Authenticated remote model endpoints require HTTPS")

    def public_config(self) -> dict:
        return {
            "model_configured": self.model_provider != "none" and bool(self.model_name),
            "model_provider": self.model_provider,
            "model_name": self.model_name,
            "external_enabled": self.external_enabled,
            "limits": {"decision_rounds": self.max_rounds, "tool_attempts": self.max_tool_attempts, "model_calls": self.max_rounds * 2, "deadline_seconds": self.run_deadline, "prompt_chars": self.max_prompt_chars, "model_context_tokens": self.model_context_tokens, "output_max_tokens": self.output_max_tokens},
            "assistant_limits": {"prompt_chars": min(self.max_prompt_chars, self.qa_max_prompt_chars), "output_max_tokens": self.qa_output_max_tokens, "maximum_repairs": 1},
            "workflow_version": "soc-v3",
            "response_actions_enabled": False,
            "database_id": hashlib.sha256(str(self.db_path.resolve()).casefold().encode()).hexdigest(),
            "authentication": "local_rbac",
            "deployment": "single_host_parallel_triage_lanes_shared_model",
            "correlation_minutes": self.correlation_minutes,
            "max_pending": self.max_pending,
            "store_redacted_prompts": self.store_redacted_prompts,
            "pipeline": {
                "mode": "case_first",
                "alert_triage": {"main_model_calls": 1, "format_repairs": 1, "output_max_tokens": self.triage_output_max_tokens,
                                  "prompt_chars": self.triage_max_prompt_chars, "deadline_seconds": self.triage_deadline},
                "case_investigation": {"decision_rounds": self.case_max_rounds, "tool_attempts": self.case_max_tool_attempts,
                                       "minimum_automatic_alerts": self.case_min_automatic_alerts,
                                       "output_max_tokens": self.case_output_max_tokens, "prompt_chars": self.case_max_prompt_chars,
                                       "deadline_seconds": self.case_deadline, "snapshot_alert_limit": self.case_max_snapshot_alerts,
                                       "debounce_seconds": self.case_debounce_seconds, "cooldown_seconds": self.case_cooldown_seconds},
                "repeat_coalescing": {"window_seconds": self.repeat_window_seconds, "burst_threshold": self.case_repeat_threshold,
                                      "preserves_raw_events": True, "implies_benign": False},
                "rag": {"retrieval": "hybrid_bm25_dense_rrf" if self.embedding_enabled else "sqlite_fts5_bm25", "can_start_investigations": False, "embeddings": self.embedding_enabled},
            },
        }
