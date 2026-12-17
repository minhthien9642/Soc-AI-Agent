from __future__ import annotations

import base64
import json
import threading
import time
from html import escape
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from socai.triage.intel import TI_CACHE_SCHEMA, eligible_indicators, indicator_type, playbook_provider, provider_attributes, reputation_signal
from socai.storage.store import TERMINAL, utcnow
from socai.triage.tools import ToolRegistry

MAX_IP_LOOKUPS, MAX_HASH_LOOKUPS = 3, 2
ROUTES = {"urgent", "analyst_queue", "benign", "not_assessed"}
CALLBACK_SCHEMA = """CREATE TABLE IF NOT EXISTS playbook_callbacks (
    run_id TEXT PRIMARY KEY, url TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
    next_at REAL NOT NULL DEFAULT 0, last_error TEXT, updated_at TEXT NOT NULL)"""
CALLBACK_RETRIES = 8


class PlaybookBridge:
    def __init__(self, store, settings, operations):
        self.store, self.settings, self.operations = store, settings, operations
        with store._connect() as db:
            db.executescript(TI_CACHE_SCHEMA)
            db.executescript(CALLBACK_SCHEMA)
        self._stop = threading.Event()
        self._thread = None
        self._opener = build_opener(ProxyHandler({}))

    # -- intake ---------------------------------------------------------------------------------------------
    def plan(self, run_id):
        """Indicators n8n should look up; cached answers are attached at once. The run stays held until results arrive."""
        record = self.store.get_run(run_id)
        runtime = dict(record.get("runtime") or {})
        lookups, cached = [], 0
        if getattr(self.settings, "external_enabled", False) and not runtime.get("coalesced_repeat"):
            ips = [value for value in eligible_indicators(record["normalized"]) if indicator_type(value).startswith("ip")][:MAX_IP_LOOKUPS]
            hashes = [value for value in eligible_indicators(record["normalized"]) if not indicator_type(value).startswith("ip")][:MAX_HASH_LOOKUPS]
            now = time.time()
            with self.store._connect() as db:
                for value in ips + hashes:
                    provider = playbook_provider(value)
                    row = db.execute("SELECT body,expires_at FROM ti_cache WHERE provider=? AND indicator=? AND body IS NOT NULL AND expires_at>?",
                                     (provider, value, now)).fetchone()
                    if row:
                        observation = json.loads(row["body"])
                        observation["data"] = dict(observation.get("data") or {}, origin="playbook_cache")
                        observation["cache"] = {"hit": True, "expires_at": row["expires_at"]}
                        observation.pop("evidence_id", None)
                        self.store.save_evidence(run_id, observation)
                        cached += 1
                    else:
                        lookups.append({"provider": provider, "indicator": value, "type": indicator_type(value)})
        if lookups:
            runtime["playbook_enrichment"] = {"pending": lookups, "requested_at": utcnow()}
            self.store.update_run(run_id, runtime=runtime)
        else:
            self._release(run_id)
        self.store.append_event(run_id, "enrichment.planned", "playbook", "completed",
                                {"lookups": lookups, "cached": cached, "performed_by": "n8n"})
        return {"mode": "external", "lookups": lookups, "cached": cached}

    def _release(self, run_id):
        with self.store._connect() as db:
            db.execute("UPDATE runs SET available_at=? WHERE run_id=? AND analysis_status='queued'", (time.time(), run_id))

    def submit(self, run_id, results, actor, callback_url=None):
        """Store the reputation answers n8n fetched, register the execution to call back, then let the triage worker start."""
        if not isinstance(results, list) or len(results) > MAX_IP_LOOKUPS + MAX_HASH_LOOKUPS:
            raise ValueError("results must be a list of at most 5 lookups")
        record = self.store.get_run(run_id)
        if record is None:
            raise KeyError(run_id)
        if callback_url is not None:
            self._register_callback(run_id, callback_url)
        runtime = dict(record.get("runtime") or {})
        pending = list((runtime.get("playbook_enrichment") or {}).get("pending", []))
        if record["analysis_status"] != "queued":
            return {"accepted": 0, "released": False, "late": True}
        accepted, summary = 0, []
        for item in results:
            if not isinstance(item, dict):
                raise ValueError("Each result must be an object")
            provider, indicator = item.get("provider"), str(item.get("indicator") or "").strip().lower()
            match = next((entry for entry in pending if entry["provider"] == provider and entry["indicator"] == indicator), None)
            if match is None:
                continue  # only indicators the runtime asked for may become evidence
            observation = self._observation(provider, indicator, item.get("http_status"), item.get("body"))
            self.store.save_evidence(run_id, observation)
            ttl = getattr(self.settings, "ti_cache_seconds", 3600) if not observation.get("error_code") else 60
            with self.store._connect() as db:
                db.execute("INSERT INTO ti_cache(provider,indicator,body,expires_at) VALUES(?,?,?,?) ON CONFLICT(provider,indicator) DO UPDATE SET body=excluded.body,expires_at=excluded.expires_at,lease_until=0",
                           (provider, indicator, json.dumps(observation, ensure_ascii=False), time.time() + ttl))
            pending.remove(match)
            accepted += 1
            summary.append({"provider": provider, "indicator": indicator, "error_code": observation.get("error_code"), **reputation_signal(observation["data"])})
        runtime["playbook_enrichment"] = {"pending": pending, "completed_at": utcnow()}
        self.store.update_run(run_id, runtime=runtime)
        # Record the results before the worker may start, so the trace order matches what the AI saw.
        self.store.append_event(run_id, "enrichment.external", "playbook", "completed", {"results": summary, "performed_by": "n8n", "missing": pending})
        self._release(run_id)
        self.operations.audit(actor, "playbook.enrichment", "run", run_id, {"accepted": accepted, "missing": len(pending)})
        return {"accepted": accepted, "released": True, "late": False}

    @staticmethod
    def _observation(provider, indicator, status, body):
        base = {"provider": provider, "indicator": indicator, "origin": "n8n_playbook"}
        if status == 200 and isinstance(body, dict):
            try:
                attributes = provider_attributes(provider, body)
            except (KeyError, TypeError):
                attributes = None
            if attributes is not None:
                return ToolRegistry.observation("lookup_indicator", data=base | {"attributes": attributes, "reputation_does_not_prove_compromise": True},
                                                source=provider, quality="reputation")
        code = ("rate_limited" if status == 429 else "indicator_not_found" if status == 404 else
                "provider_http_error" if isinstance(status, int) else "provider_unavailable")
        return ToolRegistry.observation("lookup_indicator", data=base | ({"http_status": status} if isinstance(status, int) else {}),
                                        source=provider, quality="unavailable", usable=False, error_code=code)

    # -- verdict callback ---------------------------------------------------------------------------------------
    def _register_callback(self, run_id, url):
        """Only the configured n8n instance's wait-node resume URLs are accepted (loopback, no credentials in the URL)."""
        allowed = urlsplit(getattr(self.settings, "notify_webhook_url", "") or "http://localhost:5678")
        parts = urlsplit(str(url))
        loopback = {"localhost", "127.0.0.1", "::1"}
        same_origin = (parts.scheme == allowed.scheme and parts.port == allowed.port
                       and (parts.hostname == allowed.hostname or {parts.hostname, allowed.hostname} <= loopback))
        if not (same_origin and parts.path.startswith("/webhook-waiting/") and not parts.username and not parts.password and len(str(url)) <= 300):
            raise ValueError("callback_url must be this n8n instance's wait-node resume URL")
        with self.store._connect() as db:
            db.execute("INSERT INTO playbook_callbacks(run_id,url,state,attempts,next_at,updated_at) VALUES(?,?,'pending',0,0,?) "
                       "ON CONFLICT(run_id) DO UPDATE SET url=excluded.url,state='pending',attempts=0,next_at=0,last_error=NULL,updated_at=excluded.updated_at",
                       (run_id, str(url), utcnow()))

    def start(self):
        self._thread = threading.Thread(target=self._dispatch_loop, name="soc-playbook-callbacks", daemon=True)
        self._thread.start()

    def close(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)

    def _dispatch_loop(self):
        while not self._stop.wait(1):
            try:
                self.dispatch_ready()
            except Exception as error:      # keep the loop alive; the next round retries
                print(f"SOC playbook callback error: {type(error).__name__}", flush=True)

    def dispatch_ready(self, limit=20):
        """Post the outcome of every finished run whose n8n execution is waiting; retried with backoff."""
        with self.store._connect() as db:
            rows = db.execute("SELECT c.run_id,c.url,c.attempts FROM playbook_callbacks c JOIN runs r USING(run_id) WHERE c.state='pending' AND c.next_at<=? "
                              "AND r.analysis_status IN (" + ",".join("?" * len(TERMINAL)) + ") ORDER BY c.next_at LIMIT ?",
                              (time.time(), *sorted(TERMINAL), limit)).fetchall()
        secret = getattr(self.settings, "notify_webhook_key", "")
        auth = "Basic " + base64.b64encode(f"soc-runtime:{secret}".encode()).decode()
        sent = 0
        for row in rows:
            body = json.dumps(self.outcome(row["run_id"]), ensure_ascii=False).encode()
            state, error = "sent", None
            try:
                with self._opener.open(Request(row["url"], data=body, method="POST",
                                               headers={"Content-Type": "application/json", "Authorization": auth}), timeout=15) as response:
                    response.read(65536)
            except HTTPError as exc:
                state, error = "pending", f"http_{exc.code}"      # 404/409: the wait node is not registered yet, or n8n restarted
            except OSError as exc:
                state, error = "pending", type(exc).__name__
            attempts = row["attempts"] + 1
            if state == "pending" and attempts >= CALLBACK_RETRIES:
                state = "failed"
            with self.store._connect() as db:
                db.execute("UPDATE playbook_callbacks SET state=?,attempts=?,next_at=?,last_error=?,updated_at=? WHERE run_id=?",
                           (state, attempts, time.time() + min(300, 2 ** attempts), error, utcnow(), row["run_id"]))
            if state == "failed":
                self.store.append_event(row["run_id"], "playbook.callback_failed", "playbook", "failed", {"error": error, "attempts": attempts})
            sent += state == "sent"
        return sent

    # -- verdict ------------------------------------------------------------------------------------------------
    def outcome(self, run_id):
        """The AI verdict and notification decision for a run (ready=False while it is still queued or running)."""
        record = self.store.get_run(run_id)
        if record is None:
            raise KeyError(run_id)
        ready = record["analysis_status"] in TERMINAL
        result = record.get("result") or {}
        assessment = result.get("assessment") or {}
        normalized = record["normalized"]
        body = {"ready": ready, "run_id": run_id, "case_id": record["case_id"], "status": record["analysis_status"],
                "ai_verdict": record.get("ai_verdict"), "attack_outcome": assessment.get("attack_outcome"),
                "rule_priority": record["priority"], "effective_priority": (result.get("ai_priority") or {}).get("priority") or record["priority"],
                "title": normalized.get("title"), "hosts": (normalized.get("entities") or {}).get("hosts", [])[:5],
                "summary": str(assessment.get("summary") or "")[:600], "error_code": record.get("error_code"),
                "notification": {"notify": False, "reason": "assessment_pending", "text": None, "report_id": None}}
        if ready:
            reports = getattr(self.store, "case_reports", None)
            if record["analysis_status"] in {"failed"}:
                body["notification"] = self._failure_notice(record, reports)
            elif reports is not None:
                body["notification"] = reports.playbook_notification(run_id)
            else:
                body["notification"]["reason"] = "notifications_not_configured"
        return body

    def _failure_notice(self, record, reports):
        configured = bool(reports and reports.configured())
        normalized = record["normalized"]
        hosts = ", ".join((normalized.get("entities") or {}).get("hosts", [])[:3]) or "—"
        text = "\n".join([
            f"<b>SOC triage không hoàn tất · {escape(record['priority'].upper())}</b>",
            f"<b>{escape(str(normalized.get('title') or 'Alert')[:250])}</b>",
            f"Host: {escape(hosts)}", f"Lỗi: <code>{escape(str(record.get('error_code') or 'unknown'))}</code>",
            "Alert vẫn nằm trong hàng đợi để analyst xem thủ công."])
        dashboard = getattr(self.settings, "dashboard_public_url", "")
        if dashboard:
            text += f'\n<a href="{escape(dashboard, quote=True)}/#alerts?runId={escape(record["run_id"], quote=True)}">Mở alert trên dashboard</a>'
        return {"notify": configured, "reason": "triage_failed" if configured else "notifications_not_configured", "text": text, "report_id": None}

    # -- routing record -----------------------------------------------------------------------------------------
    def record(self, run_id, payload, actor):
        if not isinstance(payload, dict) or payload.get("route") not in ROUTES or not isinstance(payload.get("notified"), bool):
            raise ValueError("route and notified are required")
        message_id = payload.get("message_id")
        if message_id is not None and (not isinstance(message_id, str) or not message_id.isdecimal() or len(message_id) > 32):
            raise ValueError("message_id must be a Telegram message number")
        error = payload.get("error")
        if error is not None and (not isinstance(error, str) or len(error) > 120):
            raise ValueError("Invalid error")
        if self.store.get_run(run_id) is None:
            raise KeyError(run_id)
        data = {"route": payload["route"], "notified": payload["notified"], "message_id": message_id, "error": error, "performed_by": "n8n"}
        self.store.append_event(run_id, "playbook.routed", "playbook", "completed" if not error else "failed", data)
        if reports := getattr(self.store, "case_reports", None):
            reports.playbook_delivered(run_id, payload["notified"], message_id, error)
        self.operations.audit(actor, "playbook.routed", "run", run_id, data)
        return {"run_id": run_id, **data}
