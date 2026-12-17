from __future__ import annotations

import json
import secrets
import sqlite3
import statistics
import time
from contextlib import closing
from datetime import datetime, timezone

from socai.auth.access import AccessDenied
from socai.config import PROJECT_ROOT
from socai.storage.store import encode, utcnow


class Monitoring:
    def overview(self):
        now = utcnow()
        with self.store._connect() as db:
            scalar = lambda sql, args=(): db.execute(sql, args).fetchone()[0]
            totals = {"alerts": scalar("SELECT COUNT(*) FROM alerts"), "runs": scalar("SELECT COUNT(*) FROM runs"), "open_cases": scalar("SELECT COUNT(*) FROM soc_cases WHERE status NOT IN ('closed','resolved')"), "active_runs": scalar("SELECT COUNT(*) FROM runs WHERE analysis_status IN ('queued','running')"), "pending_reviews": scalar("SELECT COUNT(*) FROM runs WHERE review_status='pending' AND analysis_status IN ('completed','needs_context','failed')"), "failed_runs": scalar("SELECT COUNT(*) FROM runs WHERE analysis_status='failed'"), "sla_breached": scalar("SELECT COUNT(*) FROM soc_cases WHERE status NOT IN ('closed','resolved') AND sla_due_at<?", (now,))}
            totals["pending_reviews"] = scalar("SELECT COUNT(*) FROM runs r WHERE scope='alert' AND revision=(SELECT MAX(n.revision) FROM runs n WHERE n.alert_id=r.alert_id AND n.scope='alert') AND review_status='pending' AND analysis_status IN ('completed','needs_context','failed')")
            grouped = lambda sql: [dict(r) for r in db.execute(sql)]
            daily = grouped("SELECT substr(created_at,1,10) day,COUNT(*) count FROM alerts WHERE created_at>=datetime('now','-13 days') GROUP BY day ORDER BY day")
            statuses = grouped("SELECT analysis_status name,COUNT(*) count FROM runs GROUP BY analysis_status")
            priorities = grouped("SELECT priority name,COUNT(*) count FROM soc_cases WHERE status NOT IN ('closed','resolved') GROUP BY priority ORDER BY priority")
            verdicts = grouped("SELECT COALESCE(ai_verdict,'unavailable') name,COUNT(*) count FROM runs GROUP BY ai_verdict")
            errors = grouped("SELECT error_code name,COUNT(*) count FROM runs WHERE error_code IS NOT NULL GROUP BY error_code ORDER BY count DESC LIMIT 10")
            tools = grouped("SELECT json_extract(data,'$.tool') name,COUNT(*) calls,SUM(CASE WHEN status IN ('failed','denied') THEN 1 ELSE 0 END) errors FROM events WHERE kind='tool.finished' GROUP BY name")
            latency = scalar("SELECT AVG(CAST(json_extract(data,'$.duration_ms') AS REAL)) FROM events WHERE kind='llm.decision'")
            queue = {row["workload"] + "_" + row["analysis_status"]: row["count"] for row in db.execute("SELECT workload,analysis_status,COUNT(*) count FROM runs WHERE analysis_status IN ('queued','running') GROUP BY workload,analysis_status")}
            oldest = scalar("SELECT MIN(created_at) FROM runs WHERE analysis_status='queued'")
            samples = db.execute("SELECT json_extract(data,'$.duration_ms') AS elapsed FROM events WHERE kind IN ('llm.decision','llm.invalid','llm.failed') ORDER BY event_id DESC LIMIT 100").fetchall()
            durations = sorted(float(row["elapsed"]) for row in samples if isinstance(row["elapsed"], (int, float)) and not isinstance(row["elapsed"], bool) and row["elapsed"] > 0)
            arrived = scalar("SELECT COUNT(*) FROM alerts WHERE julianday(created_at)>=julianday(?) - 60.0/86400", (now,))
            latest_scope = "scope='alert' AND revision=(SELECT MAX(n.revision) FROM runs n WHERE n.alert_id=r.alert_id AND n.scope='alert')"
            evaluated = scalar("SELECT COUNT(*) FROM runs r WHERE " + latest_scope + " AND ai_verdict IS NOT NULL AND analysis_status IN ('completed','needs_context')")
            coalesced = scalar("SELECT COUNT(*) FROM runs r WHERE " + latest_scope + " AND json_extract(runtime,'$.coalesced_repeat')=1")
        median = statistics.median(durations) if durations else None
        approximate = 1000.0 / median if median else None
        capacity = {"inference_slots": self.settings.model_slots, "sample_count": len(durations), "observed_model_request_p50_ms": median,
                    "observed_model_request_p95_ms": durations[min(len(durations)-1, int(len(durations)*.95))] if durations else None,
                    "estimated_unique_alerts_per_second": approximate,
                    "reference_alerts_per_second": 100, "estimated_coverage_at_reference_percent": min(100.0, approximate) if approximate is not None else None,
                    "estimate_only": True, "intake_capacity_measured": False,
                    "assumptions": "One model call per unique alert; excludes case/QA occupancy, repairs and local tool time. Request elapsed includes model-slot waiting; this is not a load-test result.",
                    "received_last_60_seconds": arrived, "arrival_rate_last_60_seconds": arrived/60,
                    "individually_ai_assessed_alerts": evaluated, "coalesced_alerts": coalesced,
                    "queued_alerts": queue.get("alert_triage_queued", 0),
                    "running_alerts": queue.get("alert_triage_running", 0),
                    "queued_cases": queue.get("case_investigation_queued", 0), "running_cases": queue.get("case_investigation_running", 0),
                    "oldest_queued_at": oldest}
        return {"generated_at": now, "totals": totals, "daily_alerts": daily, "analysis_statuses": statuses, "priorities": priorities, "ai_verdicts": verdicts, "error_codes": errors, "tools": tools, "average_model_latency_ms": latency, "capacity": capacity, "scope": "All persisted records in this database; AI quality metrics require a separately labelled evaluation set"}

    def system(self):
        with self.store._connect() as db:
            if time.time() - self._integrity["checked_at"] > 300:
                self._integrity = {"checked_at": time.time(), "result": db.execute("PRAGMA quick_check").fetchone()[0]}
            health = self._integrity["result"]
            queues = [dict(r) for r in db.execute("SELECT analysis_status,COUNT(*) count,MIN(created_at) oldest FROM runs WHERE analysis_status IN ('queued','running') GROUP BY analysis_status")]
            leases = [dict(r) for r in db.execute("SELECT run_id,lease_until FROM runs WHERE analysis_status='running' AND lease_until<?", (time.time(),))]
            state = [dict(r) | {"body": json.loads(r["body"])} for r in db.execute("SELECT * FROM system_state")]
        return {"database": {"engine": "sqlite3", "version": sqlite3.sqlite_version, "journal": "DELETE", "integrity": health, "bytes": self.store.path.stat().st_size}, "queues": queues, "expired_leases": leases, "components": state, "readiness": self.readiness(), "deployment": {"mode": "single_host", "inference_slots": self.settings.model_slots, "ha": False, "sso": False}}

    def workflow_info(self):
        from socai.integrations.n8n import ERRORS_NAME, NOTIFY_NAME, PLAYBOOK_NAME
        path = PROJECT_ROOT / "data" / "runtime" / "n8n-deployment.json"
        manifest = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        base = manifest.get("n8n_base_url", "http://localhost:5678").rstrip("/")
        hooks = {PLAYBOOK_NAME: "soc-ai", NOTIFY_NAME: "soc-notify", ERRORS_NAME: None}
        workflows = []
        for name in (PLAYBOOK_NAME, NOTIFY_NAME, ERRORS_NAME):
            record = manifest.get("workflows", {}).get(name)
            if record:
                workflows.append({"name": name, "id": record["id"], "url": base + "/workflow/" + record["id"], "active": record.get("active", False),
                                  "webhook": base + "/webhook/" + hooks[name] if hooks[name] else None})
        return {"workflow": workflows[0] if workflows and workflows[0]["name"] == PLAYBOOK_NAME else None, "workflows": workflows,
                "revision": manifest.get("version")}

    def readiness(self):
        configured = self.settings.model_provider != "none" and bool(self.settings.model_name)
        with self.store._connect() as db:
            asset_count = db.execute("SELECT COUNT(*) FROM asset_inventory").fetchone()[0]
        return [
            {"id": "intake", "name": "Alert intake / n8n playbook", "status": "ready", "detail": "n8n webhook validates the alert; the runtime deduplicates, correlates the case and queues triage"},
            {"id": "model", "name": "Local AI model", "status": "configured" if configured else "not_configured", "detail": self.settings.model_name if configured else "No weights are installed or inferred automatically; model quality is not yet evaluated"},
            {"id": "local_tools", "name": "Local evidence", "status": "ready", "detail": "Already ingested alerts and observed process fields; a complete EDR process tree is not yet connected"},
            {"id": "cmdb", "name": "Asset / authorization", "status": "ready" if asset_count else "not_configured", "detail": f"{asset_count} assets in the local registry; approved changes carry operator identity and time scope. External CMDB synchronization is not configured"},
            {"id": "virustotal", "name": "VirusTotal", "status": "configured" if self.settings.external_enabled and self.settings.vt_api_key else "disabled", "detail": "File-hash reputation looked up by the n8n playbook (runtime fallback); no files or raw logs are uploaded"},
            {"id": "abuseipdb", "name": "AbuseIPDB", "status": "configured" if self.settings.external_enabled and self.settings.abuseipdb_api_key else "disabled", "detail": "Public-IP reputation looked up by the n8n playbook (runtime fallback), subject to provider quotas"},
            {"id": "delivery", "name": "n8n alert playbook / Telegram", "status": "ready" if self.settings.telegram_enabled and self.settings.notify_webhook_url and self.settings.notify_webhook_key else "not_configured", "detail": "n8n performs IOC reputation lookups, routes each assessed alert and sends Telegram notifications; the runtime decides whether a notification is due"},
            {"id": "identity", "name": "Identity and audit", "status": "ready", "detail": "Local users, roles, revocable sessions, personal API keys and HMAC audit; enterprise SSO is not configured"},
        ]


    def heartbeat(self, name, body):
        with self.store._connect() as db:
            db.execute("INSERT INTO system_state VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET body=excluded.body,updated_at=excluded.updated_at", (name, encode(body), utcnow()))

    def maintenance(self):
        with self.store._connect() as db:
            sessions = db.execute("DELETE FROM sessions WHERE expires_at<?", (time.time(),)).rowcount
            db.execute("DELETE FROM auth_attempts WHERE attempted_at<?", (time.time() - 86400,))
        self.heartbeat("maintenance", {"expired_sessions_removed": sessions})
        return {"expired_sessions_removed": sessions}

    def backup(self, actor):
        if not actor.can("admin"):
            raise AccessDenied("Administrator permission required")
        directory = self.store.path.parent / "backups"
        directory.mkdir(parents=True, exist_ok=True)
        filename = datetime.now(timezone.utc).strftime("soc-%Y%m%dT%H%M%S-") + secrets.token_hex(4) + ".sqlite3"
        destination = directory / filename
        with self.store._connect() as source:
            with closing(sqlite3.connect(str(destination))) as target:
                source.backup(target)
                target.commit()
                integrity = target.execute("PRAGMA quick_check").fetchone()[0]
        self.audit(actor, "database.backup", "backup", filename, {"bytes": destination.stat().st_size, "integrity": integrity})
        return {"filename": filename, "bytes": destination.stat().st_size, "integrity": integrity, "contains_sensitive_data": True}
