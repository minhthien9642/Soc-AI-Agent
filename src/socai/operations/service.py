from __future__ import annotations

import os

from socai.cases.pipeline import CasePipeline
from socai.operations.audit import AuditTrail
from socai.operations.cases import CaseManagement
from socai.operations.inbox import AlertInbox
from socai.operations.intake import AlertIntake
from socai.operations.monitoring import Monitoring
from socai.operations.registry import Registry
from socai.triage.agent import _redact


class SOCOperations(AuditTrail, AlertIntake, AlertInbox, CaseManagement, Registry, Monitoring):
    def __init__(self, store, settings, engine, access):
        self.store, self.settings, self.engine, self.access = store, settings, engine, access
        self.signing_key = (settings.audit_key or settings.api_key).encode()
        self._integrity = {"checked_at": 0, "result": "not_checked"}
        self.secrets = tuple(v for v in (settings.api_key, settings.service_key, settings.audit_key, settings.model_api_key, settings.vt_api_key, settings.abuseipdb_api_key, settings.notify_webhook_key, os.environ.get("TELEGRAM_BOT_TOKEN", ""), getattr(settings, "opensearch_password", ""), getattr(settings, "opensearch_api_key", "")) if len(v) >= 8)
        with store._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS soc_cases (
                    case_id TEXT PRIMARY KEY, title TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new',
                    priority TEXT NOT NULL, owner TEXT, disposition TEXT, tags TEXT NOT NULL DEFAULT '[]',
                    correlation_key TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    sla_due_at TEXT NOT NULL, resolution_note TEXT NOT NULL DEFAULT '');
                CREATE INDEX IF NOT EXISTS cases_correlation ON soc_cases(correlation_key,updated_at);
                CREATE TABLE IF NOT EXISTS case_members (
                    alert_id TEXT PRIMARY KEY REFERENCES alerts(alert_id), case_id TEXT NOT NULL REFERENCES soc_cases(case_id),
                    method TEXT NOT NULL, attached_at TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS case_members_case ON case_members(case_id);
                CREATE INDEX IF NOT EXISTS runs_alert ON runs(alert_id,revision);
                CREATE INDEX IF NOT EXISTS runs_queue ON runs(analysis_status,priority,created_at);
                CREATE INDEX IF NOT EXISTS alerts_intake_order ON alerts(created_at,alert_id);
                CREATE TABLE IF NOT EXISTS case_comments (
                    comment_id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES soc_cases(case_id),
                    actor TEXT NOT NULL, display_name TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS audit_log (
                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL,
                    previous_hash TEXT NOT NULL, entry_hash TEXT NOT NULL, created_at TEXT NOT NULL);
                CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
                    BEGIN SELECT RAISE(ABORT,'Audit records are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
                    BEGIN SELECT RAISE(ABORT,'Audit records are append-only'); END;
                CREATE TABLE IF NOT EXISTS system_state (name TEXT PRIMARY KEY, body TEXT NOT NULL, updated_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS asset_inventory (
                    asset_id TEXT PRIMARY KEY, name TEXT NOT NULL, hostnames TEXT NOT NULL,
                    ip_addresses TEXT NOT NULL, criticality TEXT NOT NULL, owner TEXT NOT NULL,
                    business_role TEXT NOT NULL, external_reference TEXT NOT NULL,
                    updated_by TEXT NOT NULL, updated_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS approved_changes (
                    change_id TEXT PRIMARY KEY, asset_id TEXT NOT NULL REFERENCES asset_inventory(asset_id),
                    account TEXT, description TEXT NOT NULL, external_reference TEXT NOT NULL,
                    valid_from TEXT NOT NULL, valid_until TEXT NOT NULL,
                    approved_by TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
            """)
            if "approved_commands" not in {row[1] for row in db.execute("PRAGMA table_info(approved_changes)")}:
                db.execute("ALTER TABLE approved_changes ADD COLUMN approved_commands TEXT NOT NULL DEFAULT '[]'")
            # Existing records receive a case index, not invented historical execution steps.
            missing = db.execute("SELECT r.run_id FROM runs r LEFT JOIN case_members m USING(alert_id) WHERE m.alert_id IS NULL ORDER BY r.created_at").fetchall()
            for row in missing:
                record = store._fetch(db, row["run_id"])
                if not db.execute("SELECT 1 FROM case_members WHERE alert_id=?", (record["alert_id"],)).fetchone():
                    self._attach_case(db, record, correlate=False)
        self.pipeline = CasePipeline(store, settings)
        store.case_operations = self
        self.pipeline.bootstrap()
        store.ingest_hook = self._ingest_hook
        store.reanalysis_hook = self._reanalysis_hook
        store.finish_hook = lambda db, run_id, step: self.on_analysis_finished(run_id, step, db=db)
        store.max_pending = settings.max_pending
        store.asset_context = self.asset_context
        engine.lifecycle = self
        access.audit = self.audit

    def safe(self, value):
        return _redact(value, self.secrets)
