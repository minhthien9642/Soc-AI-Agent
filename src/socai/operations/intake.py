from __future__ import annotations

import hashlib
import uuid
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone

from socai.operations.policy import SLA_MINUTES
from socai.storage.store import encode, utcnow


class AlertIntake:
    @staticmethod
    def _correlation_key(normalized):
        raw = normalized["raw"]
        agent = raw.get("agent") if isinstance(raw.get("agent"), dict) else {}
        rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
        asset = agent.get("id") or agent.get("name") or next(iter(normalized["entities"]["hosts"]), None)
        rule_id = rule.get("id") or raw.get("detection_id")
        if not asset or not rule_id:
            return None
        data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
        values = [normalized["source_system"], str(asset), str(rule_id), str(data.get("srcip") or raw.get("source_ip") or ""), str(data.get("srcuser") or raw.get("username") or "")]
        return hashlib.sha256(encode(values).encode()).hexdigest()

    def _attach_case(self, db, record, *, correlate=True):
        existing = db.execute("SELECT case_id,method FROM case_members WHERE alert_id=?", (record["alert_id"],)).fetchone()
        if existing:
            return existing["case_id"], existing["method"]
        normalized = record["normalized"]
        key = self._correlation_key(normalized)
        pipeline = getattr(self, "pipeline", None)
        if pipeline and correlate:
            match, method, basis = pipeline.find_case(db, record, key)
        else:  # indexing records stored before the case pipeline existed
            match, method, basis = None, "new_alert", "historical_membership"
        case_id, now = (match["case_id"] if match else record["case_id"]), utcnow()
        due = (datetime.now(timezone.utc) + timedelta(minutes=SLA_MINUTES[record["priority"]])).isoformat()
        if match:
            priority = min(match["priority"], record["priority"])
            db.execute("UPDATE soc_cases SET priority=?,sla_due_at=?,updated_at=? WHERE case_id=?", (priority, min(match["sla_due_at"], due), now, case_id))
            db.execute("UPDATE alerts SET case_id=? WHERE alert_id=?", (case_id, record["alert_id"]))
        else:
            db.execute("INSERT OR IGNORE INTO soc_cases(case_id,title,priority,correlation_key,created_at,updated_at,sla_due_at) VALUES(?,?,?,?,?,?,?)", (case_id, normalized["title"], record["priority"], key, record["created_at"], now, due))
        db.execute("INSERT INTO case_members VALUES(?,?,?,?)", (record["alert_id"], case_id, method, now))
        if pipeline:
            pipeline.record_member(db, record, case_id, method, basis, key)
        return case_id, method

    def _phase(self, db, run_id, node, kind, status, data, parent):
        step = node + "_" + uuid.uuid4().hex
        self.store._event(db, run_id, kind, node, status, self.safe(data), step, parent)
        return step

    def _ingest_hook(self, db, record, actor=None):
        case_id, method = self._attach_case(db, record)
        parent = "intake_" + record["run_id"]
        parent = self._phase(db, record["run_id"], "normalize", "normalization.completed", "completed", {"source_system": record["source_system"], "source_event_id": record["normalized"]["source_event_id"], "entities": record["normalized"]["entities"]}, parent)
        parent = self._phase(db, record["run_id"], "correlate", "case.correlated", "completed", {"case_id": case_id, "method": method, "window_minutes": self.settings.correlation_minutes,
                             **({"score": record["correlation"]["score"], "links": record["correlation"]["links"]} if record.get("correlation") else {})}, parent)
        parent = self._phase(db, record["run_id"], "enqueue", "queue.persisted", "completed", {"priority": record["priority"], "review_required": True}, parent)
        runtime = dict(self.store._fetch(db, record["run_id"]).get("runtime") or {})
        runtime["last_step"] = parent
        db.execute("UPDATE runs SET runtime=? WHERE run_id=?", (encode(runtime), record["run_id"]))
        self._audit_db(db, actor, "alert.ingested", "run", record["run_id"], {"alert_id": record["alert_id"], "case_id": case_id, "priority": record["priority"]})

    def _reanalysis_hook(self, db, record, actor=None):
        parent = "intake_" + record["run_id"]
        parent = self._phase(db, record["run_id"], "enqueue", "queue.reanalysis", "completed", {"case_id": record["case_id"], "revision": record["revision"]}, parent)
        db.execute("UPDATE runs SET runtime=? WHERE run_id=?", (encode({"last_step": parent}), record["run_id"]))
        self._audit_db(db, actor, "analysis.reanalyzed", "run", record["run_id"], {"case_id": record["case_id"], "revision": record["revision"]})

    def on_analysis_finished(self, run_id, parent_step, db=None):
        with (self.store._connect() if db is None else nullcontext(db)) as db:
            record = self.store._fetch(db, run_id)
            if not record:
                return
            self._phase(db, run_id, "review", "review.requested", "pending", {"case_id": record["case_id"], "analysis_status": record["analysis_status"]}, parent_step)
            self._audit_db(db, "agent-runtime", "analysis.finished", "run", run_id, {"status": record["analysis_status"], "verdict": record["ai_verdict"], "error_code": record["error_code"]})
            self.pipeline.on_finished(db, run_id)
