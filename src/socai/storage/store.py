from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
from pathlib import Path


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def encode(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _entity_input(value):
    """Credential fields cannot become tool-eligible IOCs through regex scanning."""
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
            if normalized in {"password", "passwd", "pwd", "secret", "token", "authorization", "cookie", "privatekey"} or normalized.endswith(("apikey", "password", "secret", "accesstoken", "refreshtoken")):
                continue
            result[key] = _entity_input(item)
        return result
    if isinstance(value, list):
        return [_entity_input(item) for item in value]
    if isinstance(value, str):
        value = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+", "[REDACTED]", value)
        return re.sub(r"(?i)\b(password|passwd|api[_-]?key|access[_-]?token|client[_-]?secret)\s*[=:]\s*([^\s,;\"']+)", "[REDACTED]", value)
    return value


VERDICTS = {"malicious", "benign", "inconclusive"}
TERMINAL = {"completed", "needs_context", "failed", "cancelled"}


class QueueFull(ValueError):
    pass


class LeaseLost(RuntimeError):
    """A previous worker may not write after its claim has been replaced."""


def normalize(envelope: dict) -> dict:
    if not isinstance(envelope, dict) or not envelope:
        raise ValueError("Alert must be a non-empty JSON object")
    raw = envelope.get("alert", envelope)
    if not isinstance(raw, dict) or not raw:
        raise ValueError("alert must be a non-empty JSON object")
    source = envelope.get("source_system") or ("wazuh" if "rule" in raw and "agent" in raw else "generic")
    if not isinstance(source, str) or not source.strip() or len(source) > 128:
        raise ValueError("Invalid source_system")
    # Windows Event ID / Sysmon event_id is an event TYPE, not a unique source identity.
    source_id = envelope.get("source_event_id") or raw.get("id")
    if source_id is not None and (isinstance(source_id, (dict, list, bool)) or len(str(source_id)) > 256):
        raise ValueError("Invalid source_event_id")
    rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
    level = rule.get("level", raw.get("severity", "medium"))
    if isinstance(level, (int, float)) and not isinstance(level, bool):
        priority = "p1" if level >= 12 else "p2" if level >= 8 else "p3" if level >= 4 else "p4"
    else:
        priority = {"critical": "p1", "high": "p2", "medium": "p3", "low": "p4", "informational": "p4"}.get(str(level).lower(), "p3")
    agent = raw.get("agent") if isinstance(raw.get("agent"), dict) else {}
    observable = _entity_input(raw)
    text = encode(observable)
    entities = {"ips": [], "hashes": [], "domains": [], "hosts": [], "users": []}
    for candidate in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", text):
        try:
            entities["ips"].append(str(ipaddress.ip_address(candidate)))
        except ValueError:
            pass
    # Only explicit domain/host/user fields become tool-eligible entities.
    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if isinstance(item, str):
                    key = key.lower()
                    # Named file-hash fields only (file_hash_sha256, sha256_hash, Hashes...); imphash is not a file hash.
                    if re.fullmatch(r"(?:\w*_)?(?:file_?)?(?:hash(?:es)?|md5|sha1|sha256)(?:_\w+)?", key) and "imphash" not in key:
                        entities["hashes"].extend(candidate.lower() for candidate in re.findall(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])", item))
                    if key in {"domain", "dns_name", "query_name", "hostname", "host_name", "computer"}:
                        target = "domains" if "." in item else "hosts"
                        entities[target].append(item.rstrip(".").lower())
                    if key in {"user", "username", "user_name", "targetusername", "subjectusername", "srcuser", "dstuser"}:
                        entities["users"].append(item)
                    if key in {"ip", "srcip", "dstip", "src_ip", "dst_ip", "source_ip", "destination_ip", "ipaddress"}:
                        try:
                            entities["ips"].append(str(ipaddress.ip_address(item)))
                        except ValueError:
                            pass
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
    walk(observable)
    if isinstance(agent.get("name"), str):
        entities["hosts"].append(agent["name"])
    entities = {key: sorted(set(values))[:200] for key, values in entities.items()}
    observed_time = raw.get("timestamp") or raw.get("event_time")
    # A malformed source field remains in the raw forensic record, but cannot
    # become an unbounded/dict-valued provenance field in prompts or timelines.
    if not isinstance(observed_time, str) or len(observed_time) > 128:
        observed_time = None
    return {"source_system": source.strip(), "source_event_id": str(source_id) if source_id is not None else None,
            "event_time": observed_time,
            "title": str(rule.get("description") or raw.get("title") or raw.get("description") or "Security alert")[:500],
            "priority": priority, "entities": entities, "raw": raw}


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._lease_local = threading.local()
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY, case_id TEXT NOT NULL,
                    source_system TEXT NOT NULL, dedupe_key TEXT NOT NULL,
                    payload_hash TEXT NOT NULL, normalized TEXT NOT NULL, created_at TEXT NOT NULL,
                    UNIQUE(source_system, dedupe_key));
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY, alert_id TEXT NOT NULL REFERENCES alerts(alert_id),
                    analysis_status TEXT NOT NULL, priority TEXT NOT NULL, ai_verdict TEXT,
                    error_code TEXT, result TEXT, runtime TEXT NOT NULL DEFAULT '{}',
                    review_status TEXT NOT NULL DEFAULT 'pending', analyst_verdict TEXT,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    lease_owner TEXT, lease_until REAL, revision INTEGER NOT NULL DEFAULT 1);
                CREATE TABLE IF NOT EXISTS events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL REFERENCES runs(run_id),
                    kind TEXT NOT NULL, node TEXT NOT NULL, status TEXT NOT NULL, data TEXT NOT NULL,
                    step_id TEXT, parent_step_id TEXT, created_at TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS events_run ON events(run_id, event_id);
                CREATE TABLE IF NOT EXISTS evidence (
                    evidence_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(run_id),
                    observation TEXT NOT NULL, created_at TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS evidence_run ON evidence(run_id);
                CREATE TABLE IF NOT EXISTS reviews (
                    review_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(run_id),
                    body TEXT NOT NULL, created_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS idempotency_keys (
                    source_system TEXT NOT NULL, request_key TEXT NOT NULL,
                    alert_id TEXT NOT NULL REFERENCES alerts(alert_id), payload_hash TEXT NOT NULL,
                    PRIMARY KEY(source_system,request_key));
            """)
            # Additive migration: historical runs keep their original execution profile.
            columns = {row["name"] for row in db.execute("PRAGMA table_info(runs)")}
            additions = {"scope": "TEXT NOT NULL DEFAULT 'alert'", "workload": "TEXT NOT NULL DEFAULT 'alert_triage'",
                         "scope_case_id": "TEXT", "snapshot_id": "TEXT", "available_at": "REAL NOT NULL DEFAULT 0",
                         "lease_token": "TEXT", "lease_generation": "INTEGER NOT NULL DEFAULT 0"}
            for name, declaration in additions.items():
                if name not in columns:
                    db.execute(f"ALTER TABLE runs ADD COLUMN {name} {declaration}")
            db.execute("UPDATE runs SET workload='alert_triage' WHERE workload='legacy_alert' AND scope='alert'")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS runs_one_active_case ON runs(scope_case_id) WHERE scope='case' AND analysis_status IN ('queued','running')")
            db.execute("CREATE INDEX IF NOT EXISTS runs_scope_alert ON runs(alert_id,scope,revision)")

    @contextmanager
    def _connect(self):
        with self._lock:
            db = sqlite3.connect(str(self.path), timeout=10)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("PRAGMA journal_mode=DELETE")
            try:
                yield db
                db.commit()
            except Exception:
                db.rollback()
                raise
            finally:
                db.close()

    def _row(self, row):
        if row is None:
            return None
        record = dict(row)
        for key in ("normalized", "result", "runtime"):
            if key in record:
                record[key] = json.loads(record[key]) if record[key] else None
        return record

    def _fetch(self, db, run_id):
        return self._row(db.execute("SELECT r.*,a.case_id,a.source_system,a.created_at AS received_at,a.normalized FROM runs r JOIN alerts a USING(alert_id) WHERE run_id=?", (run_id,)).fetchone())

    @staticmethod
    def _ack(record, duplicate=False):
        return {key: record[key] for key in ("run_id", "alert_id", "case_id", "analysis_status", "priority")} | {"duplicate": duplicate}

    def _new_run(self, db, alert_id, priority, revision=1, *, scope="alert", workload=None, case_id=None, available_at=0):
        if db.execute("SELECT COUNT(*) FROM runs WHERE analysis_status IN ('queued','running')").fetchone()[0] >= getattr(self, "max_pending", 10000):
            raise QueueFull("Investigation queue is full; retry without changing the idempotency key")
        run_id, now = str(uuid.uuid4()), utcnow()
        workload = workload or "alert_triage"
        db.execute("INSERT INTO runs(run_id,alert_id,analysis_status,priority,created_at,updated_at,revision,scope,workload,scope_case_id,available_at) VALUES(?,?,'queued',?,?,?,?,?,?,?,?)", (run_id, alert_id, priority, now, now, revision, scope, workload, case_id, available_at))
        self._event(db, run_id, "run.queued", "intake", "queued", {"revision": revision, "scope": scope, "workload": workload}, "intake_" + run_id)
        return self._fetch(db, run_id)

    def create_alert(self, envelope, idempotency_key=None, actor=None, hold_seconds=None):
        """Store, deduplicate and queue one alert. hold_seconds keeps the new run waiting for external enrichment."""
        normalized = normalize(envelope)
        payload = encode(normalized)
        if len(payload.encode("utf-8")) > 1024 * 1024:
            raise ValueError("Alert exceeds 1 MiB")
        if idempotency_key is not None and (not isinstance(idempotency_key, str) or not idempotency_key.strip() or len(idempotency_key) > 256):
            raise ValueError("Invalid Idempotency-Key")
        digest = hashlib.sha256(payload.encode()).hexdigest()
        identity = "event:" + normalized["source_event_id"] if normalized["source_event_id"] else "body:" + digest
        dedupe = identity
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if idempotency_key:
                key_row = db.execute("SELECT * FROM idempotency_keys WHERE source_system=? AND request_key=?", (normalized["source_system"], idempotency_key)).fetchone()
                if key_row:
                    if key_row["payload_hash"] != digest:
                        raise ValueError("Idempotency conflict: this request key already has a different payload")
                    latest = db.execute("SELECT run_id FROM runs WHERE alert_id=? AND scope='alert' ORDER BY revision DESC LIMIT 1", (key_row["alert_id"],)).fetchone()
                    return self._ack(self._fetch(db, latest["run_id"]), True)
            existing = db.execute("SELECT * FROM alerts WHERE source_system=? AND dedupe_key=?", (normalized["source_system"], dedupe)).fetchone()
            if existing:
                if existing["payload_hash"] != digest:
                    raise ValueError("Idempotency conflict: this identity already has a different payload")
                if idempotency_key:
                    db.execute("INSERT INTO idempotency_keys VALUES(?,?,?,?)", (normalized["source_system"], idempotency_key, existing["alert_id"], digest))
                latest = db.execute("SELECT run_id FROM runs WHERE alert_id=? AND scope='alert' ORDER BY revision DESC LIMIT 1", (existing["alert_id"],)).fetchone()
                return self._ack(self._fetch(db, latest["run_id"]), True)
            alert_id, case_id, now = str(uuid.uuid4()), str(uuid.uuid4()), utcnow()
            db.execute("INSERT INTO alerts(alert_id,case_id,source_system,dedupe_key,payload_hash,normalized,created_at) VALUES(?,?,?,?,?,?,?)", (alert_id, case_id, normalized["source_system"], dedupe, digest, payload, now))
            if idempotency_key:
                db.execute("INSERT INTO idempotency_keys VALUES(?,?,?,?)", (normalized["source_system"], idempotency_key, alert_id, digest))
            record = self._new_run(db, alert_id, normalized["priority"])
            if hook := getattr(self, "ingest_hook", None):
                hook(db, record, actor)
            if hold_seconds:
                db.execute("UPDATE runs SET available_at=MAX(available_at,?) WHERE run_id=? AND analysis_status='queued'", (time.time() + hold_seconds, record["run_id"]))
            return self._ack(self._fetch(db, record["run_id"]))

    def get_run(self, run_id):
        with self._connect() as db:
            return self._fetch(db, run_id)

    def list_runs(self, limit=50):
        with self._connect() as db:
            ids = db.execute("SELECT run_id FROM runs ORDER BY created_at DESC LIMIT ?", (max(1, min(int(limit), 500)),)).fetchall()
            return [self._fetch(db, row["run_id"]) for row in ids]

    def update_run(self, run_id, **fields):
        allowed = {"analysis_status", "priority", "ai_verdict", "error_code", "result", "runtime", "review_status", "analyst_verdict", "lease_owner", "lease_until"}
        if not fields or not set(fields) <= allowed:
            raise ValueError("Unsupported run update")
        if "analysis_status" in fields and fields["analysis_status"] not in TERMINAL | {"queued", "running"}:
            raise ValueError("Invalid analysis_status")
        if "ai_verdict" in fields and fields["ai_verdict"] is not None and fields["ai_verdict"] not in VERDICTS:
            raise ValueError("Invalid ai_verdict")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.assert_lease(run_id, db=db)
            old = self._fetch(db, run_id)
            if old is None:
                raise KeyError(run_id)
            if old["analysis_status"] == "cancelled" and fields.get("analysis_status", "cancelled") != "cancelled":
                return old
            values = {key: encode(value) if key in {"result", "runtime"} and value is not None else value for key, value in fields.items()}
            terminal_transition = fields.get("analysis_status") in TERMINAL and old["analysis_status"] not in TERMINAL
            if terminal_transition:
                values.update(lease_owner=None, lease_until=None, lease_token=None)
            values["updated_at"] = utcnow()
            db.execute("UPDATE runs SET " + ",".join(key + "=?" for key in values) + " WHERE run_id=?", (*values.values(), run_id))
            if terminal_transition and (pipeline := getattr(self, "case_pipeline", None)):
                pipeline.on_finished(db, run_id)
            return self._fetch(db, run_id)

    def _event(self, db, run_id, kind, node, status, data, step_id=None, parent_step_id=None):
        now = utcnow()
        cursor = db.execute("INSERT INTO events(run_id,kind,node,status,data,step_id,parent_step_id,created_at) VALUES(?,?,?,?,?,?,?,?)", (run_id, kind, node, status, encode(data), step_id, parent_step_id, now))
        return {"event_id": cursor.lastrowid, "run_id": run_id, "kind": kind, "node": node, "status": status, "data": data, "step_id": step_id, "parent_step_id": parent_step_id, "created_at": now}

    def append_event(self, run_id, kind, node, status, data, step_id=None, parent_step_id=None):
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.assert_lease(run_id, db=db)
            if self._fetch(db, run_id) is None:
                raise KeyError(run_id)
            return self._event(db, run_id, kind, node, status, data, step_id, parent_step_id)

    def list_events(self, run_id, after=0, limit=500):
        with self._connect() as db:
            rows = db.execute("SELECT * FROM events WHERE run_id=? AND event_id>? ORDER BY event_id LIMIT ?", (run_id, int(after), max(1, min(int(limit), 5000)))).fetchall()
            return [dict(row) | {"data": json.loads(row["data"])} for row in rows]

    def claim_next(self, owner, lease_seconds=300, *, workloads=None):
        if workloads is not None:
            workloads = tuple(workloads)
            if not workloads or not set(workloads) <= {"alert_triage", "case_investigation"}:
                raise ValueError("Unknown worker workload")
        now = time.time()
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            pipeline = getattr(self, "case_pipeline", None)
            if pipeline:
                pipeline.retry_deferred(db)
                row = pipeline.choose_next(db, now, workloads=workloads)
            else:
                clause = " AND workload IN (" + ",".join("?" for _ in workloads) + ")" if workloads else ""
                row = db.execute("SELECT run_id,analysis_status FROM runs WHERE ((analysis_status='queued' AND available_at<=?) OR (analysis_status='running' AND lease_until<?))" + clause + " ORDER BY CASE priority WHEN 'p1' THEN 1 WHEN 'p2' THEN 2 WHEN 'p3' THEN 3 WHEN 'p4' THEN 4 ELSE 5 END,created_at LIMIT 1", (now, now, *(workloads or ()))).fetchone()
            if row is None:
                return None
            token = uuid.uuid4().hex
            db.execute("UPDATE runs SET analysis_status='running',lease_owner=?,lease_until=?,lease_token=?,lease_generation=lease_generation+1,updated_at=? WHERE run_id=?", (owner, now + lease_seconds, token, utcnow(), row["run_id"]))
            if pipeline:
                pipeline.on_claim(db, row["run_id"])
            self._event(db, row["run_id"], "run.recovered" if row["analysis_status"] == "running" else "run.started", "worker", "running", {"owner": owner})
            return self._fetch(db, row["run_id"])

    def renew_lease(self, run_id, owner, lease_seconds=300, *, token=None, lease_token=None):
        with self._connect() as db:
            token = lease_token if lease_token is not None else token
            clause, values = (" AND lease_token=?", (token,)) if token is not None else ("", ())
            cursor = db.execute("UPDATE runs SET lease_until=? WHERE run_id=? AND lease_owner=? AND analysis_status='running' AND lease_until>?" + clause, (time.time() + lease_seconds, run_id, owner, time.time(), *values))
            return cursor.rowcount == 1

    @contextmanager
    def lease_context(self, run_id, token):
        """Fence worker writes, without changing unleased direct-engine use."""
        previous = getattr(self._lease_local, "claim", None)
        self._lease_local.claim = (run_id, token)
        try:
            self.assert_lease(run_id)
            yield
        finally:
            self._lease_local.claim = previous

    def assert_lease(self, run_id, *, db=None):
        claim = getattr(self._lease_local, "claim", None)
        if claim is None:
            return True
        if claim[0] != run_id:
            raise LeaseLost("A worker cannot write a different run")
        with (self._connect() if db is None else nullcontext(db)) as connection:
            row = connection.execute("SELECT analysis_status,lease_token,lease_until FROM runs WHERE run_id=?", (run_id,)).fetchone()
            if row is None or row["analysis_status"] != "running" or row["lease_token"] != claim[1] or (row["lease_until"] or 0) <= time.time():
                raise LeaseLost("Run lease expired, was cancelled, or belongs to another worker")
        return True

    def cancel_run(self, run_id):
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            record = self._fetch(db, run_id)
            if record is None:
                raise KeyError(run_id)
            if record["analysis_status"] in TERMINAL:
                return record
            db.execute("UPDATE runs SET analysis_status='cancelled',lease_owner=NULL,lease_until=NULL,lease_token=NULL,updated_at=? WHERE run_id=?", (utcnow(), run_id))
            self._event(db, run_id, "run.cancelled", "control", "cancelled", {})
            if pipeline := getattr(self, "case_pipeline", None):
                pipeline.on_finished(db, run_id)
            return self._fetch(db, run_id)

    def create_reanalysis(self, run_id, actor=None):
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            record = self._fetch(db, run_id)
            if record is None:
                raise KeyError(run_id)
            if record["analysis_status"] not in TERMINAL:
                raise ValueError("Cannot reanalyze an active analysis; cancel it or wait for completion")
            if record["scope"] != "alert":
                raise ValueError("Use the case investigation endpoint for a case run")
            revision = db.execute("SELECT MAX(revision)+1 FROM runs WHERE alert_id=? AND scope='alert'", (record["alert_id"],)).fetchone()[0]
            new_record = self._new_run(db, record["alert_id"], record["normalized"]["priority"], revision)
            if hook := getattr(self, "reanalysis_hook", None):
                hook(db, new_record, actor)
            return self._ack(self._fetch(db, new_record["run_id"]))

    def review_run(self, run_id, review, *, db=None):
        if not isinstance(review, dict) or review.get("analyst_verdict") not in VERDICTS:
            raise ValueError("analyst_verdict must be malicious, benign or inconclusive")
        if not isinstance(review.get("analyst"), str) or not review["analyst"].strip():
            raise ValueError("analyst is required")
        if not isinstance(review.get("notes", ""), str) or len(review.get("notes", "")) > 10000:
            raise ValueError("Invalid review notes")
        own_transaction = db is None
        with (self._connect() if own_transaction else nullcontext(db)) as db:
            if own_transaction:
                db.execute("BEGIN IMMEDIATE")
            record = self._fetch(db, run_id)
            if record is None:
                raise KeyError(run_id)
            if record["analysis_status"] not in {"completed", "needs_context", "failed"}:
                raise ValueError("Review requires a finished analysis")
            body = {"analyst": review["analyst"].strip(), "analyst_verdict": review["analyst_verdict"], "notes": review.get("notes", "")}
            db.execute("INSERT INTO reviews VALUES(?,?,?,?)", (str(uuid.uuid4()), run_id, encode(body), utcnow()))
            db.execute("UPDATE runs SET review_status='completed',analyst_verdict=?,updated_at=? WHERE run_id=?", (body["analyst_verdict"], utcnow(), run_id))
            self._event(db, run_id, "review.completed", "review", "completed", body)
            return self._fetch(db, run_id)

    def save_evidence(self, run_id, observation):
        evidence_id = observation.get("evidence_id") or "ev_" + uuid.uuid4().hex
        item = dict(observation) | {"evidence_id": evidence_id, "fetched_at": observation.get("fetched_at") or utcnow()}
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.assert_lease(run_id, db=db)
            db.execute("INSERT INTO evidence VALUES(?,?,?,?)", (evidence_id, run_id, encode(item), utcnow()))
        return item

    def get_evidence(self, run_id):
        with self._connect() as db:
            return [json.loads(row[0]) for row in db.execute("SELECT observation FROM evidence WHERE run_id=? ORDER BY created_at,evidence_id", (run_id,))]

    def get_report(self, run_id):
        record = self.get_run(run_id)
        if record is None:
            raise KeyError(run_id)
        result = record.get("result") or {}
        return {"run_id": run_id, "analysis_status": record["analysis_status"], "json": result, "markdown": result.get("report_markdown", "")}

    def finalize_run(self, run_id, result, step_id, parent_step_id=None):
        """Commit terminal status, report events and the case report together."""
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.assert_lease(run_id, db=db)
            record = self._fetch(db, run_id)
            if record is None:
                raise KeyError(run_id)
            if record["analysis_status"] in TERMINAL:
                return False
            status, verdict = result["analysis_status"], result["ai_verdict"]
            db.execute("UPDATE runs SET analysis_status=?,ai_verdict=?,error_code=?,result=?,lease_owner=NULL,lease_until=NULL,lease_token=NULL,updated_at=? WHERE run_id=?", (status, verdict, result["error_code"], encode(result), utcnow(), run_id))
            data = {"analysis_status": status, "ai_verdict": verdict, "error_code": result["error_code"]}
            self._event(db, run_id, "report.saved", "report", "completed", data, step_id, parent_step_id)
            self._event(db, run_id, "run.done", "report", status, data, step_id, parent_step_id)
            if hook := getattr(self, "finish_hook", None):
                hook(db, run_id, step_id)
            if reports := getattr(self, "case_reports", None):
                reports.publish(db, run_id, result)
            return True

