from __future__ import annotations

import hashlib
import ipaddress
import json
import time
import uuid
from datetime import datetime, timedelta, timezone

from socai.cases import correlation
from socai.triage.evidence import event_timestamp, host_identity, key_name, leaves
from socai.storage.store import QueueFull, TERMINAL, encode, utcnow


SERVICE_ACCOUNTS = {"system", "nt authority\\system", "localsystem", "local service", "network service", "-", "unknown", "n/a", "null", "none", "anonymous logon"}

# Review deadlines per case priority (same values as operations.SLA_MINUTES).
CASE_SLA_MINUTES = {"p1": 15, "p2": 60, "p3": 240, "p4": 1440}


class CasePipeline:
    def __init__(self, store, settings):
        self.store, self.settings = store, settings
        store.case_pipeline = self
        with store._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS case_pipeline_state (
                    case_id TEXT PRIMARY KEY REFERENCES soc_cases(case_id),
                    content_version INTEGER NOT NULL DEFAULT 0,
                    requested_version INTEGER NOT NULL DEFAULT 0,
                    covered_version INTEGER NOT NULL DEFAULT 0,
                    active_run_id TEXT REFERENCES runs(run_id),
                    first_event_at TEXT, last_event_at TEXT,
                    first_ingested_at TEXT, last_ingested_at TEXT,
                    correlation_time_basis TEXT NOT NULL DEFAULT 'unknown',
                    requested_reason TEXT NOT NULL DEFAULT '[]',
                    requested_urgent INTEGER NOT NULL DEFAULT 0,
                    last_finished_at REAL NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS case_alert_facts (
                    alert_id TEXT PRIMARY KEY REFERENCES alerts(alert_id),
                    case_id TEXT NOT NULL REFERENCES soc_cases(case_id),
                    event_time_utc TEXT, event_time_source TEXT,
                    host_identity TEXT, process_guids TEXT NOT NULL, parent_guids TEXT NOT NULL,
                    fingerprint TEXT, ingested_at TEXT NOT NULL,
                    occurrence_count INTEGER NOT NULL DEFAULT 1,
                    material_reasons TEXT NOT NULL DEFAULT '[]');
                CREATE INDEX IF NOT EXISTS case_facts_host ON case_alert_facts(host_identity,event_time_utc);
                CREATE INDEX IF NOT EXISTS case_facts_case ON case_alert_facts(case_id);
                CREATE INDEX IF NOT EXISTS runs_triage_handoff ON runs(workload,scope,analysis_status,updated_at);
                CREATE TABLE IF NOT EXISTS case_snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL REFERENCES soc_cases(case_id), version INTEGER NOT NULL,
                    body TEXT NOT NULL, body_hash TEXT NOT NULL, created_at TEXT NOT NULL,
                    UNIQUE(case_id,version));
                CREATE TRIGGER IF NOT EXISTS case_snapshots_no_update BEFORE UPDATE ON case_snapshots
                    BEGIN SELECT RAISE(ABORT,'Case snapshots are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS case_snapshots_no_delete BEFORE DELETE ON case_snapshots
                    BEGIN SELECT RAISE(ABORT,'Case snapshots are immutable'); END;
                CREATE TABLE IF NOT EXISTS case_links (
                    case_id TEXT NOT NULL REFERENCES soc_cases(case_id),
                    related_case_id TEXT NOT NULL REFERENCES soc_cases(case_id),
                    relation TEXT NOT NULL, created_at TEXT NOT NULL,
                    PRIMARY KEY(case_id,related_case_id,relation));
                CREATE TABLE IF NOT EXISTS case_triage_handoffs (
                    run_id TEXT PRIMARY KEY REFERENCES runs(run_id), created_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS case_scheduler (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), triage_streak INTEGER NOT NULL DEFAULT 0);
                INSERT OR IGNORE INTO case_scheduler(singleton) VALUES(1);
            """)
            fact_columns = {row["name"] for row in db.execute("PRAGMA table_info(case_alert_facts)")}
            for column in ("actors", "source_ips"):
                if column not in fact_columns:
                    db.execute("ALTER TABLE case_alert_facts ADD COLUMN " + column + " TEXT NOT NULL DEFAULT '[]'")
            if "link_entities" not in fact_columns:
                db.execute("ALTER TABLE case_alert_facts ADD COLUMN link_entities TEXT NOT NULL DEFAULT '{}'")
            db.execute("CREATE INDEX IF NOT EXISTS case_facts_time ON case_alert_facts(event_time_utc)")
            state_columns = {row["name"] for row in db.execute("PRAGMA table_info(case_pipeline_state)")}
            if "requested_urgent" not in state_columns:
                db.execute("ALTER TABLE case_pipeline_state ADD COLUMN requested_urgent INTEGER NOT NULL DEFAULT 0")

    def bootstrap(self):
        """Index existing membership without inventing history or changing runs."""
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute("SELECT a.*,m.case_id AS indexed_case_id FROM case_members m JOIN alerts a USING(alert_id) LEFT JOIN case_alert_facts f USING(alert_id) WHERE f.alert_id IS NULL ORDER BY a.created_at,a.alert_id").fetchall()
            for row in rows:
                facts = self._facts(json.loads(row["normalized"]))
                db.execute("INSERT INTO case_alert_facts(alert_id,case_id,event_time_utc,event_time_source,host_identity,process_guids,parent_guids,fingerprint,ingested_at) VALUES(?,?,?,?,?,?,?,?,?)", (row["alert_id"], row["indexed_case_id"], facts["event_time_utc"], facts["event_time_source"], facts["host_identity"], encode(facts["process_guids"]), encode(facts["parent_guids"]), facts["fingerprint"], row["created_at"]))
            # Only previously unindexed cases get their initial version; a restart
            # must never erase requested/covered versions or active claims.
            db.execute("INSERT OR IGNORE INTO case_pipeline_state(case_id,content_version,first_event_at,last_event_at,first_ingested_at,last_ingested_at,correlation_time_basis) SELECT case_id,COUNT(*),MIN(event_time_utc),MAX(event_time_utc),MIN(ingested_at),MAX(ingested_at),'historical_membership' FROM case_alert_facts GROUP BY case_id")

    @staticmethod
    def _facts(normalized):
        stamp, source = event_timestamp(normalized)
        process, parents = set(), set()
        # Preserve all bounded forensic fields except explicit delivery identities,
        # timestamps and counters. Commands, process IDs, users and outcomes remain.
        ignored = {"id", "timestamp", "eventtime", "utctime", "systemtime", "eventrecordid",
                   "recordid", "firedtimes", "count", "sequence", "sequencenumber"}
        users, sources, destinations, destination_ips = [], set(), False, set()
        for path, value in leaves(normalized.get("raw", {})):
            if key_name(path.rsplit(".", 1)[-1]) in {"sourceip", "srcip", "ipaddress"} and isinstance(value, str):
                try:
                    sources.add(str(ipaddress.ip_address(value.strip())))
                except ValueError:
                    pass
            if key_name(path.rsplit(".", 1)[-1]) in {"destinationip", "dstip", "destip"}:
                destinations = True
                try:
                    destination_ips.add(str(ipaddress.ip_address(str(value).strip())))
                except ValueError:
                    pass
            name = key_name(path.rsplit(".", 1)[-1])
            if name in {"processguid", "parentprocessguid"} and isinstance(value, str):
                try:
                    parsed = uuid.UUID(value.strip().strip("{}"))
                    if parsed.int:
                        (process if name == "processguid" else parents).add(str(parsed))
                except ValueError:
                    pass
            if name in {"user", "username", "srcuser", "subjectusername", "targetusername", "user_name"}:
                users.append(str(value).strip())
        # Evidence previews deliberately omit booleans and bound traversal. Such
        # previews must never decide whether two full events are interchangeable.
        # Build a typed canonical tree instead, and refuse suppression whenever
        # a bound prevents seeing the complete non-credential behavior.
        complete, nodes = True, 0
        def canonical(value, depth=0):
            nonlocal complete, nodes
            nodes += 1
            if depth > 12 or nodes > 4000:
                complete = False
                return None
            if isinstance(value, dict):
                if len(value) > 500:
                    complete = False
                    return None
                result = {}
                for key, child in value.items():
                    name = key_name(key)
                    credential = name in {"password", "passwd", "pwd", "secret", "token", "authorization", "cookie", "privatekey"} or name.endswith(("apikey", "password", "secret", "accesstoken", "refreshtoken"))
                    if credential or (name in ignored and (name != "id" or depth == 0)):
                        continue
                    result[key] = canonical(child, depth + 1)
                return result
            if isinstance(value, list):
                if len(value) > 100:
                    complete = False
                    return None
                return [canonical(child, depth + 1) for child in value]
            return value
        behavior = canonical(normalized.get("raw", {}))
        host = host_identity(normalized)
        # Missing actor or host identity never forms a noise suppression group.
        actor_known = any(user and user.casefold() not in {"-", "unknown", "n/a", "null", "none"} for user in users)
        fingerprint = hashlib.sha256(encode({"host": host, "behavior": behavior}).encode()).hexdigest() if host and actor_known and complete else None
        # Named accounts that acted on the host (service identities excluded: they run everything), and the
        # address an inbound session came from (an outbound event's source is the host itself).
        actors = sorted({user.split("\\")[-1].strip().casefold() for user in users if isinstance(user, str) and user.strip()}
                        - SERVICE_ACCOUNTS)
        actors = [actor for actor in actors if actor and not actor.endswith("$")]
        return {"event_time_utc": stamp.isoformat() if stamp else None,
                "event_time_source": source, "host_identity": host,
                "process_guids": sorted(process), "parent_guids": sorted(parents),
                "fingerprint": fingerprint, "actors": actors,
                "source_ips": sorted(sources) if not destinations else [], "destination_ips": sorted(destination_ips)}

    def _within_window(self, state, facts, ingested_at):
        window = max(1, getattr(self.settings, "correlation_minutes", 30)) * 60
        max_span = max(1, getattr(self.settings, "case_max_span_minutes", 240)) * 60
        incoming = facts["event_time_utc"]
        if incoming and state["first_event_at"] and state["last_event_at"]:
            first = datetime.fromisoformat(state["first_event_at"]).timestamp()
            last = datetime.fromisoformat(state["last_event_at"]).timestamp()
            point = datetime.fromisoformat(incoming).timestamp()
            return first - window <= point <= last + window and max(last, point) - min(first, point) <= max_span, "event_time"
        # Exact-key grouping alone may use recent intake time when event clocks are
        # unknown; it never claims an event chronology or cross-rule relationship.
        if state["last_ingested_at"] and state["first_ingested_at"]:
            point = datetime.fromisoformat(ingested_at).timestamp()
            first = datetime.fromisoformat(state["first_ingested_at"]).timestamp()
            last = datetime.fromisoformat(state["last_ingested_at"]).timestamp()
            return abs(point - last) <= window and point - first <= max_span, "ingestion_time_fallback"
        return False, "unknown"

    def find_case(self, db, record, correlation_key):
        """Return (case row, method, time basis), without mutating closed cases."""
        facts = self._facts(record["normalized"])
        if correlation_key:
            rows = db.execute("SELECT c.*,s.first_event_at,s.last_event_at,s.first_ingested_at,s.last_ingested_at FROM soc_cases c JOIN case_pipeline_state s USING(case_id) WHERE c.correlation_key=? AND c.status NOT IN ('closed','resolved') ORDER BY s.last_ingested_at DESC", (correlation_key,)).fetchall()
            for row in rows:
                matched, basis = self._within_window(row, facts, record["created_at"])
                if matched:
                    return row, "entity_rule_window", basis
        # A shared host/IP is insufficient across detection rules. Require exact
        # same-host process GUID or an observed parent -> child GUID relationship.
        if facts["host_identity"] and facts["event_time_utc"] and (facts["process_guids"] or facts["parent_guids"]):
            rows = db.execute("SELECT f.*,c.priority,c.sla_due_at,s.first_event_at,s.last_event_at,s.first_ingested_at,s.last_ingested_at FROM case_alert_facts f JOIN soc_cases c USING(case_id) JOIN case_pipeline_state s USING(case_id) WHERE f.host_identity=? AND c.status NOT IN ('closed','resolved') ORDER BY f.ingested_at DESC LIMIT 500", (facts["host_identity"],)).fetchall()
            process, parents = set(facts["process_guids"]), set(facts["parent_guids"])
            for row in rows:
                old_process, old_parents = set(json.loads(row["process_guids"])), set(json.loads(row["parent_guids"]))
                related = bool(process & old_process or parents & old_process or process & old_parents)
                matched, basis = self._within_window(row, facts, record["created_at"])
                if related and matched and basis == "event_time":
                    return row, "same_host_process_guid", basis
        # One intrusion often spans several rules without process GUIDs (SSH login -> new sudo account, SQLi -> traversal,
        # shadow-copy deletion -> encrypted files). Score shared entities (case_correlation) inside the window.
        match = self._score_cases(db, record, facts)
        if match:
            return match
        return None, "new_alert", "event_time" if facts["event_time_utc"] else "unknown"

    def _score_cases(self, db, record, facts):
        new = correlation.entities(record["normalized"], facts)
        point = facts["event_time_utc"]
        if not point or not new["entities"]:
            return None
        moment = datetime.fromisoformat(point)
        low = (moment - timedelta(minutes=correlation.WINDOW_MINUTES)).isoformat()
        high = (moment + timedelta(minutes=correlation.WINDOW_MINUTES)).isoformat()
        rows = db.execute("SELECT f.*,c.priority,c.sla_due_at,s.first_event_at,s.last_event_at,s.first_ingested_at,s.last_ingested_at,"
                          "(SELECT COUNT(*) FROM case_alert_facts x WHERE x.case_id=f.case_id) AS case_alerts FROM case_alert_facts f "
                          "JOIN soc_cases c USING(case_id) JOIN case_pipeline_state s USING(case_id) WHERE c.status NOT IN ('closed','resolved') "
                          "AND f.event_time_utc BETWEEN ? AND ? ORDER BY f.ingested_at DESC LIMIT 500", (low, high)).fetchall()
        if not rows:
            return None
        since = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
        cache = {}

        def frequency(family, value):
            # distinct hosts that showed this value in the last 7 days (for a host: distinct accounts on it)
            if (family, value) not in cache:
                if family == "host":
                    sql = ("SELECT COUNT(DISTINCT u.value) FROM case_alert_facts f, json_each(f.link_entities,'$.entities.user') u "
                           "WHERE f.host_identity=? AND f.ingested_at>=?")
                else:
                    sql = ("SELECT COUNT(DISTINCT f.host_identity) FROM case_alert_facts f, json_each(f.link_entities,'$.entities." + family + "') v "
                           "WHERE v.value=? AND f.ingested_at>=?")
                cache[(family, value)] = max(1, db.execute(sql, (value, since)).fetchone()[0] or 0)
            return cache[(family, value)]

        by_case = {}
        for row in rows:
            by_case.setdefault(row["case_id"], []).append(row)
        best = None
        for case_id, members in by_case.items():
            if members[0]["case_alerts"] >= correlation.MAX_CASE_ALERTS:
                continue
            olds = [(row, json.loads(row["link_entities"] or "{}")) for row in members]
            case_tactics = sorted({tactic for _, old in olds for tactic in old.get("tactics", [])})
            for row, old in olds:
                if not old.get("entities") or not row["event_time_utc"]:
                    continue
                minutes = (moment - datetime.fromisoformat(row["event_time_utc"])).total_seconds() / 60
                value, links = correlation.score(new, old, minutes, frequency, case_tactics)
                if value >= correlation.THRESHOLD and (best is None or value > best[0]):
                    matched, basis = self._within_window(row, facts, record["created_at"])
                    if matched and basis == "event_time":
                        best = (value, row, links)
        if best is None:
            return None
        value, row, links = best
        record["correlation"] = {"method": "entity_score", "score": value, "threshold": correlation.THRESHOLD,
                                 "matched_alert_id": row["alert_id"], "links": links}
        return row, "entity_score", "event_time"

    def _mergeable(self, db, case_id):
        """A case nobody has touched yet: new, unassigned, no comments, no analyst review, no case analysis queued or running."""
        case = db.execute("SELECT status,owner FROM soc_cases WHERE case_id=?", (case_id,)).fetchone()
        if not case or case["status"] != "new" or case["owner"]:
            return False
        if db.execute("SELECT 1 FROM case_comments WHERE case_id=? LIMIT 1", (case_id,)).fetchone():
            return False
        if db.execute("SELECT 1 FROM runs r JOIN case_members m USING(alert_id) WHERE m.case_id=? AND r.scope='alert' AND r.review_status<>'pending' LIMIT 1", (case_id,)).fetchone():
            return False
        # A queued (not started) case analysis is superseded by the merged case's own request; a running one is not.
        return not db.execute("SELECT 1 FROM runs WHERE scope='case' AND scope_case_id=? AND analysis_status='running' LIMIT 1", (case_id,)).fetchone()

    def _merge_bridged(self, db, record, case_id, facts):
        """An alert that arrives out of order can link two open cases of one process chain (child seen before its parent).
        Merge the other, untouched case into this one; a case already being worked is only linked as related."""
        if not facts["host_identity"] or not (facts["process_guids"] or facts["parent_guids"]):
            return []
        process, parents = set(facts["process_guids"]), set(facts["parent_guids"])
        rows = db.execute("SELECT f.case_id,f.process_guids,f.parent_guids FROM case_alert_facts f JOIN soc_cases c USING(case_id) WHERE f.host_identity=? AND f.case_id<>? AND c.status NOT IN ('closed','resolved') ORDER BY f.ingested_at DESC LIMIT 500", (facts["host_identity"], case_id)).fetchall()
        merged = []
        for row in rows:
            if row["case_id"] in merged:
                continue
            old_process, old_parents = set(json.loads(row["process_guids"])), set(json.loads(row["parent_guids"]))
            if not (process & old_process or parents & old_process or process & old_parents):
                continue
            other = row["case_id"]
            if not (self._mergeable(db, other) and self._mergeable(db, case_id)):
                db.execute("INSERT OR IGNORE INTO case_links VALUES(?,?,?,?)", (case_id, other, "related_process_chain", utcnow()))
                db.execute("INSERT OR IGNORE INTO case_links VALUES(?,?,?,?)", (other, case_id, "related_process_chain", utcnow()))
                continue
            now = utcnow()
            target = db.execute("SELECT priority,sla_due_at FROM soc_cases WHERE case_id=?", (case_id,)).fetchone()
            source = db.execute("SELECT priority,sla_due_at FROM soc_cases WHERE case_id=?", (other,)).fetchone()
            db.execute("UPDATE runs SET analysis_status='cancelled',error_code='superseded_by_case_merge',updated_at=? WHERE scope='case' AND scope_case_id=? AND analysis_status='queued'", (now, other))
            db.execute("UPDATE case_pipeline_state SET active_run_id=NULL WHERE case_id=?", (other,))
            db.execute("UPDATE case_members SET case_id=?,method='merged_process_chain' WHERE case_id=?", (case_id, other))
            db.execute("UPDATE alerts SET case_id=? WHERE case_id=?", (case_id, other))
            db.execute("UPDATE case_alert_facts SET case_id=? WHERE case_id=?", (case_id, other))
            db.execute("UPDATE runs SET scope_case_id=? WHERE scope='alert' AND scope_case_id=?", (case_id, other))
            db.execute("UPDATE soc_cases SET priority=?,sla_due_at=?,updated_at=? WHERE case_id=?", (min(target["priority"], source["priority"]), min(target["sla_due_at"], source["sla_due_at"]), now, case_id))
            earliest_other = db.execute("SELECT first_event_at FROM case_pipeline_state WHERE case_id=?", (other,)).fetchone()
            earliest_here = db.execute("SELECT first_event_at FROM case_pipeline_state WHERE case_id=?", (case_id,)).fetchone()
            if earliest_other and earliest_here and earliest_other[0] and (not earliest_here[0] or earliest_other[0] < earliest_here[0]):
                # The chain is named after its first observed step, not the alert that happened to arrive last.
                db.execute("UPDATE soc_cases SET title=(SELECT title FROM soc_cases WHERE case_id=?) WHERE case_id=?", (other, case_id))
            span = db.execute("SELECT MIN(event_time_utc),MAX(event_time_utc),MIN(ingested_at),MAX(ingested_at) FROM case_alert_facts WHERE case_id=?", (case_id,)).fetchone()
            moved = db.execute("SELECT content_version FROM case_pipeline_state WHERE case_id=?", (other,)).fetchone()
            db.execute("UPDATE case_pipeline_state SET content_version=content_version+?,first_event_at=?,last_event_at=?,first_ingested_at=?,last_ingested_at=? WHERE case_id=?",
                       ((moved["content_version"] if moved else 0), span[0], span[1], span[2], span[3], case_id))
            db.execute("UPDATE soc_cases SET status='closed',disposition='merged',resolution_note=?,updated_at=? WHERE case_id=?",
                       ("Đã gộp vào case " + case_id + " (cùng chuỗi tiến trình trên một thiết bị)", now, other))
            db.execute("INSERT OR IGNORE INTO case_links VALUES(?,?,?,?)", (case_id, other, "merged_from", now))
            db.execute("INSERT OR IGNORE INTO case_links VALUES(?,?,?,?)", (other, case_id, "merged_into", now))
            merged.append(other)
        return merged

    def record_member(self, db, record, case_id, method, basis, correlation_key):
        facts = self._facts(record["normalized"])
        state = db.execute("SELECT * FROM case_pipeline_state WHERE case_id=?", (case_id,)).fetchone()
        if state is None:
            db.execute("INSERT INTO case_pipeline_state(case_id) VALUES(?)", (case_id,))
            state = db.execute("SELECT * FROM case_pipeline_state WHERE case_id=?", (case_id,)).fetchone()
        reasons = []
        prior = None
        if facts["fingerprint"]:
            prior = db.execute("SELECT f.*,a.normalized FROM case_alert_facts f JOIN alerts a USING(alert_id) WHERE f.case_id=? AND f.fingerprint=? ORDER BY CASE WHEN f.event_time_utc IS NULL THEN 1 ELSE 0 END,ABS(julianday(f.event_time_utc)-julianday(?)),f.ingested_at DESC LIMIT 1", (case_id, facts["fingerprint"], facts["event_time_utc"])).fetchone()
        count = 1
        repeat = False
        if prior:
            stamp = facts["event_time_utc"]
            previous_time = prior["event_time_utc"]
            # Unknown clocks do not authorize suppressing an event as a repeat.
            if stamp and previous_time:
                age = abs(datetime.fromisoformat(stamp).timestamp() - datetime.fromisoformat(previous_time).timestamp())
                repeat = age <= getattr(self.settings, "repeat_window_seconds", 300)
            if repeat:
                point = datetime.fromisoformat(stamp).timestamp()
                radius = max(1, getattr(self.settings, "repeat_window_seconds", 300))
                earliest = datetime.fromtimestamp(point - radius, timezone.utc).isoformat()
                latest = datetime.fromtimestamp(point + radius, timezone.utc).isoformat()
                count = db.execute("SELECT COUNT(*)+1 FROM case_alert_facts WHERE case_id=? AND fingerprint=? AND event_time_utc BETWEEN ? AND ?", (case_id, facts["fingerprint"], earliest, latest)).fetchone()[0]
        elif state["content_version"]:
            reasons.append("new_behavior")
        if method in {"same_host_process_guid", "entity_score"}:
            reasons.append("cross_rule_process_evidence" if method == "same_host_process_guid" else "cross_rule_entity_evidence")
        threshold = max(2, getattr(self.settings, "case_repeat_threshold", 10))
        if repeat and count % threshold == 0:
            reasons.append("repeat_burst_threshold")
        if prior and record["priority"] < json.loads(prior["normalized"])["priority"]:
            reasons.append("priority_escalation")
        # The initial high-priority event escalates immediately. An identical
        # repeated high-priority behavior still coalesces; changes and bursts do not.
        coalesced = bool(repeat and not reasons)
        db.execute("INSERT INTO case_alert_facts(alert_id,case_id,event_time_utc,event_time_source,host_identity,process_guids,parent_guids,fingerprint,ingested_at,occurrence_count,material_reasons,actors,source_ips,link_entities) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (record["alert_id"], case_id, facts["event_time_utc"], facts["event_time_source"], facts["host_identity"], encode(facts["process_guids"]), encode(facts["parent_guids"]), facts["fingerprint"], record["created_at"], count, encode(reasons), encode(facts["actors"]), encode(facts["source_ips"]), encode(correlation.entities(record["normalized"], facts))))
        if self._merge_bridged(db, record, case_id, facts) and "cross_rule_process_evidence" not in reasons:
            reasons.append("cross_rule_process_evidence")
        times = [value for value in (state["first_event_at"], state["last_event_at"], facts["event_time_utc"]) if value]
        combined_basis = basis if state["content_version"] == 0 or state["correlation_time_basis"] == basis else "mixed_explicit"
        db.execute("UPDATE case_pipeline_state SET content_version=content_version+1,first_event_at=?,last_event_at=?,first_ingested_at=COALESCE(first_ingested_at,?),last_ingested_at=?,correlation_time_basis=? WHERE case_id=?", (min(times) if times else None, max(times) if times else None, record["created_at"], record["created_at"], combined_basis, case_id))
        runtime = dict(record.get("runtime") or {}) | {"coalesced_repeat": coalesced,
                  "triage_disposition": "coalesced_repeat" if coalesced else "pending_triage",
                  "representative_alert_id": prior["alert_id"] if repeat else record["alert_id"],
                  "occurrence_count": count, "material_reasons": reasons,
                  "correlation_time_basis": basis}
        db.execute("UPDATE runs SET scope_case_id=?,runtime=? WHERE run_id=?", (case_id, encode(runtime), record["run_id"]))
        if record["priority"] not in {"p1", "p2"} and not coalesced:
            db.execute("UPDATE runs SET available_at=? WHERE run_id=?", (time.time() + getattr(self.settings, "triage_debounce_seconds", 2), record["run_id"]))
        if correlation_key:
            closed = db.execute("SELECT case_id FROM soc_cases WHERE correlation_key=? AND case_id<>? AND status IN ('closed','resolved') ORDER BY updated_at DESC LIMIT 1", (correlation_key, case_id)).fetchone()
            if closed:
                db.execute("INSERT OR IGNORE INTO case_links VALUES(?,?,?,?)", (case_id, closed["case_id"], "related_closed_case", utcnow()))
        if facts["host_identity"] and (facts["process_guids"] or facts["parent_guids"]):
            candidates = db.execute("SELECT f.* FROM case_alert_facts f JOIN soc_cases c USING(case_id) WHERE f.host_identity=? AND c.status IN ('closed','resolved') AND f.case_id<>? ORDER BY f.ingested_at DESC LIMIT 500", (facts["host_identity"], case_id)).fetchall()
            process, parents = set(facts["process_guids"]), set(facts["parent_guids"])
            for candidate in candidates:
                old_process, old_parents = set(json.loads(candidate["process_guids"])), set(json.loads(candidate["parent_guids"]))
                if process & old_process or parents & old_process or process & old_parents:
                    db.execute("INSERT OR IGNORE INTO case_links VALUES(?,?,?,?)", (case_id, candidate["case_id"], "related_closed_process", utcnow()))
                    break
        # Evidence arriving during an active investigation creates a pending newer
        # version only when a material trigger exists; repeats alone do not storm.
        if state["active_run_id"] and (reasons or (not coalesced and record["priority"] in {"p1", "p2"})):
            self._request(db, case_id, reasons or ["high_priority"], urgent=self._urgent(record, reasons))
        return runtime

    @staticmethod
    def _urgent(record, reasons):
        return record["priority"] in {"p1", "p2"} or bool(set(reasons) & {
            "priority_escalation", "cross_rule_process_evidence", "suspicious_triage"})

    def _request(self, db, case_id, reasons, *, urgent=False):
        case = db.execute("SELECT * FROM soc_cases WHERE case_id=?", (case_id,)).fetchone()
        if case is None:
            raise KeyError(case_id)
        if case["status"] in {"resolved", "closed"}:
            raise ValueError("Closed or resolved cases require an explicit analyst reopen before investigation")
        state = db.execute("SELECT * FROM case_pipeline_state WHERE case_id=?", (case_id,)).fetchone()
        if state is None or not state["content_version"]:
            raise ValueError("Case has no pipeline-indexed source alerts")
        existing_reasons = json.loads(state["requested_reason"])
        combined = sorted(set(existing_reasons + reasons))
        db.execute("UPDATE case_pipeline_state SET requested_version=content_version,requested_reason=?,requested_urgent=MAX(requested_urgent,?) WHERE case_id=?", (encode(combined), int(urgent), case_id))
        active = db.execute("SELECT * FROM runs WHERE run_id=? AND analysis_status IN ('queued','running')", (state["active_run_id"],)).fetchone() if state["active_run_id"] else None
        if active:
            if urgent and active["analysis_status"] == "queued":
                db.execute("UPDATE runs SET available_at=0,priority=? WHERE run_id=?", (case["priority"], active["run_id"]))
            return {"queued": active["analysis_status"] == "queued", "run_id": active["run_id"], "case_id": case_id, "coalesced": True, "requested_version": state["content_version"]}
        anchor = db.execute("SELECT alert_id FROM case_members WHERE case_id=? ORDER BY attached_at DESC,alert_id LIMIT 1", (case_id,)).fetchone()
        ready = 0 if urgent else max(time.time() + getattr(self.settings, "case_debounce_seconds", 30), state["last_finished_at"] + getattr(self.settings, "case_cooldown_seconds", 120))
        revision = db.execute("SELECT COALESCE(MAX(revision),0)+1 FROM runs WHERE scope='case' AND scope_case_id=?", (case_id,)).fetchone()[0]
        try:
            run = self.store._new_run(db, anchor["alert_id"], case["priority"], revision, scope="case", workload="case_investigation", case_id=case_id, available_at=ready)
        except QueueFull:
            # The durable requested_version remains dirty; maintenance retries it.
            return {"queued": False, "run_id": None, "case_id": case_id, "deferred": "queue_full", "requested_version": state["content_version"]}
        db.execute("UPDATE case_pipeline_state SET active_run_id=? WHERE case_id=?", (run["run_id"], case_id))
        runtime = {"last_step": "intake_" + run["run_id"], "trigger_reasons": combined}
        db.execute("UPDATE runs SET runtime=? WHERE run_id=?", (encode(runtime), run["run_id"]))
        return {"queued": True, "run_id": run["run_id"], "case_id": case_id, "coalesced": False, "requested_version": state["content_version"]}

    def request_investigation(self, case_id, reason, actor=None, urgent=False):
        if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 2000:
            raise ValueError("An investigation reason of 1..2000 characters is required")
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            result = self._request(db, case_id, [reason.strip()], urgent=urgent)
            if actor is not None and (operations := getattr(self.store, "case_operations", None)):
                operations._audit_db(db, actor, "case.investigation_requested", "case", case_id, {"reason": operations.safe(reason), "run_id": result["run_id"]})
            return result

    def after_triage(self, run_id):
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            record = self.store._fetch(db, run_id)
            return self._after_triage(db, record)

    def _sync_case_priority(self, db, case_id):
        """The case carries the most severe triage priority of its alerts (AI-adjusted, falling back to the rule).
        Escalation always applies and tightens the SLA; a downgrade applies only while nobody owns the case."""
        case = db.execute("SELECT priority,owner,status,created_at,sla_due_at FROM soc_cases WHERE case_id=?", (case_id,)).fetchone()
        if not case or case["status"] in {"closed", "resolved"}:
            return
        row = db.execute("""SELECT MIN(COALESCE(json_extract(r.result,'$.ai_priority.priority'),r.priority)) FROM case_members m JOIN runs r USING(alert_id)
            WHERE m.case_id=? AND r.scope='alert' AND r.analysis_status IN ('completed','needs_context','failed','cancelled')
            AND r.revision=(SELECT MAX(n.revision) FROM runs n WHERE n.alert_id=r.alert_id AND n.scope='alert')""", (case_id,)).fetchone()
        level = row[0] if row else None
        if level not in CASE_SLA_MINUTES or level == case["priority"]:
            return
        if level < case["priority"]:
            due = (datetime.fromisoformat(case["created_at"].replace("Z", "+00:00")) + timedelta(minutes=CASE_SLA_MINUTES[level])).isoformat()
            db.execute("UPDATE soc_cases SET priority=?,sla_due_at=?,updated_at=? WHERE case_id=?", (level, min(due, case["sla_due_at"]), utcnow(), case_id))
        elif not case["owner"]:
            db.execute("UPDATE soc_cases SET priority=?,updated_at=? WHERE case_id=?", (level, utcnow(), case_id))

    def _after_triage(self, db, record):
        """Commit a finished alert's durable handoff in the caller's transaction."""
        if not record or record["scope"] != "alert" or record["workload"] != "alert_triage" or record["analysis_status"] not in TERMINAL:
            return {"queued": False, "reason": "not_a_finished_triage"}
        run_id = record["run_id"]
        if db.execute("SELECT 1 FROM case_triage_handoffs WHERE run_id=?", (run_id,)).fetchone():
            return {"queued": False, "reason": "already_handed_off"}
        db.execute("INSERT INTO case_triage_handoffs VALUES(?,?)", (run_id, utcnow()))
        self._sync_case_priority(db, record["case_id"])
        runtime = record.get("runtime") or {}
        reasons = list(runtime.get("material_reasons", []))
        if runtime.get("coalesced_repeat") and not reasons:
            return {"queued": False, "reason": "coalesced_repeat_no_material_change"}
        if record["priority"] in {"p1", "p2"}:
            reasons.append("high_priority")
        if record["ai_verdict"] == "malicious":
            reasons.append("suspicious_triage")
        # A first low-priority inconclusive alert is not a reason to repeat
        # the same missing-context exercise with a larger agent loop.
        if not reasons or record["analysis_status"] == "cancelled":
            return {"queued": False, "reason": "no_investigation_trigger"}
        case = db.execute("SELECT status FROM soc_cases WHERE case_id=?", (record["case_id"],)).fetchone()
        if case["status"] in {"closed", "resolved"}:
            return {"queued": False, "reason": "analyst_closed_case"}
        member_count = db.execute("SELECT COUNT(*) FROM case_members WHERE case_id=?", (record["case_id"],)).fetchone()[0]
        if member_count < getattr(self.settings, "case_min_automatic_alerts", 2):
            # Urgent intake is still surfaced through alert.urgent. A second
            # model pass over the same lone source cannot manufacture context.
            return {"queued": False, "reason": "await_related_evidence", "source_alerts": member_count}
        state = db.execute("SELECT content_version,covered_version FROM case_pipeline_state WHERE case_id=?", (record["case_id"],)).fetchone()
        if state and state["covered_version"] >= state["content_version"] and "suspicious_triage" not in reasons:
            # A case may have captured this raw alert before its fast triage
            # finished. Do not investigate the identical source version twice.
            # A newly malicious triage finding remains a separate trigger.
            return {"queued": False, "reason": "source_version_already_covered"}
        return self._request(db, record["case_id"], reasons, urgent=self._urgent(record, reasons))

    def on_claim(self, db, run_id):
        run = self.store._fetch(db, run_id)
        db.execute("UPDATE case_scheduler SET triage_streak=CASE WHEN ?='case' THEN 0 ELSE triage_streak+1 END WHERE singleton=1", (run["scope"],))
        if run["scope"] != "case" or run["snapshot_id"]:
            return
        case_id = run["scope_case_id"]
        case = db.execute("SELECT status FROM soc_cases WHERE case_id=?", (case_id,)).fetchone()
        if not case or case["status"] in {"closed", "resolved"}:
            raise ValueError("A closed case cannot start an investigation")
        state = db.execute("SELECT * FROM case_pipeline_state WHERE case_id=?", (case_id,)).fetchone()
        total = db.execute("SELECT COUNT(*) FROM case_members WHERE case_id=?", (case_id,)).fetchone()[0]
        limit = max(1, min(200, getattr(self.settings, "case_max_snapshot_alerts", 32)))
        group_count = db.execute("SELECT COUNT(DISTINCT COALESCE(f.fingerprint,a.alert_id)) FROM case_members m JOIN alerts a USING(alert_id) LEFT JOIN case_alert_facts f USING(alert_id) WHERE m.case_id=?", (case_id,)).fetchone()[0]
        groups = db.execute("SELECT COALESCE(f.fingerprint,a.alert_id) AS group_key,f.fingerprint,COUNT(*) AS alert_count,MIN(f.event_time_utc) AS first_event_at,MAX(f.event_time_utc) AS last_event_at,COUNT(f.event_time_utc) AS timestamped_alert_count,MIN(a.created_at) AS first_ingested_at,MAX(a.created_at) AS last_ingested_at,MAX(CASE WHEN a.alert_id=? THEN 1 ELSE 0 END) AS anchor_group,MIN(CASE json_extract(a.normalized,'$.priority') WHEN 'p1' THEN 1 WHEN 'p2' THEN 2 WHEN 'p3' THEN 3 ELSE 4 END) AS best_priority FROM case_members m JOIN alerts a USING(alert_id) LEFT JOIN case_alert_facts f USING(alert_id) WHERE m.case_id=? GROUP BY COALESCE(f.fingerprint,a.alert_id) ORDER BY anchor_group DESC,best_priority,last_ingested_at DESC,group_key LIMIT ?", (run["alert_id"], case_id, limit)).fetchall()
        alerts = []
        represented = 0
        for group in groups:
            row = db.execute("SELECT a.*,f.event_time_utc,f.event_time_source FROM case_members m JOIN alerts a USING(alert_id) LEFT JOIN case_alert_facts f USING(alert_id) WHERE m.case_id=? AND COALESCE(f.fingerprint,a.alert_id)=? ORDER BY CASE WHEN a.alert_id=? THEN 0 ELSE 1 END,CASE json_extract(a.normalized,'$.priority') WHEN 'p1' THEN 1 WHEN 'p2' THEN 2 WHEN 'p3' THEN 3 ELSE 4 END,a.created_at DESC,a.alert_id LIMIT 1", (case_id, group["group_key"], run["alert_id"])).fetchone()
            source_run = db.execute("SELECT run_id FROM runs WHERE alert_id=? AND scope='alert' ORDER BY revision DESC LIMIT 1", (row["alert_id"],)).fetchone()
            repeat_group = {key: group[key] for key in ("alert_count", "first_event_at", "last_event_at", "timestamped_alert_count", "first_ingested_at", "last_ingested_at")}
            repeat_group.update(group_id=("behavior:" if group["fingerprint"] else "alert:") + group["group_key"],
                                same_behavior=bool(group["fingerprint"]), only_representative_raw_in_snapshot=True)
            represented += group["alert_count"]
            alerts.append({"alert_id": row["alert_id"], "normalized": json.loads(row["normalized"]), "source_run_id": source_run["run_id"] if source_run else None,
                           "payload_hash": row["payload_hash"], "event_time_utc": row["event_time_utc"], "event_time_source": row["event_time_source"], "ingested_at": row["created_at"], "repeat_group": repeat_group})
        alerts.sort(key=lambda item: (item["event_time_utc"] is None, item["event_time_utc"] or item["ingested_at"], item["alert_id"]))
        existing = db.execute("SELECT snapshot_id FROM case_snapshots WHERE case_id=? AND version=?", (case_id, state["content_version"])).fetchone()
        snapshot_id = existing["snapshot_id"] if existing else "snap_" + uuid.uuid4().hex
        snapshot = {"snapshot_id": snapshot_id, "case_id": case_id, "version": state["content_version"], "alerts": alerts,
                    "coverage": {"total_alerts": total, "selected_alerts": len(alerts), "omitted_alerts": total - len(alerts), "truncated": total > len(alerts),
                                 "represented_alerts": represented, "behavior_groups": group_count, "omitted_behavior_groups": group_count - len(alerts),
                                 "coalesced_raw_alerts": represented - len(alerts), "group_counts_are_summary_not_ai_review": True,
                                 "selection": "anchor_then_behavior_priority_latest", "scope": "case_members_at_claim", "not_a_full_siem_search": True},
                    "first_event_at": state["first_event_at"], "last_event_at": state["last_event_at"], "correlation_time_basis": state["correlation_time_basis"], "created_at": utcnow()}
        if not existing:
            body = encode(snapshot)
            db.execute("INSERT INTO case_snapshots VALUES(?,?,?,?,?,?)", (snapshot_id, case_id, state["content_version"], body, hashlib.sha256(body.encode()).hexdigest(), utcnow()))
        db.execute("UPDATE runs SET snapshot_id=? WHERE run_id=?", (snapshot_id, run_id))

    def get_snapshot(self, run_id):
        with self.store._connect() as db:
            row = db.execute("SELECT s.body FROM runs r JOIN case_snapshots s USING(snapshot_id) WHERE r.run_id=? AND r.scope='case'", (run_id,)).fetchone()
            return json.loads(row["body"]) if row else None

    def on_finished(self, db, run_id):
        run = self.store._fetch(db, run_id)
        if not run:
            return
        if run["scope"] == "alert":
            self._after_triage(db, run)
            return
        if run["scope"] != "case":
            return
        state = db.execute("SELECT * FROM case_pipeline_state WHERE case_id=?", (run["scope_case_id"],)).fetchone()
        if state is None or state["active_run_id"] != run_id:
            return
        snapshot = db.execute("SELECT version FROM case_snapshots WHERE snapshot_id=?", (run["snapshot_id"],)).fetchone()
        # 'covered' records source version processed, not correctness/review or
        # permission to close. Failed/cancelled work does not claim coverage.
        covered = snapshot["version"] if snapshot and run["analysis_status"] in {"completed", "needs_context"} else state["covered_version"]
        requested = state["requested_version"]
        if run["analysis_status"] == "cancelled" and not snapshot:
            requested = state["covered_version"]
        pending_urgent = state["requested_urgent"] if snapshot and requested > snapshot["version"] else 0
        db.execute("UPDATE case_pipeline_state SET active_run_id=NULL,covered_version=MAX(covered_version,?),requested_version=?,requested_urgent=?,last_finished_at=? WHERE case_id=?", (covered, requested, pending_urgent, time.time(), run["scope_case_id"]))
        case = db.execute("SELECT status FROM soc_cases WHERE case_id=?", (run["scope_case_id"],)).fetchone()
        if snapshot and state["requested_version"] > snapshot["version"] and case["status"] not in {"closed", "resolved"}:
            self._request(db, run["scope_case_id"], ["material_evidence_arrived_during_investigation"], urgent=bool(state["requested_urgent"]))

    def retry_deferred(self, db):
        # Recover terminal triage committed by an older worker, or an interrupted
        # caller that did not run the finish hook. New finishes hand off atomically.
        handoffs = db.execute("SELECT r.run_id FROM runs r LEFT JOIN case_triage_handoffs h USING(run_id) WHERE r.workload='alert_triage' AND r.scope='alert' AND r.analysis_status IN ('completed','needs_context','failed','cancelled') AND h.run_id IS NULL ORDER BY r.updated_at,r.run_id LIMIT 20").fetchall()
        for row in handoffs:
            self._after_triage(db, self.store._fetch(db, row["run_id"]))
        rows = db.execute("SELECT s.* FROM case_pipeline_state s JOIN soc_cases c USING(case_id) WHERE s.active_run_id IS NULL AND s.requested_version>s.covered_version AND c.status NOT IN ('closed','resolved') LIMIT 20").fetchall()
        for row in rows:
            # A failed/cancelled attempt at the same version needs an explicit
            # request, not an infinite automatic retry loop.
            attempted = db.execute("SELECT 1 FROM runs r JOIN case_snapshots p USING(snapshot_id) WHERE r.scope_case_id=? AND p.version>=? LIMIT 1", (row["case_id"], row["requested_version"])).fetchone()
            if not attempted:
                self._request(db, row["case_id"], json.loads(row["requested_reason"]) or ["deferred_handoff"], urgent=bool(row["requested_urgent"]))

    def choose_next(self, db, now, *, workloads=None):
        streak = db.execute("SELECT triage_streak FROM case_scheduler WHERE singleton=1").fetchone()[0]
        # Urgent P1 work retains priority. Otherwise at most three ready alert
        # jobs precede a ready case job, preventing case starvation under a storm.
        if workloads is not None and not workloads:
            return None
        lane = " AND workload IN (" + ",".join("?" for _ in workloads) + ")" if workloads is not None else ""
        values = (now, now, *(workloads or ()), streak, streak)
        return db.execute("SELECT run_id,analysis_status FROM runs WHERE ((analysis_status='queued' AND available_at<=?) OR (analysis_status='running' AND lease_until<?))" + lane + " ORDER BY CASE WHEN priority='p1' THEN 0 ELSE 1 END,CASE WHEN ?>=3 AND scope='case' THEN 0 WHEN ?>=3 THEN 1 ELSE 0 END,CASE priority WHEN 'p1' THEN 1 WHEN 'p2' THEN 2 WHEN 'p3' THEN 3 WHEN 'p4' THEN 4 ELSE 5 END,created_at LIMIT 1", values).fetchone()

    def list_investigations(self, case_id):
        with self.store._connect() as db:
            rows = db.execute("SELECT run_id,scope,workload,scope_case_id,snapshot_id,analysis_status,priority,ai_verdict,error_code,review_status,revision,created_at,updated_at,available_at FROM runs WHERE scope='case' AND scope_case_id=? ORDER BY created_at DESC", (case_id,)).fetchall()
            return [dict(row) for row in rows]

    def status(self, case_id):
        with self.store._connect() as db:
            row = db.execute("SELECT * FROM case_pipeline_state WHERE case_id=?", (case_id,)).fetchone()
            result = dict(row) if row else {"case_id": case_id, "content_version": 0, "requested_version": 0, "covered_version": 0, "active_run_id": None}
            if "requested_reason" in result:
                result["requested_reason"] = json.loads(result["requested_reason"])
            result["distinct_alert_count"] = db.execute("SELECT COUNT(*) FROM case_members WHERE case_id=?", (case_id,)).fetchone()[0]
            result["coalesced_count"] = db.execute("SELECT COUNT(*) FROM runs r JOIN case_members m USING(alert_id) WHERE m.case_id=? AND r.scope='alert' AND r.revision=1 AND json_extract(r.runtime,'$.coalesced_repeat')=1", (case_id,)).fetchone()[0]
            result["behavior_groups"] = db.execute("SELECT COUNT(DISTINCT fingerprint) FROM case_alert_facts WHERE case_id=?", (case_id,)).fetchone()[0]
            result["related_cases"] = [dict(item) for item in db.execute("SELECT related_case_id,relation FROM case_links WHERE case_id=?", (case_id,))]
            result["related_cases"] += self._shared_entity_cases(db, case_id, {item["related_case_id"] for item in result["related_cases"]})
            return result

    def _shared_entity_cases(self, db, case_id, known, *, limit=12):
        """Open cases that share a host, a named account or an IP with this case (TheHive-style related cases).
        Shown, never merged. An entity present in very many cases (a DC, a scanner) is skipped as uninformative."""
        def entities(rows):
            found = set()
            for row in rows:
                normalized = json.loads(row["normalized"])
                values = normalized.get("entities") or {}
                found |= {("host", str(v).casefold()) for v in values.get("hosts", []) if v}
                found |= {("ip", str(v)) for v in values.get("ips", []) if v}
                found |= {("user", str(v).split("\\")[-1].casefold()) for v in values.get("users", []) if v}
            return {item for item in found if not (item[0] == "user" and (item[1] in SERVICE_ACCOUNTS or item[1].endswith("$")))}
        mine = entities(db.execute("SELECT a.normalized FROM case_members m JOIN alerts a USING(alert_id) WHERE m.case_id=? LIMIT 200", (case_id,)).fetchall())
        if not mine:
            return []
        others = {}
        for row in db.execute("SELECT m.case_id,a.normalized FROM case_members m JOIN alerts a USING(alert_id) JOIN soc_cases c ON c.case_id=m.case_id WHERE m.case_id<>? AND c.status NOT IN ('closed','resolved') ORDER BY a.created_at DESC LIMIT 3000", (case_id,)).fetchall():
            others.setdefault(row["case_id"], []).append(row)
        spread = {}
        found = []
        for other, rows in others.items():
            shared = mine & entities(rows)
            for item in shared:
                spread[item] = spread.get(item, 0) + 1
            if shared:
                found.append((other, shared))
        result = []
        for other, shared in found:
            useful = sorted(item for item in shared if spread[item] <= 25)
            if other in known or not useful:
                continue
            case = db.execute("SELECT title,priority,status FROM soc_cases WHERE case_id=?", (other,)).fetchone()
            result.append({"related_case_id": other, "relation": "shared_entity", "title": case["title"], "priority": case["priority"],
                           "status": case["status"], "shared": [{"type": kind, "value": value} for kind, value in useful[:6]]})
        result.sort(key=lambda item: (-len(item["shared"]), item["priority"]))
        return result[:limit]
