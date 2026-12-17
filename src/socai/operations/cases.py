from __future__ import annotations

import json
import uuid

from socai.auth.access import AccessDenied
from socai.operations.policy import CASE_STATES, TRANSITIONS, SLA_MINUTES
from socai.storage.store import VERDICTS, encode, utcnow


class CaseManagement:
    def list_cases(self, *, limit=100, offset=0, status=None, priority=None, owner=None, query="", view=None):
        where, values = [], []
        if view not in {None, "", "all", "open", "overdue", "unassigned"}:
            raise ValueError("Unsupported case view")
        if view in {"open", "overdue", "unassigned"}:
            where.append("c.status NOT IN ('closed','resolved')")
        if view == "overdue":
            where.append("c.sla_due_at<?")
            values.append(utcnow())
        if view == "unassigned":
            where.append("(c.owner IS NULL OR c.owner='')")
        for column, value in [("c.status", status), ("c.priority", priority), ("c.owner", owner)]:
            if value:
                where.append(column + "=?"); values.append(value)
        if query:
            where.append("(c.title LIKE ? OR c.case_id LIKE ?)"); values.extend(["%" + query[:200] + "%"] * 2)
        clause = " WHERE " + " AND ".join(where) if where else ""
        with self.store._connect() as db:
            total = db.execute("SELECT COUNT(*) FROM soc_cases c" + clause, values).fetchone()[0]
            rows = db.execute("SELECT c.*,(SELECT COUNT(*) FROM case_members m WHERE m.case_id=c.case_id) AS alert_count,(SELECT COUNT(*) FROM runs r JOIN case_members m USING(alert_id) WHERE m.case_id=c.case_id AND r.scope='alert' AND r.revision=(SELECT MAX(n.revision) FROM runs n WHERE n.alert_id=r.alert_id AND n.scope='alert') AND r.analysis_status IN ('completed','needs_context','failed') AND r.review_status='pending') AS pending_reviews FROM soc_cases c" + clause + " ORDER BY CASE c.status WHEN 'closed' THEN 1 ELSE 0 END,c.priority,c.created_at DESC LIMIT ? OFFSET ?", (*values, max(1, min(limit, 200)), max(0, offset))).fetchall()
        items = []
        for row in rows:
            item = dict(row); item["tags"] = json.loads(item["tags"])
            item["sla_breached"] = item["status"] not in {"resolved", "closed"} and item["sla_due_at"] < utcnow()
            items.append(item)
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    def get_case(self, case_id, *, member_limit=100, member_offset=0):
        member_limit, member_offset = max(1, min(200, int(member_limit))), max(0, int(member_offset))
        with self.store._connect() as db:
            row = db.execute("SELECT * FROM soc_cases WHERE case_id=?", (case_id,)).fetchone()
            if row is None:
                raise KeyError(case_id)
            comments = [dict(r) for r in db.execute("SELECT * FROM case_comments WHERE case_id=? ORDER BY created_at", (case_id,))]
            member_total = db.execute("SELECT COUNT(*) FROM case_members WHERE case_id=?", (case_id,)).fetchone()[0]
            members = [dict(r) for r in db.execute("SELECT m.*,a.source_system,json_remove(a.normalized,'$.raw') normalized FROM case_members m JOIN alerts a USING(alert_id) WHERE m.case_id=? ORDER BY m.attached_at ASC,m.alert_id ASC LIMIT ? OFFSET ?", (case_id, member_limit, member_offset))]
        case = dict(row); case["tags"] = json.loads(case["tags"])
        case["comments"] = self.safe(comments)
        case["members"] = [m | {"normalized": json.loads(m["normalized"])} for m in members]
        case["member_pagination"] = {"total": member_total, "limit": member_limit, "offset": member_offset,
                                     "has_more": member_offset+len(members)<member_total}
        case["runs"] = self.list_runs(case_id=case_id, limit=200)["items"]
        case["pipeline"] = self.pipeline.status(case_id)
        case["investigations"] = self.pipeline.list_investigations(case_id)
        case["sla_breached"] = case["status"] not in {"closed", "resolved"} and case["sla_due_at"] < utcnow()
        return case

    def update_case(self, case_id, payload, actor):
        if not actor.can("case_write"):
            raise AccessDenied("Case management permission required")
        if not payload or not set(payload) <= {"status", "owner", "priority", "tags", "disposition", "resolution_note"}:
            raise ValueError("Unsupported case changes")
        changes = dict(payload)
        if "status" in changes and changes["status"] not in CASE_STATES:
            raise ValueError("Invalid case status")
        if "priority" in changes and changes["priority"] not in SLA_MINUTES:
            raise ValueError("Invalid priority")
        if "disposition" in changes and changes["disposition"] not in VERDICTS:
            raise ValueError("Invalid case disposition")
        if "tags" in changes:
            tags = changes["tags"]
            if not isinstance(tags, list) or len(tags) > 20 or any(not isinstance(t, str) or not 1 <= len(t) <= 50 for t in tags):
                raise ValueError("Invalid tags")
            changes["tags"] = encode(sorted(set(tags)))
        if "owner" in changes and changes["owner"]:
            identity = self.access.principal(changes["owner"])
            if not identity or not identity.can("case_write"):
                raise ValueError("Owner must be an active analyst, responder or administrator")
        if "resolution_note" in changes and (not isinstance(changes["resolution_note"], str) or len(changes["resolution_note"]) > 8000):
            raise ValueError("Invalid resolution note")
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM soc_cases WHERE case_id=?", (case_id,)).fetchone()
            if row is None:
                raise KeyError(case_id)
            state = changes.get("status", row["status"])
            if state != row["status"] and state not in TRANSITIONS[row["status"]]:
                raise ValueError("Invalid case transition: " + row["status"] + " -> " + state)
            if state in {"resolved", "closed"}:
                disposition = changes.get("disposition", row["disposition"])
                note = changes.get("resolution_note", row["resolution_note"])
                reviewed = db.execute("SELECT 1 FROM runs r JOIN case_members m USING(alert_id) WHERE m.case_id=? AND r.review_status='completed' LIMIT 1", (case_id,)).fetchone()
                active = db.execute("SELECT 1 FROM runs r JOIN case_members m USING(alert_id) WHERE m.case_id=? AND r.analysis_status IN ('queued','running') LIMIT 1", (case_id,)).fetchone()
                unreviewed = db.execute("SELECT 1 FROM runs r JOIN case_members m USING(alert_id) WHERE m.case_id=? AND r.scope='alert' AND r.revision=(SELECT MAX(r2.revision) FROM runs r2 WHERE r2.alert_id=r.alert_id AND r2.scope='alert') AND r.review_status!='completed' LIMIT 1", (case_id,)).fetchone()
                if disposition not in VERDICTS or not isinstance(note, str) or len(note.strip()) < 10 or not reviewed or active or unreviewed:
                    raise ValueError("Resolution requires an analyst review, disposition, meaningful note and no active analyses")
            changes["updated_at"] = utcnow()
            db.execute("UPDATE soc_cases SET " + ",".join(key + "=?" for key in changes) + " WHERE case_id=?", (*changes.values(), case_id))
            self._audit_db(db, actor, "case.updated", "case", case_id, {"changes": changes})
            if state in {"resolved", "closed"} and state != row["status"]:
                last = db.execute("SELECT r.run_id FROM runs r JOIN case_members m USING(alert_id) WHERE m.case_id=? ORDER BY r.created_at DESC LIMIT 1", (case_id,)).fetchone()
                if last:
                    previous = db.execute("SELECT step_id FROM events WHERE run_id=? AND step_id IS NOT NULL ORDER BY event_id DESC LIMIT 1", (last[0],)).fetchone()
                    self._phase(db, last[0], "case_close", "case." + state, "completed", {"case_id": case_id, "disposition": changes.get("disposition", row["disposition"]), "actor": actor.subject}, previous[0] if previous else None)
        return self.get_case(case_id)

    def comment(self, case_id, text, actor):
        if not actor.can("case_write") or not isinstance(text, str) or not 1 <= len(text.strip()) <= 8000:
            raise ValueError("A case comment requires permission and 1..8000 characters")
        self.get_case(case_id)
        with self.store._connect() as db:
            comment_id = str(uuid.uuid4())
            db.execute("INSERT INTO case_comments VALUES(?,?,?,?,?,?)", (comment_id, case_id, actor.subject, actor.display_name, self.safe(text.strip()), utcnow()))
            self._audit_db(db, actor, "case.comment", "case", case_id, {"comment_id": comment_id})
        return {"comment_id": comment_id, "case_id": case_id}

    def review(self, run_id, payload, actor):
        if not actor.can("review"):
            raise AccessDenied("Analyst permission required")
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            record = self.store.review_run(run_id, {"analyst": actor.display_name, "analyst_verdict": payload["verdict"], "notes": payload.get("note", "")}, db=db)
            previous = db.execute("SELECT step_id FROM events WHERE run_id=? AND step_id IS NOT NULL ORDER BY event_id DESC LIMIT 1", (run_id,)).fetchone()
            self._phase(db, run_id, "review", "review.authenticated", "completed", {"actor": actor.subject, "verdict": payload["verdict"], "case_id": record["case_id"]}, previous[0] if previous else None)
            self._audit_db(db, actor, "analysis.reviewed", "run", run_id, {"analyst_verdict": payload["verdict"], "ai_verdict": record["ai_verdict"]})
        return self.safe(record)
