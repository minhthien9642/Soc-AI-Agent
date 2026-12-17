from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener

from socai.inference.client import NoRedirect
from socai.storage.store import encode, utcnow


DELIVERY_LABELS = {"pending": "Chờ gửi", "sending": "Đang gửi", "sent": "Đã gửi",
    "not_configured": "Chưa cấu hình thông báo", "deadletter": "Gửi thất bại",
    "unknown": "Chưa xác định kết quả gửi", "superseded": "Đã có báo cáo mới",
    "suppressed": "Không cần thông báo", "historical": "Báo cáo lịch sử", "playbook": "Chờ n8n playbook gửi",
    "expired": "Quá hạn, không gửi muộn"}
VERDICT_TEXT = {"malicious": "Có dấu hiệu độc hại", "inconclusive": "Cần xác minh", "benign": "Hoạt động hợp lệ"}
OUTCOME_TEXT = {"attempted": "Hành vi tấn công đã được thực hiện (chưa rõ thành công)", "blocked": "Hành vi được ghi nhận nhưng đã bị chặn",
                "unknown": "Chưa xác định được kết quả", "not_applicable": "Không áp dụng"}
LEVEL_TEXT = {"high": "Cao", "medium": "Trung bình", "low": "Thấp", "unknown": "Chưa rõ"}
LEVEL_ICON = {"high": "🔴", "medium": "🟠", "low": "🟢", "unknown": "⚪"}


def assess_impact(verdict, priority, outcome, entities, enrichment):
    """Deterministic impact block from stored facts; it ranks attention, it never confirms compromise."""
    hosts, users = list(entities.get("hosts", []))[:10], list(entities.get("users", []))[:10]
    reputation = {}
    for item in (enrichment or {}).get("results", []):
        if item.get("indicator") and not item.get("error_code"):
            reputation.setdefault(item["indicator"], []).append({key: item.get(key) for key in ("provider", "level", "detail")})
    iocs = [{"indicator": value, "type": kind, "reputation": reputation.get(value, [])}
            for kind, values in (("ip", entities.get("ips", [])), ("hash", entities.get("hashes", [])), ("domain", entities.get("domains", [])))
            for value in values[:10]]
    known_bad = any(rep["level"] == "high" for rows in reputation.values() for rep in rows)
    urgent = priority in {"p1", "p2"}
    if verdict == "malicious":
        level = "medium" if outcome == "blocked" and not urgent else "high" if urgent or known_bad or outcome == "attempted" else "medium"
    elif verdict == "inconclusive":
        level = "medium" if urgent or known_bad else "low"
    else:
        level = "low"
    parts = []
    scope = [f"{len(hosts)} máy ({', '.join(hosts[:3])})" if hosts else "", f"{len(users)} tài khoản ({', '.join(users[:3])})" if users else ""]
    parts.append("Đối tượng liên quan: " + " và ".join(item for item in scope if item) + "." if any(scope) else "Alert không nêu rõ máy hoặc tài khoản bị ảnh hưởng.")
    parts.append(OUTCOME_TEXT.get(outcome, outcome) + ".")
    for value, rows in list(reputation.items())[:3]:
        parts.append(f"IOC {value}: " + "; ".join(f"{row['provider']} {row['detail']} ({LEVEL_TEXT[row['level']]})" for row in rows) + ".")
    if known_bad:
        parts.append("Có IOC bị nguồn TI đánh giá rủi ro cao — danh tiếng không tự chứng minh máy đã bị xâm nhập.")
    parts.append("Phạm vi thực tế cần analyst xác minh; AI không xác nhận đã xâm nhập.")
    return {"level": level, "level_label": LEVEL_TEXT[level], "hosts": hosts, "users": users, "iocs": iocs,
            "outcome": outcome, "known_bad_ioc": known_bad, "statement": " ".join(parts)}


def telegram_text(report, dashboard_url=""):
    """Telegram HTML message: every dynamic value is truncated first, then escaped."""
    from html import escape
    detail = report.get("impact_detail") or {}
    level = detail.get("level", "unknown")
    kind = "Cảnh báo sơ bộ (1 alert)" if report.get("kind") == "early_warning" else "Điều tra case"
    lines = [f"{LEVEL_ICON[level]} <b>SOC ALERT · {escape(report['priority'].upper())} · {escape(VERDICT_TEXT[report['verdict']])}</b>",
             f"<b>{escape(report['title'][:250])}</b>",
             f"{escape(kind)} · Ảnh hưởng: <b>{escape(LEVEL_TEXT[level])}</b>",
             f"Case <code>{escape(report['case_id'])}</code>", "",
             "<b>Nhận định</b>", escape(report.get("summary", "")[:1500]), "", "<b>Ảnh hưởng</b>"]
    if detail.get("hosts"):
        lines.append("• Máy: " + escape(", ".join(detail["hosts"][:5])[:300]))
    if detail.get("users"):
        lines.append("• Tài khoản: " + escape(", ".join(detail["users"][:5])[:300]))
    lines.append("• Kết quả: " + escape(OUTCOME_TEXT.get(report.get("outcome"), str(report.get("outcome")))))
    intel = [item for item in (report.get("enrichment") or {}).get("results", []) if item.get("indicator")]
    if intel:
        lines += ["", "<b>Threat intel</b>"]
        for item in intel[:4]:
            value = item["detail"] if not item.get("error_code") else "không lấy được kết quả (" + item["error_code"] + ")"
            lines.append(f"• <code>{escape(item['indicator'][:80])}</code> · {escape(item.get('provider') or '')}: {escape(str(value)[:120])}")
    if report.get("recommendations"):
        lines += ["", "<b>Việc cần làm</b>"] + ["• " + escape(str(item)[:200]) for item in report["recommendations"][:3]]
    lines += ["", "<i>Nhận định của AI, chờ analyst xác minh.</i>"]
    if dashboard_url:
        lines.append(f'<a href="{escape(dashboard_url, quote=True)}/#reports?reportId={escape(report["report_id"], quote=True)}">Mở báo cáo trên dashboard</a>')
    text = "\n".join(lines)
    # Limit is 4096 characters after entity parsing; markup only shrinks, so this bound is safe.
    if len(text) > 4000:
        text = text[:3990].rsplit("\n", 1)[0] + "\n…"
    return text


class CaseReports:
    def __init__(self, store, settings, operations):
        self.store, self.settings, self.operations = store, settings, operations
        self.stop = threading.Event()
        self.thread = None
        with store._connect() as db:
            db.executescript("""
              CREATE TABLE IF NOT EXISTS case_reports(
                report_id TEXT PRIMARY KEY,run_id TEXT NOT NULL UNIQUE REFERENCES runs(run_id),
                case_id TEXT NOT NULL,title TEXT NOT NULL,priority TEXT NOT NULL,verdict TEXT NOT NULL,
                kind TEXT NOT NULL,fingerprint TEXT NOT NULL,body TEXT NOT NULL,created_at TEXT NOT NULL);
              CREATE INDEX IF NOT EXISTS reports_case ON case_reports(case_id,created_at);
              CREATE TABLE IF NOT EXISTS report_delivery(
                report_id TEXT PRIMARY KEY REFERENCES case_reports(report_id),state TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,next_at REAL NOT NULL DEFAULT 0,
                lease_until REAL,token TEXT,last_error TEXT,message_id TEXT,sent_at TEXT,updated_at TEXT NOT NULL);
            """)
        store.case_reports = self
        # Bounded migration makes existing case reports visible without notifying old incidents.
        with store._connect() as db:
            for row in db.execute("SELECT run_id,result FROM runs WHERE scope='case' AND result IS NOT NULL ORDER BY created_at DESC LIMIT 200").fetchall():
                self.publish(db, row["run_id"], json.loads(row["result"]), historical=True)

    def configured(self):
        s = self.settings
        return bool(s.telegram_enabled and s.notify_webhook_url and s.notify_webhook_key)

    def publish(self, db, run_id, result, *, historical=False):
        assessment = result.get("assessment")
        if result.get("analysis_status") not in {"completed", "needs_context"} or not isinstance(assessment, dict):
            return
        row = self.store._fetch(db, run_id)
        if not row:
            return
        # The AI-adjusted priority (validated, bounded by policy) decides urgency; the rule level is only the starting point.
        verdict, priority = assessment.get("verdict"), (result.get("ai_priority") or {}).get("priority") or row["priority"]
        if verdict not in {"benign", "malicious", "inconclusive"}:
            return
        case = db.execute("SELECT * FROM soc_cases WHERE case_id=?", (row["case_id"],)).fetchone()
        if not case:
            return
        full_case = row.get("scope") == "case"
        dangerous = verdict == "malicious" or priority in {"p1", "p2"} and verdict != "benign"
        if not full_case and (not dangerous or result.get("triage_disposition") == "coalesced_repeat"):
            return
        report_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "soc-case-report:"+run_id))
        evidence = [json.loads(item[0]) for item in db.execute("SELECT observation FROM evidence WHERE run_id=? ORDER BY created_at", (run_id,))]
        normalized = row["normalized"]
        intel = [item for item in evidence if item.get("tool") == "lookup_indicator"]
        enrichment = result.get("enrichment")
        if not isinstance(enrichment, dict):
            from socai.triage.intel import enrichment_summary
            enrichment = enrichment_summary(normalized, self.settings, evidence)
        impact = assess_impact(verdict, priority, assessment.get("attack_outcome", "unknown"), normalized.get("entities", {}), enrichment)
        facts = [{"evidence_id": item.get("evidence_id"), "tool": item.get("tool"),
                  "source": item.get("source_system"), "quality": item.get("data_quality"),
                  "error": item.get("error_code"), "event_time": item.get("event_time")} for item in evidence]
        body = self.operations.safe({"report_id": report_id, "case_id": row["case_id"], "run_id": run_id,
            "title": case["title"], "priority": priority, "verdict": verdict,
            "kind": "case_investigation" if full_case else "early_warning",
            "summary": assessment.get("summary", ""), "outcome": assessment.get("attack_outcome", "unknown"),
            "impact": impact["statement"], "impact_detail": impact, "enrichment": enrichment,
            "entities": normalized.get("entities", {}), "recommendations": assessment.get("recommendations", []),
            "evidence_refs": assessment.get("evidence_refs", []), "evidence": facts, "intelligence": intel,
            "missing_context": result.get("missing_context", []), "limitations": result.get("limitations", []),
            "case_version": result.get("case_version"), "coverage": result.get("snapshot_coverage", {}),
            "generated_at": result.get("generated_at") or utcnow(), "review_required": True,
            "scope_notice": "Phân tích snapshot case" if full_case else "Cảnh báo sơ bộ từ một alert; chưa phải kết luận toàn case"})
        fingerprint = hashlib.sha256(encode({key: body[key] for key in ("case_id", "verdict", "priority", "outcome", "summary", "entities")}).encode()).hexdigest()
        inserted = db.execute("INSERT OR IGNORE INTO case_reports VALUES(?,?,?,?,?,?,?,?,?,?)",
            (report_id, run_id, row["case_id"], body["title"], priority, verdict, body["kind"], fingerprint, encode(body), body["generated_at"])).rowcount
        if not inserted:
            return
        same = db.execute("SELECT 1 FROM case_reports r JOIN report_delivery d USING(report_id) WHERE r.case_id=? AND r.fingerprint=? AND d.state IN ('sent','pending','sending') AND r.report_id<>?", (row["case_id"], fingerprint, report_id)).fetchone()
        # A single-alert early warning is sent by the n8n alert playbook once it has the verdict ("playbook");
        # case investigation reports are delivered here, through the n8n notify webhook.
        state = ("historical" if historical else "suppressed" if not dangerous or same or case["status"] in {"closed", "resolved"}
                 else ("pending" if full_case else "playbook") if self.configured() else "not_configured")
        if state in {"pending", "playbook", "not_configured"}:
            db.execute("UPDATE report_delivery SET state='superseded',updated_at=? WHERE report_id IN (SELECT report_id FROM case_reports WHERE case_id=?) AND state IN ('pending','playbook','not_configured')", (utcnow(), row["case_id"]))
        db.execute("INSERT INTO report_delivery(report_id,state,updated_at) VALUES(?,?,?)", (report_id, state, utcnow()))

    def playbook_notification(self, run_id):
        """Whether the n8n playbook should notify for this run, with the message text (dedup and cooldown applied)."""
        with self.store._connect() as db:
            row = db.execute("SELECT r.report_id,r.case_id,r.priority,r.verdict,d.state FROM case_reports r JOIN report_delivery d USING(report_id) WHERE r.run_id=?", (run_id,)).fetchone()
            if not row:
                return {"notify": False, "reason": "no_notification_needed", "text": None, "report_id": None}
            if row["state"] != "playbook":
                return {"notify": False, "reason": "delivery_" + row["state"], "text": None, "report_id": row["report_id"]}
            previous = db.execute("SELECT r.priority,r.verdict,d.sent_at FROM case_reports r JOIN report_delivery d USING(report_id) WHERE r.case_id=? AND d.state='sent' ORDER BY d.sent_at DESC LIMIT 1", (row["case_id"],)).fetchone()
            if previous:
                from datetime import datetime
                sent = datetime.fromisoformat(previous["sent_at"].replace("Z", "+00:00")).timestamp()
                escalation = row["priority"] < previous["priority"] or row["verdict"] == "malicious" and previous["verdict"] != "malicious"
                if not escalation and time.time() < sent + self.settings.telegram_cooldown:
                    db.execute("UPDATE report_delivery SET state='suppressed',last_error='cooldown',updated_at=? WHERE report_id=?", (utcnow(), row["report_id"]))
                    return {"notify": False, "reason": "cooldown", "text": None, "report_id": row["report_id"]}
        report = self.get(row["report_id"])
        return {"notify": True, "reason": "dangerous_assessment", "report_id": row["report_id"],
                "text": telegram_text(report, self.settings.dashboard_public_url)}

    def playbook_delivered(self, run_id, notified, message_id, error):
        with self.store._connect() as db:
            row = db.execute("SELECT r.report_id FROM case_reports r JOIN report_delivery d USING(report_id) WHERE r.run_id=? AND d.state='playbook'", (run_id,)).fetchone()
            if not row:
                return
            if notified and message_id:
                db.execute("UPDATE report_delivery SET state='sent',attempts=attempts+1,message_id=?,sent_at=?,last_error=NULL,updated_at=? WHERE report_id=?", (message_id, utcnow(), utcnow(), row["report_id"]))
            elif error:
                # The playbook could not send it; the runtime retries through the notify webhook.
                db.execute("UPDATE report_delivery SET state='pending',attempts=attempts+1,last_error=?,updated_at=? WHERE report_id=?", (error[:120], utcnow(), row["report_id"]))
            else:
                db.execute("UPDATE report_delivery SET state='suppressed',updated_at=? WHERE report_id=?", (utcnow(), row["report_id"]))

    def status(self):
        return {"configured": self.configured(), "enabled": self.settings.telegram_enabled, "transport": "n8n",
                "providers": ["virustotal", "abuseipdb"], "reference_sources_enabled": self.settings.reference_tools_enabled}

    def list(self, *, case_id=None, priority=None, q="", limit=50, offset=0):
        where, args = [], []
        if case_id:
            where.append("r.case_id=?"); args.append(case_id)
        if priority:
            where.append("r.priority=?"); args.append(priority)
        if q:
            where.append("(r.title LIKE ? OR r.case_id=?)"); args += ["%"+q+"%", q]
        clause = " WHERE "+" AND ".join(where) if where else ""
        with self.store._connect() as db:
            total = db.execute("SELECT COUNT(*) FROM case_reports r"+clause, args).fetchone()[0]
            rows = db.execute("SELECT r.report_id FROM case_reports r"+clause+" ORDER BY r.created_at DESC,r.report_id LIMIT ? OFFSET ?", (*args, limit, offset)).fetchall()
        return {"items": [self.get(row[0]) for row in rows], "total": total, "offset": offset, "limit": limit, "notifications": self.status()}

    def get(self, report_id):
        with self.store._connect() as db:
            row = db.execute("SELECT r.body,r.fingerprint,d.*,s.status AS case_status,s.disposition FROM case_reports r JOIN report_delivery d USING(report_id) JOIN soc_cases s USING(case_id) WHERE r.report_id=?", (report_id,)).fetchone()
            if not row:
                raise KeyError(report_id)
            body = json.loads(row["body"])
            run = self.store._fetch(db, body["run_id"])
            version = db.execute("SELECT content_version FROM case_pipeline_state WHERE case_id=?", (body["case_id"],)).fetchone()
        body["delivery"] = {key: row[key] for key in ("state", "attempts", "last_error", "message_id", "sent_at")}
        body["delivery"]["label"] = DELIVERY_LABELS.get(row["state"], row["state"])
        body["analyst_review"] = {"status": run["review_status"], "verdict": run["analyst_verdict"], "case_verdict": row["disposition"]}
        body["case_status"] = row["case_status"]
        body["stale"] = bool(body.get("case_version") and version and version[0] > body["case_version"])
        return body

    def retry(self, report_id, actor):
        with self.store._connect() as db:
            row = db.execute("SELECT state FROM report_delivery WHERE report_id=?", (report_id,)).fetchone()
            if not row:
                raise KeyError(report_id)
            if row[0] not in {"deadletter", "unknown", "not_configured"}:
                raise ValueError("Cannot retry this delivery state")
            if not self.configured():
                raise ValueError("Telegram is not configured")
            db.execute("UPDATE report_delivery SET state='pending',attempts=0,next_at=0,last_error=NULL,updated_at=? WHERE report_id=?", (utcnow(), report_id))
        self.operations.audit(actor, "report.delivery_retry", "report", report_id, {"previous_state": row[0], "duplicate_possible": row[0] == "unknown"})
        return self.get(report_id)

    def start(self):
        self.thread = threading.Thread(target=self._loop, name="soc-report-delivery", daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        if self.thread:
            self.thread.join(timeout=self.settings.telegram_timeout+2)

    def _loop(self):
        while not self.stop.is_set():
            try:
                worked = self.deliver_one()
            except Exception:
                worked = False  # Never log provider URLs containing bot credentials.
            self.stop.wait(0.25 if worked else 2)

    def deliver_one(self):
        if not self.configured():
            return False
        now, token = time.time(), uuid.uuid4().hex
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE report_delivery SET state='unknown',last_error='delivery_interrupted',updated_at=? WHERE state='sending' AND lease_until<?", (utcnow(), now))
            db.execute("UPDATE report_delivery SET state='pending' WHERE state='not_configured'")
            # An early warning the playbook never confirmed (n8n stopped mid-run) falls back to this delivery lane.
            from datetime import datetime, timezone
            for stale in db.execute("SELECT report_id,updated_at FROM report_delivery WHERE state='playbook'").fetchall():
                if datetime.fromisoformat(stale["updated_at"].replace("Z", "+00:00")).timestamp() < now - self.settings.playbook_handoff_seconds:
                    db.execute("UPDATE report_delivery SET state='pending',updated_at=? WHERE report_id=?", (utcnow(), stale["report_id"]))
            # A notification that could not go out in time (Telegram off, n8n down) is stale: it is not sent later in a
            # burst. The report stays on the case; only its delivery expires.
            cutoff = datetime.fromtimestamp(now - getattr(self.settings, "telegram_max_age", 1800), tz=timezone.utc).isoformat()
            db.execute("UPDATE report_delivery SET state='expired',last_error='older_than_notification_window',updated_at=? WHERE state='pending' "
                       "AND report_id IN (SELECT report_id FROM case_reports WHERE created_at<?)", (utcnow(), cutoff))
            # Closed cases and older report versions must not produce delayed notifications.
            db.execute("UPDATE report_delivery SET state='superseded' WHERE state='pending' AND report_id IN (SELECT r.report_id FROM case_reports r JOIN soc_cases s USING(case_id) WHERE s.status IN ('closed','resolved') OR EXISTS(SELECT 1 FROM case_reports n WHERE n.case_id=r.case_id AND n.created_at>r.created_at))")
            rows = db.execute("SELECT r.*,d.attempts FROM report_delivery d JOIN case_reports r USING(report_id) WHERE d.state='pending' AND d.next_at<=? ORDER BY r.created_at LIMIT 20", (now,)).fetchall()
            chosen = None
            for row in rows:
                previous = db.execute("SELECT r.priority,r.verdict,d.sent_at FROM case_reports r JOIN report_delivery d USING(report_id) WHERE r.case_id=? AND d.state='sent' ORDER BY d.sent_at DESC LIMIT 1", (row["case_id"],)).fetchone()
                if previous:
                    from datetime import datetime
                    sent = datetime.fromisoformat(previous["sent_at"].replace("Z", "+00:00")).timestamp()
                    escalation = row["priority"] < previous["priority"] or row["verdict"] == "malicious" and previous["verdict"] != "malicious"
                    if not escalation and now < sent+self.settings.telegram_cooldown:
                        db.execute("UPDATE report_delivery SET next_at=? WHERE report_id=?", (sent+self.settings.telegram_cooldown, row["report_id"]))
                        continue
                chosen = dict(row); break
            if not chosen:
                return False
            db.execute("UPDATE report_delivery SET state='sending',attempts=attempts+1,token=?,lease_until=?,updated_at=? WHERE report_id=?", (token, now+self.settings.telegram_timeout+30, utcnow(), chosen["report_id"]))
        body = self.get(chosen["report_id"])
        state, error, message_id, delay = self._send(body)
        if state == "pending" and chosen["attempts"]+1 >= self.settings.telegram_max_attempts:
            state = "deadletter"
        with self.store._connect() as db:
            db.execute("UPDATE report_delivery SET state=?,last_error=?,message_id=?,sent_at=?,next_at=?,lease_until=NULL,updated_at=? WHERE report_id=? AND token=? AND state='sending'", (state, error, message_id, utcnow() if state == "sent" else None, time.time()+delay, utcnow(), chosen["report_id"], token))
        return True

    def _send(self, report):
        return send_via_n8n(self.settings, telegram_text(report, self.settings.dashboard_public_url), report)


def send_via_n8n(settings, text, report=None):
    """Hand one message to the n8n notify workflow, which owns the Telegram credential.

    Returns (state, error, message_id, retry_delay). A lost response is "unknown": Telegram has no idempotency key.
    """
    payload = {"text": text[:4096], "kind": (report or {}).get("kind", "case_investigation"),
               "report_id": (report or {}).get("report_id")}
    request = Request(settings.notify_webhook_url, data=encode(payload).encode(),
                      headers={"Content-Type": "application/json", "X-SOC-Ingest-Key": settings.notify_webhook_key})
    try:
        with build_opener(NoRedirect()).open(request, timeout=settings.telegram_timeout + 5) as response:
            document = json.loads(response.read(65536))
        if document.get("ok") is True and str(document.get("message_id", "")).isdecimal():
            return "sent", None, str(document["message_id"]), 0
        if document.get("error") == "telegram_rate_limited":
            return "pending", "telegram_rate_limited", None, max(1, min(int(document.get("retry_after") or 60), 86400))
        return "deadletter", str(document.get("error") or "telegram_rejected")[:60], None, 0
    except HTTPError as exc:
        return ("unknown" if exc.code >= 500 else "deadletter"), "notify_http_" + str(exc.code), None, 0
    except (URLError, OSError, TimeoutError, ValueError, TypeError, KeyError):
        return "unknown", "notify_delivery_uncertain", None, 0
