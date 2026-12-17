from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from socai.assistant import planner as rag_query
from socai.assistant.text import folded, report_content_question
from socai.triage.evidence import command_fields, event_timestamp


class StoredAnswers:
    def _stored_aggregate(self, payload, filters):
        """Exact counts over the store, never counts inferred from FTS chunks."""
        question = folded(payload.message)
        if filters or not re.search(r"\b(bao nhieu|how many|counts?|dem chinh xac|number of)\b", question):
            return None
        probe = rag_query.plan_question(payload.message, {})
        if probe and (probe.conditions(payload.response_language) or probe.intent not in {"count", "list"}):
            return None     # "how many false positives / unassigned cases / about PowerShell" needs the filtered planner, not a raw total
        # A raw whole-store count must not masquerade as a filtered workload.
        # Relative dates supported by the router already appear in filters;
        # unsupported qualifiers stay on the scoped QA path instead.
        if re.search(r"\b(dang mo|da dong|qua han|chua phan cong|cua toi|dang cho|da duyet|chua duyet|pending|queued|running|completed|failed|open|closed|overdue|unassigned|assigned|reviewed|malicious|benign|inconclusive|p[1-4]|hom nay|hom qua|tuan|thang|today|yesterday|last|since|until)\b", question):
            return None
        requested = [name for name, pattern in (("alerts", r"\balerts?\b"), ("cases", r"\bcases?\b"),
                     ("runs", r"\bruns?\b"), ("reviews", r"\breviews?\b")) if re.search(pattern, question)]
        if not requested:
            return None
        tables = {"alerts": "alerts", "cases": "soc_cases", "runs": "runs", "reviews": "reviews"}
        list_hosts = bool(re.search(r"\b(liet ke|danh sach|list|which|name)\b", question) and re.search(r"\bhosts?\b", question))
        hosts, host_coverage = [], None
        with self.store._connect() as db:
            db.execute("BEGIN")
            counts = {name: db.execute("SELECT COUNT(*) FROM " + tables[name]).fetchone()[0] for name in requested}
            if list_hosts:
                source = " FROM alerts a,json_each(json_extract(a.normalized,'$.entities.hosts')) h WHERE h.type='text' AND trim(h.value)<>''"
                total_hosts = db.execute("SELECT COUNT(DISTINCT lower(h.value))" + source).fetchone()[0]
                rows = db.execute("SELECT MIN(h.value) AS hostname" + source + " GROUP BY lower(h.value) ORDER BY lower(h.value) LIMIT 100").fetchall()
                for row in rows:
                    if sum(len(host) + 2 for host in hosts) + len(row["hostname"]) > 4000:
                        break
                    hosts.append(row["hostname"])
                counts["hosts"] = total_hosts
                host_coverage = {"total_hosts": total_hosts, "listed_hosts": len(hosts), "omitted_hosts": total_hosts - len(hosts),
                    "truncated": len(hosts) < total_hosts, "scope": "distinct case-insensitive normalized.entities.hosts across all stored alerts"}
        labels = {"alerts": "alert nguồn", "cases": "case", "runs": "phiên chạy (gồm các revision)", "reviews": "bản ghi review analyst", "hosts": "host phân biệt"}
        english = payload.response_language == "en"
        details = ", ".join(f"{value} {name if english else labels[name]}" for name, value in counts.items())
        answer = ("The authoritative SQLite store currently contains " if english else "Database SQLite hiện có ") + details + ". [S1]"
        answer += (" These are stored records across all history, not retrieved chunks, unique model calls or inferred events." if english
                   else " Đây là số bản ghi trong toàn bộ lịch sử, không phải số chunk truy xuất hoặc số lượt gọi model.")
        if list_hosts:
            answer += ("\n\nRecorded hosts: " if english else "\n\nHost đã ghi nhận: ") + (", ".join(hosts) or ("None stored" if english else "Chưa có host được lưu")) + ". [S1]"
            if host_coverage["truncated"]:
                answer += (f" Showing {len(hosts)}/{host_coverage['total_hosts']} hosts; {host_coverage['omitted_hosts']} omitted by the display limit. [S1]" if english
                           else f" Đang liệt kê {len(hosts)}/{host_coverage['total_hosts']} host; {host_coverage['omitted_hosts']} host ngoài giới hạn hiển thị. [S1]")
        excerpt = "\n".join((name if english else labels[name]) + ": " + str(value) for name, value in counts.items())
        if list_hosts:
            excerpt += "\n" + ("Recorded hosts: " if english else "Host đã ghi nhận: ") + ", ".join(hosts)
        citation = {"id": "S1", "kind": "store_aggregate", "title": "SQLite authoritative record counts", "case_id": None,
                    "run_id": None, "evidence_id": None, "comment_id": None, "run_scope": "store", "workload": None,
                    "snapshot_id": None, "review_status": "reference", "source_role": "authoritative_store_aggregate",
                    "excerpt": excerpt, "excerpt_truncated": False, "facts_are_reported_not_verified": False,
                    "facts": [{"key": name, "label": name if english else labels[name], "value": str(value)} for name, value in counts.items()],
                    "source_time": datetime.now(timezone.utc).isoformat(), "count_scope": "all authoritative store records, one read snapshot"}
        if host_coverage is not None:
            citation["host_coverage"] = host_coverage
            citation["excerpt_truncated"] = host_coverage["truncated"]
            citation["facts"].append({"key": "host_names", "label": "Recorded hosts" if english else "Host đã ghi nhận", "value": ", ".join(hosts)})
        return answer, [citation], counts

    def _stored_lookup(self, payload, filters, available):
        """Read exactly stored values when the question requests an exact record."""
        english = payload.response_language == "en"
        question = folded(payload.message)
        critique = re.search(r"\b(why|vi sao|tai sao|evaluate|critique|phan tich|so sanh|compare|danh gia lai|hop ly|correct|accurate|co dung)\b", question)
        if report_content_question(payload.message) and not critique:
            reports = [item for item in available if item["kind"] == "ai_report"]
            if len(reports) != 1 or not filters:
                return None
            source = reports[0]
            record = self.store.get_run(source["run_id"])
            result = (record or {}).get("result") or {}
            assessment = result.get("assessment") or result
            summary = assessment.get("summary")
            recommendations = assessment.get("recommendations") or []
            if not summary and not recommendations:
                return None
            if isinstance(recommendations, str):
                recommendations = [recommendations]
            marker = "[" + source["id"] + "]"
            label = "Saved AI assessment (reported AI content, not confirmed source facts)" if english else "Nhận định AI đã lưu (nội dung AI từng trả lời, chưa phải dữ kiện được xác nhận)"
            answer = label + ":\n" + str(summary or ("No summary stored." if english else "Chưa có summary được lưu."))[:6000] + " " + marker
            if recommendations:
                answer += ("\n\nStored recommendations:" if english else "\n\nKhuyến nghị đã lưu:")
                answer += "\n" + "\n".join("- " + str(item)[:1600] + " " + marker for item in recommendations[:16])
            else:
                answer += ("\n\nNo recommendations were saved in this report. " if english else "\n\nBáo cáo này không lưu khuyến nghị. ") + marker
            status = "Analyst review: " if english else "Trạng thái analyst review: "
            answer += "\n\n" + status + str(record.get("review_status", "pending")) + ". " + marker
            if len(str(summary or "")) > 6000 or len(recommendations) > 16 or any(len(str(item)) > 1600 for item in recommendations[:16]):
                answer += "\n" + ("Long saved content was shortened; open the original report for the full text." if english else "Nội dung dài đã rút gọn; mở báo cáo nguồn để đọc đầy đủ.")
            return answer, reports, "stored_report_lookup"
        # "đã được duyệt bảo trì" in a note/command is a claim inside the data, not a question about the analyst review.
        review_question = (re.search(r"\b(analyst|review|duyet)\b", question) and re.search(r"\b(da|chua|approved|reviewed|recorded|pending)\b", question)
                           and not re.search(r"\b(ghi chu|note|bao tri|maintenance|change|thay doi|trong lenh|command|lenh)\b", question))
        states = [item for item in available if item["kind"] == "case_state"]
        if review_question and len(states) == 1 and filters:
            source = states[0]
            record = self.store.get_run(source["run_id"])
            with self.store._connect() as db:
                row = db.execute("SELECT body FROM reviews WHERE run_id=? ORDER BY created_at DESC LIMIT 1", (source["run_id"],)).fetchone()
            marker = "[" + source["id"] + "]"
            if not row:
                answer = ("No analyst review is recorded for this run. The saved AI suggestion is not an analyst decision. " if english
                          else "Phiên này chưa có review analyst được lưu. Nhận định AI không phải kết luận analyst. ") + marker
                return answer, [source], "stored_review_lookup"
            review = json.loads(row["body"])
            reviewed = next((item for item in available if item["kind"] == "analyst_review" and item["run_id"] == source["run_id"]), source)
            marker = "[" + reviewed["id"] + "]"
            answer = ("Stored analyst verdict: " if english else "Kết luận analyst đã lưu: ") + str(review.get("analyst_verdict") or record.get("analyst_verdict") or "unknown") + ". " + marker
            if review.get("notes"):
                answer += ("\nBasis: " if english else "\nCăn cứ: ") + str(review["notes"])[:6000] + " " + marker
            return answer, [reviewed], "stored_review_lookup"
        factual = re.search(r"\b(ghi nhan|chi neu du kien|nao|which|recorded|stored|what command|what host|what user)\b", question)
        explanatory = re.search(r"\b(vi sao|tai sao|why|explain|giai thich|phan tich|analyze|danh gia|benign|malicious|khuyen nghi|recommend|should|next|nen|phe duyet|approved|authorization|an toan|safe|dang ngo)\b", question)
        sources = [item for item in available if item["kind"] == "source_alert"]
        if not factual or explanatory or len(sources) != 1 or not filters:
            return None
        wanted = [name for name, pattern in (("command", r"\b(command|commandline|lenh)\b"), ("host", r"\b(host|hostname)\b"),
                  ("user", r"\b(user|account|tai khoan)\b"), ("ips", r"\b(ip|ips)\b"), ("event_time", r"\b(timestamp|thoi gian)\b")) if re.search(pattern, question)]
        if not wanted:
            return None
        source = sources[0]
        normalized = (self.store.get_run(source["run_id"]) or {}).get("normalized") or {}
        entities = normalized.get("entities") or {}
        values = {"host": entities.get("hosts") or [], "user": entities.get("users") or [], "ips": entities.get("ips") or [],
                  "event_time": event_timestamp(normalized)[0], "command": list(command_fields(normalized).values())}
        labels = {"command": "Command được log ghi nhận", "host": "Host", "user": "User", "ips": "IP", "event_time": "Thời gian sự kiện"}
        marker = "[" + source["id"] + "]"
        lines = []
        for name in wanted:
            value = values[name]
            if isinstance(value, list):
                value = "; ".join(str(item) for item in value)
            value = str(value)[:6000] if value else ("Not supplied in the source" if english else "Chưa có trong nguồn")
            lines.append((name if english else labels[name]) + ": " + value + " " + marker)
        return "\n".join(lines), [source], "stored_field_lookup"

    def _stored_overview(self, payload, filters, available):
        """A narrow stored-data overview, never a replacement for investigation.

        Repeating an image-only inconclusive finding does not need another model
        call. A specific question, additional telemetry or an analyst verdict
        always uses the regular cited QA path.
        """
        question = re.sub(r"[.!?,:;]+", "", folded(payload.message)).strip()
        generic = re.fullmatch(r"(?:please )?(?:phan tich|tom tat|analyze|analyse|summarize|review) (?:case|alert|cum case|this case|this alert)(?: nay)?(?: giup toi)?", question)
        if not generic or not (filters.get("case_id") or filters.get("run_id")):
            return None
        state = next((item for item in available if item["kind"] == "case_state"), None)
        if not state:
            return None
        with self.store._connect() as db:
            row = db.execute("SELECT r.*,a.normalized FROM runs r JOIN alerts a USING(alert_id) WHERE r.run_id=?", (state["run_id"],)).fetchone()
            if not row or row["ai_verdict"] != "inconclusive" or row["analysis_status"] != "needs_context" or row["analyst_verdict"]:
                return None
            if row["scope"] == "case":
                captured = db.execute("SELECT body FROM case_snapshots WHERE snapshot_id=?", (row["snapshot_id"],)).fetchone()
                snapshot = json.loads(captured["body"]) if captured else {}
                alerts = [member.get("normalized", {}) for member in snapshot.get("alerts", [])]
            else:
                alerts = [json.loads(row["normalized"])]
            if not alerts or any(event_timestamp(source)[0] or (source.get("entities") or {}).get("users") or command_fields(source) for source in alerts):
                return None
        sources = [item for item in available if item["kind"] in {"source_alert", "case_state"} and item["run_id"] == state["run_id"]]
        markers = "".join("[" + item["id"] + "]" for item in sources)
        hosts = sorted({str(host) for source in alerts for host in (source.get("entities") or {}).get("hosts", [])})
        host = ", ".join(hosts) if hosts else ("not supplied" if payload.response_language == "en" else "chưa được cung cấp")
        if payload.response_language == "en":
            answer = f"Stored overview: the selected evidence names host {host}, but supplies no event timestamp, command line or user. A process name alone cannot establish what ran, its intent or whether execution succeeded. {markers}\n\nThe accepted AI assessment is inconclusive; no analyst verdict has been recorded. Obtain the original event with timestamp, user, full command line and parent process, then compare related telemetry. This is a summary of stored facts; no new AI analysis or investigation was started. {markers}"
        else:
            answer = f"Tóm tắt dữ liệu đã lưu: nguồn đang chọn ghi nhận host {host}, nhưng chưa cung cấp thời gian sự kiện, command line hoặc tài khoản. Chỉ tên tiến trình chưa cho biết lệnh nào đã chạy, ý đồ hay kết quả thực thi. {markers}\n\nNhận định AI được lưu là chưa đủ bằng chứng; chưa có kết luận analyst. Cần bổ sung log gốc với timestamp, tài khoản, command line đầy đủ và tiến trình cha, rồi đối chiếu các sự kiện liên quan. Đây là tóm tắt dữ liệu đã lưu; chưa khởi chạy phân tích AI hoặc điều tra mới. {markers}"
        return answer, sources


    def _evidence_digest(self, available, language):
        """Cited stored facts for each retrieved alert/case run; used when generation fails citation validation."""
        english = language == "en"
        lines, used, seen = [], [], set()
        for item in available:
            if item.get("kind") not in {"source_alert", "case_state"} or not item.get("run_id") or item["run_id"] in seen:
                continue
            seen.add(item["run_id"])
            record = self.store.get_run(item["run_id"]) or {}
            normalized = record.get("normalized") or {}
            hosts = ", ".join((normalized.get("entities") or {}).get("hosts") or []) or ("unknown host" if english else "không rõ host")
            assessment = (record.get("result") or {}).get("assessment") or {}
            summary = rag_query._first_sentence(assessment.get("summary"), 260)
            line = f"- {normalized.get('title') or item.get('title') or 'Alert'} — {hosts} — {event_timestamp(normalized)[0] or record.get('created_at', '')}"
            line += (f" · AI: {record.get('ai_verdict') or 'none'}" + (f", analyst: {record['analyst_verdict']}" if record.get("analyst_verdict") else ", not reviewed")
                     if english else f" · AI: {record.get('ai_verdict') or 'chưa có'}" + (f", analyst: {record['analyst_verdict']}" if record.get("analyst_verdict") else ", chưa review"))
            if summary:
                line += (" — AI assessment (unverified): " if english else " — nhận định AI (chưa xác nhận): ") + summary
            lines.append(line + " [" + item["id"] + "]")
            used.append(item)
            if len(lines) >= 6:
                break
        if not lines:
            return None
        head = "Matching records:" if english else "Các bản ghi khớp câu hỏi:"
        tail = ("Name a host, case or time range for a fuller answer." if english
                else "Nêu host, case hoặc khoảng thời gian để có câu trả lời đầy đủ hơn.")
        return head + "\n" + "\n".join(lines) + "\n" + tail, used
