from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone

from socai.assistant import planner as rag_query
from socai.assistant.schemas import AssistantRequest
from socai.assistant.text import folded, search_terms


class ConversationScope:
    def _mode(self, payload, filters=None):
        if payload.mode != "auto":
            return payload.mode
        message = rag_query.normalize_typos(re.sub(r"[?!,;]+|[.:](?=\s|$)", " ", folded(payload.message)))
        if filters or payload.filters.model_dump(exclude_none=True):
            return "history"
        historical = bool(re.search(r"\b(lich su|da xu ly|da xay ra|hom qua|tuan truoc|truoc day|gan day|recent|previous|past)\b", message))
        conceptual = bool(re.search(r"\b(la gi|what is|what are|giai thich khai niem|define|definition|khai niem|dinh nghia|how (to|does|do you) (detect|write|tune|configure)"
                                    r"|cach (phat hien|viet|cau hinh|tinh chinh)|khac (nhau|gi)|difference between)\b", message))
        if conceptual and not historical and not re.search(r"[0-9a-f]{8}-[0-9a-f-]{27,}", message):
            return "general"
        rule_question = (re.search(r"\b(rule|sigma|luat|quy tac|detection)\b", message)
                         and re.search(r"\b(hay|thuong|vi sao|tai sao|why|giai thich|explain|false positive|bao nham|fp|tune|tinh chinh)\b", message)
                         and not re.search(r"\b(case|alert|canh bao|su kien)\s+(nay|do|tren)\b|\bthis (case|alert)\b", message))
        if rule_question and not historical:
            return "general"
        # Questions about this environment ("anyone attacking us?", "any lateral movement?", "summary of the last 24 hours",
        # "where did IP x appear?") are answered from stored data, never from general knowledge that has no access to it.
        environment = (re.search(rag_query.IPV4, payload.message) or re.search(rag_query.HASH, payload.message)
                       or re.search(r"\b(minh|chung ta|cua toi|he thong|ca truc|hom nay|tuan nay|thang nay|hien tai|bay gio|dang|our|we|us|today|currently|right now|so far"
                                    r"|last \d+|\d+ (gio|tieng|phut|ngay|hours?|minutes?|days?)|xuat hien|nguy hiem nhat|dang lo|tinh hinh|tom tat|summary|overview|status|mitre|user|tai khoan|ip)\b", message)
                       or re.search(rag_query.EXISTENCE, message) or re.search(rag_query.ATTENTION, message) or re.search(rag_query.OVERVIEW, message)
                       or re.search(rag_query.SUPERLATIVE, message) or re.search(rag_query.AVERAGE, message)
                       or rag_query.topics_in(message)[0])
        if environment and not re.search(r"\b(viet|write|tao|create|soan|draft)\b.*\b(rule|query|sigma|kql|spl|script)\b", message):
            return "history"
        markers = r"\b(cases?|alerts?|runs?|hosts?|su kien|lich su|da xu ly|da xay ra|hom qua|tuan truoc|bao nhieu|how many|counts?|truoc day|may chu|canh bao)\b"
        prior = " ".join(turn.content for turn in payload.history[-4:] if turn.role == "user")
        followup = bool(re.search(r"\b(con|vay|no|chung|tai sao|vi sao|that|those|it|why)\b", message))
        return "history" if (re.search(markers, message) or historical or (followup and re.search(markers, folded(prior)))) else "general"

    @staticmethod
    def _source_aliases(payload, context):
        aliases=[]
        for turn in reversed(payload.history):
            if turn.role!="assistant":
                continue
            for source in turn.source_refs:
                for current in context:
                    same = (source.kind == current.get("kind") and
                        ((source.evidence_id and source.evidence_id == current.get("evidence_id")) or
                         (source.run_id and source.run_id == current.get("run_id") and not source.evidence_id) or
                         (not source.run_id and source.case_id and source.case_id == current.get("case_id"))))
                    if same:
                        aliases.append({"previous_id":source.id,"current_id":current["id"],
                            "meaning":"Pointer matched to a currently retrieved source; prior assistant content is not evidence"})
                        break
            break
        return aliases

    def _effective_filters(self, payload):
        filters = payload.filters.model_dump(exclude_none=True)
        # Explicit UUIDs are selectors, not assertions of truth. Resolve against
        # the store; an unknown selector stays restrictive and yields no sources.
        if not (filters.get("run_id") or filters.get("case_id")):
            referenced = set(re.findall(r"\bS[1-9][0-9]*\b", payload.message))
            prior = next((turn for turn in reversed(payload.history) if turn.role=="assistant"),None)
            if prior and referenced:
                matches=[ref for ref in prior.source_refs if ref.id in referenced]
                runs={ref.run_id for ref in matches if ref.run_id}
                if len(runs)==1:
                    run_id=next(iter(runs))
                    try:
                        run_id=str(uuid.UUID(run_id))
                    except (ValueError,TypeError):
                        run_id=None
                    if run_id and self.store.get_run(run_id):
                        filters["run_id"]=run_id
            # "the first one", "cái thứ hai", "alert số 3" point at a line of the previous listed answer (S1 = the query, S2.. = lines)
            ordinal = re.search(r"\b(?:cai|alert|canh bao|muc|dong|item|so|#)\s*(dau tien|thu nhat|thu hai|thu ba|thu tu|thu nam|[1-7])\b"
                                r"|\b(dau tien|first one|the first|second one|the second|third one|the third)\b", folded(payload.message))
            if prior and ordinal and "run_id" not in filters and prior.source_refs and prior.source_refs[0].kind == "store_query":
                word = ordinal.group(1) or ordinal.group(2)
                n = {"dau tien": 1, "thu nhat": 1, "first one": 1, "the first": 1, "thu hai": 2, "second one": 2, "the second": 2,
                     "thu ba": 3, "third one": 3, "the third": 3, "thu tu": 4, "thu nam": 5}.get(word) or int(word)
                ref = next((ref for ref in prior.source_refs if ref.id == "S" + str(n + 1) and ref.run_id), None)
                if ref:
                    try:
                        run_id = str(uuid.UUID(ref.run_id))
                    except (ValueError, TypeError):
                        run_id = None
                    if run_id and self.store.get_run(run_id):
                        filters["run_id"] = run_id
        selector_text = payload.message
        if len(search_terms(selector_text)) < 3:
            selector_text += " " + next((turn.content for turn in reversed(payload.history) if turn.role == "user"), "")
        match_id = re.search(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b", selector_text)
        if match_id and not ("case_id" in filters or "run_id" in filters):
            identifier = str(uuid.UUID(match_id.group()))
            with self.store._connect() as db:
                is_case = db.execute("SELECT 1 FROM soc_cases WHERE case_id=?", (identifier,)).fetchone()
            filters["case_id" if is_case else "run_id"] = identifier
        if "host" not in filters:
            with self.store._connect() as db:
                known_hosts = db.execute("SELECT DISTINCT lower(h.value) FROM alerts a,json_each(json_extract(a.normalized,'$.entities.hosts')) h LIMIT 5000").fetchall()
            question = payload.message.casefold()
            matches = [row[0] for row in known_hosts if re.search(r"(?<![\w.-])" + re.escape(row[0]) + r"(?![\w.-])", question)]
            if len(matches) == 1:
                filters["host"] = matches[0]
            elif not matches:
                explicit_host = re.search(r"\b(?:host|hostname|may chu)\s+[`\"']?([\w][\w.-]{1,252})", folded(payload.message))
                host_listing = re.search(r"\b(?:liet ke|danh sach)(?:\s+(?:cac|nhung|toan bo|tat ca))*\s+hosts?\b", folded(payload.message))
                if explicit_host and not host_listing and not (filters.get("case_id") or filters.get("run_id")) and explicit_host.group(1) not in {"la", "gi", "nao", "nay", "what", "is", "are", "name", "names", "cua", "duoc", "va", "and", "or", "user", "ip", "command", "cho", "tren", "trong", "dang", "co", "cac", "nhung", "has", "have", "recorded", "stored"}:
                    filters["host"] = explicit_host.group(1)
        # A conceptual question about a detection rule ("why does rule X false-positive?") names the rule, not a case.
        # Binding it to the one case that happens to share the rule title would scope a general question to one record.
        generic_rule_question = bool(re.search(r"\b(rule|sigma|luat|quy tac|detection)\b", folded(payload.message))
            and re.search(r"\b(hay|thuong|vi sao|tai sao|why|la gi|giai thich|explain|false positive|bao nham|fp|tune|tinh chinh)\b", folded(payload.message))
            and not re.search(r"\b(case|alert|canh bao|su kien)\s+(nay|do|tren)\b|\bthis (case|alert)\b", folded(payload.message)))
        if not (filters.get("case_id") or filters.get("run_id") or generic_rule_question):
            question = folded(payload.message)
            with self.store._connect() as db:
                if filters.get("host"):
                    titles = db.execute("""SELECT c.case_id,c.title FROM soc_cases c WHERE EXISTS
                        (SELECT 1 FROM case_members m JOIN alerts a USING(alert_id),json_each(json_extract(a.normalized,'$.entities.hosts')) h
                         WHERE m.case_id=c.case_id AND lower(h.value)=?) ORDER BY c.updated_at DESC LIMIT 5000""", (filters["host"],)).fetchall()
                else:
                    titles = db.execute("SELECT case_id,title FROM soc_cases ORDER BY updated_at DESC LIMIT 5000").fetchall()
            matches = [row for row in titles if len(folded(row["title"])) >= 12
                       and len(search_terms(row["title"])) >= 2
                       and re.search(r"(?<!\w)" + re.escape(folded(row["title"])) + r"(?!\w)", question)]
            named = re.search(r"\bcase\s+((?:[\w.-]+\s+){2,7}?)(?:thi|nen|co|la|da|bi|nay|do|then|should|is|has)\b", question)
            if not matches and named:
                # "case Word sinh PowerShell thì..." names a case by the start of its title
                phrase = named.group(1).strip()
                matches = [row for row in titles if len(phrase) >= 10 and re.search(r"(?<!\w)" + re.escape(phrase) + r"(?!\w)", folded(row["title"]))]
            if len(matches) == 1:
                filters["case_id"] = matches[0]["case_id"]
            elif len(matches) > 1:
                # Titles are not unique identities. A small choice list is more
                # reliable than mixing evidence from unrelated cases.
                filters["_ambiguous_cases"] = [{"case_id": row["case_id"], "title": row["title"]} for row in matches[:5]]
        # Only explicit recognizable temporal expressions are inferred. Unclear
        # host identities must be entered through filters, never guessed by LLM.
        match = (re.search(r"\b(\d{1,3})\s+(ngay|day|days)\s+(qua|gan day|ago|past)\b", folded(payload.message))
                 or re.search(r"\b(?:trong|khoang|last|past)\s+(?:khoang\s+)?(\d{1,3})\s+(ngay|days?)\b", folded(payload.message)))
        if match and "since" not in filters:
            days = min(365, max(1, int(match[1])))
            filters["since"] = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        hours = (re.search(r"\b(\d{1,3})\s*(gio|tieng|h|hours?|hrs?)\s*(qua|gan day|gan nhat|truoc|vua qua|ago|past)?\b", folded(payload.message))
                 or re.search(r"\b(\d{1,3})\s*(phut|minutes?|mins?)\b", folded(payload.message)))
        if hours and "since" not in filters and re.search(r"\b(qua|gan day|gan nhat|truoc|vua qua|ago|past|last|trong|within)\b", folded(payload.message)):
            amount = min(24 * 30, max(1, int(hours[1])))
            delta = timedelta(minutes=amount) if hours[2].startswith(("phut", "min")) else timedelta(hours=amount)
            filters["since"] = (datetime.now(timezone.utc) - delta).isoformat()
        if not ("since" in filters or "until" in filters):
            question = folded(payload.message)
            today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
            start = end = None
            if re.search(r"\b(tu hom qua|since yesterday|hom qua (toi|den) (gio|nay|bay gio))\b", question):
                filters["since"] = (today - timedelta(days=1)).isoformat()
            elif re.search(r"\b(tuan nay|this week)\b", question):
                filters["since"] = (today - timedelta(days=today.weekday())).isoformat()
            elif re.search(r"\b(thang nay|this month)\b", question):
                filters["since"] = today.replace(day=1).isoformat()
            elif re.search(r"\b(hom qua|yesterday)\b", question):
                start, end = today - timedelta(days=1), today
            elif re.search(r"\b(hom nay|today)\b", question):
                start, end = today, today + timedelta(days=1)
            elif re.search(r"\b(tuan truoc|last week)\b", question):
                end = today - timedelta(days=today.weekday())
                start = end - timedelta(days=7)
            if start is not None:
                filters["since"] = start.isoformat()
                filters["until"] = (end - timedelta(microseconds=1)).isoformat()
        self._inherit_followup_scope(payload, filters)
        return filters

    def _inherit_followup_scope(self, payload, filters):
        """A follow-up ("which of those first?") keeps the previous question's scope instead of searching everything.

        Host/case/time selectors are re-derived from the previous user turn; "of those" additionally narrows to the alert
        runs the previous answer cited. Client-supplied run IDs are only selectors and must exist in the store.
        """
        if not payload.history or filters.get("run_id") or not re.search(rag_query.ANAPHORA + r"|\b(no|it|this one|that one|cai nay|cai do|alert nay|alert do)\b", folded(payload.message)):
            return
        previous = next((turn.content for turn in reversed(payload.history) if turn.role == "user"), "")
        if previous and not (filters.get("host") or filters.get("case_id")):
            try:
                prior = self._effective_filters(AssistantRequest(message=previous[:2000]))
            except ValueError:
                prior = {}
            for key in ("host", "case_id", "since", "until"):
                if key in prior and key not in filters:
                    filters[key] = prior[key]
            if prior:
                filters["_inherited_from_previous_question"] = sorted(k for k in prior if k in {"host", "case_id", "since", "until"})
        pronoun = re.search(r"\b(no|it|this one|that one|cai nay|cai do|alert nay|alert do|canh bao nay)\b", folded(payload.message))
        if pronoun and not filters.get("case_id"):
            # "how do I handle it?" right after an answer about one alert stays on that alert
            answer_turn = next((turn for turn in reversed(payload.history) if turn.role == "assistant"), None)
            runs = {ref.run_id for ref in (answer_turn.source_refs if answer_turn else []) if ref.run_id and ref.kind != "store_query"}
            if len(runs) == 1:
                try:
                    run_id = str(uuid.UUID(next(iter(runs))))
                except (ValueError, TypeError):
                    run_id = None
                if run_id and self.store.get_run(run_id):
                    filters["run_id"] = run_id
                    return
        if re.search(r"\b(trong so do|so do|trong do|among them|of those|of these|cac alert (do|nay|tren)|nhung alert (do|nay|tren)|chung)\b", folded(payload.message)):
            answer_turn = next((turn for turn in reversed(payload.history) if turn.role == "assistant"), None)
            runs = []
            for ref in (answer_turn.source_refs if answer_turn else []):
                try:
                    run_id = str(uuid.UUID(ref.run_id)) if ref.run_id else None
                except (ValueError, TypeError):
                    run_id = None
                if run_id and run_id not in runs and (self.store.get_run(run_id) or {}).get("scope", "alert") == "alert":
                    runs.append(run_id)
            if runs:
                filters["_run_ids"] = runs


    def _about_previous_answer(self, payload):
        """Questions about the assistant's own previous answer ("why so fast?", "how did you get that?", "are you sure?",
        "thanks") are answered from how that answer was produced, not by searching alerts again."""
        question = re.sub(r"[.!?,]+", " ", folded(payload.message)).strip()
        thanks = (re.fullmatch(r"(?:(?:ok(?:e|ay)?|cam on|thanks?|thank you|tks|thx|great|tot|hay qua|duoc roi|nhe|nha|ban|you|a|nhieu|so much|lam)\s*)+", question)
                  and re.search(r"\b(ok(e|ay)?|cam on|thanks?|thank you|tks|thx|great|hay qua|duoc roi)\b", question))
        speed = (re.search(r"\b(?:sao|tai sao|lam sao|why|how)\b", question)
                 and re.search(r"\b(?:nhanh (?:vay|the|qua|the nay|duoc)|so fast|that fast|so quick(?:ly)?|that quick(?:ly)?)\b", question))
        how = re.search(r"\b(?:how did you|how do you|how was|lam sao|lam the nao|bang cach nao|tu dau|o dau ra|where did|where does)\b.*\b(?:get|biet|tinh|dem|count|calculat\w*|know|number|so lieu|con so|ra|find|come|lay)\b", question) \
            or re.fullmatch(r"(?:nguon|source)(?: (?:o dau|tu dau|la gi|of (?:that|this)))?", question)
        sure = re.fullmatch(r"(?:ban |are you |is (?:that|this|it) |that s |cai do |)(?:co )?(?:chac|sure|certain|correct|right|dung|chinh xac)(?: (?:chan|khong|chu|chua|not|ko|k))*", question)
        if not (thanks or speed or how or sure):
            return None
        english = payload.response_language == "en"
        if thanks:
            return "You're welcome. Ask again any time." if english else "Không có gì. Cần gì cứ hỏi tiếp nhé."
        previous = next((turn for turn in reversed(payload.history) if turn.role == "assistant" and turn.answer_origin != "application_meta"), None)
        if previous is None:
            if sure:
                return None
            return ("Questions about alerts and cases are answered in one of two ways: counts and lists come from a direct query over every stored alert (fast, exact, no AI); explanations are written by the local model from the most relevant stored records, with each point citing its source."
                    if english else "Câu hỏi về alert và case được trả lời theo một trong hai cách: đếm và liệt kê lấy bằng truy vấn trực tiếp trên toàn bộ alert đã lưu (nhanh, chính xác, không qua AI); giải thích và phân tích do model cục bộ viết từ các bản ghi liên quan nhất, mỗi ý có nguồn kèm theo.")
        origin, sources = previous.answer_origin or "", len(previous.source_refs)
        if origin in {"application_query", "application_aggregate"}:
            if sure:
                return ("The counts and the list are exact for the data stored when you asked: they come from a direct database query, not from a guess. What is less certain is each alert's verdict — unless an analyst has reviewed it, it is the AI's assessment from triage. Open the sources to check."
                        if english else "Số lượng và danh sách là chính xác so với dữ liệu đang lưu lúc bạn hỏi: chúng lấy từ truy vấn trực tiếp vào cơ sở dữ liệu, không phải suy đoán. Phần chưa chắc chắn là kết luận của từng alert — nếu analyst chưa review thì đó vẫn là đánh giá của AI lúc phân loại. Mở các nguồn để kiểm tra.")
            return ("That answer was not written by the AI model. The question asked for a count or a list, so the application ran a direct query over every alert stored in the SOC database (SQLite). That takes well under a second, and the numbers are exact counts at that moment; each line links to its source record."
                    if english else "Câu trả lời đó không do model AI viết. Câu hỏi cần đếm hoặc liệt kê, nên ứng dụng truy vấn trực tiếp toàn bộ alert đang lưu trong cơ sở dữ liệu SOC (SQLite). Việc này mất chưa tới một giây và con số là đếm chính xác tại thời điểm hỏi; mỗi dòng có nguồn để mở bản ghi gốc.")
        if origin in {"application_lookup", "application_summary", "application_identity", "scope_clarification", "application_meta"}:
            return ("That answer quoted stored data directly (no new AI analysis), which is why it was immediate. It is as accurate as the stored record it cites."
                    if english else "Câu trả lời đó trích trực tiếp dữ liệu đã lưu (không chạy phân tích AI mới) nên có ngay. Độ chính xác bằng đúng bản ghi được trích dẫn.")
        if origin == "application_evidence_digest":
            return ("The model did not finish in time, so the application listed the stored records that match your question instead of a written answer. Those records are exact; there was no AI interpretation."
                    if english else "Model không trả lời kịp nên ứng dụng hiển thị các bản ghi khớp câu hỏi thay cho câu trả lời viết. Các bản ghi đó là dữ liệu gốc; không có diễn giải của AI.")
        if sure:
            return (f"Not with certainty. That answer was written by the local model from {sources or 'a few'} retrieved records — the most relevant ones, not every alert — and it may misread them. Each point cites its source, so open the cited records to verify; the decision stays with the analyst."
                    if english else f"Không chắc chắn tuyệt đối. Câu trả lời đó do model cục bộ viết dựa trên {sources or 'một vài'} bản ghi tìm được — các bản ghi liên quan nhất, không phải toàn bộ alert — và model có thể hiểu sai. Mỗi ý đều gắn nguồn, hãy mở nguồn để kiểm tra; quyết định cuối cùng vẫn thuộc về analyst.")
        return (f"The application first searched the stored alerts and found {sources or 'the most relevant'} matching records, then the local model ({self.settings.model_name or 'Gemma'}) wrote the answer using only those records, citing each one. The citations are checked before the answer is shown."
                if english else f"Ứng dụng tìm trong các alert đã lưu, lấy {sources or 'các'} bản ghi khớp nhất, rồi model cục bộ ({self.settings.model_name or 'Gemma'}) viết câu trả lời chỉ dựa trên các bản ghi đó và gắn nguồn cho từng ý. Nguồn được kiểm tra lại trước khi hiển thị.")

    def _elliptical_question(self, payload):
        """"trung bình thì sao", "còn mức cao?", "what about yesterday?" right after a count/list answer reuse that question.

        Returns the question text to plan (previous question + this one) or None. Words of the same kind in the new
        message (severity, verdict) replace the previous ones instead of adding to them.
        """
        if not payload.history or payload.mode == "general":
            return None
        q = rag_query.normalize_typos(re.sub(r"[?!,;]+|[.:](?=\s|$)", " ", folded(payload.message)))
        answer = next((turn for turn in reversed(payload.history) if turn.role == "assistant"), None)
        if answer is None or answer.answer_origin not in {"application_query", "application_aggregate"} or len(q.split()) > 7:
            return None
        if re.search(rag_query.ENTITY_WORDS, q) and not re.search(r"\b(thi sao|con|what about|how about)\b", q):
            return None
        if not (re.search(rag_query.AVERAGE, q) or re.search(r"\b(thi sao|the con|what about|how about)\b|^(a |va |and )?con\b", q)):
            return None
        families = [[pattern for _, pattern in rag_query.PRIORITY_WORDS], list(rag_query.VERDICT_WORDS.values()),
                    [r"\b(\d{1,3})\s+(ngay|days?|gio|tieng|hours?)\s*(qua|gan day|ago|past)?\b", r"\b(hom nay|hom qua|tuan nay|tuan truoc|thang nay|today|yesterday|this week|last week)\b"]]
        text, found = q, False
        for turn in reversed(payload.history):
            if turn.role != "user":
                continue
            older = folded(turn.content[:600])
            for family in families:      # a newer word of the same kind replaces the older one
                if any(re.search(pattern, text) for pattern in family):
                    for pattern in family:
                        older = re.sub(pattern, " ", older)
            text = older + " ; " + text
            if re.search(rag_query.ENTITY_WORDS + "|" + rag_query.COUNT + "|" + rag_query.LIST, folded(turn.content)):
                found = True
                break
        return text if found else None
