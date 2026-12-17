from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import uuid

from socai.assistant import planner as rag_query
from socai.assistant.index import AssistantIndex
from socai.assistant.model import validate_qa_answer, QAModel
from socai.assistant.retrieval import Retrieval
from socai.assistant.schemas import AssistantRequest
from socai.assistant.scope import ConversationScope
from socai.assistant.sources import POWERSHELL_SERVICE_REFERENCE, source_view
from socai.assistant.stored import StoredAnswers
from socai.assistant.text import folded, report_content_question
from socai.inference.client import ModelError
from socai.inference.gate import GatedModel
from socai.storage.store import encode
from socai.triage.agent import _redact
from socai.triage.catalog import CATALOG
from socai.triage.prompts import PROMPT_VERSION, qa_prompt, qa_task


class AnalystAssistant(AssistantIndex, ConversationScope, Retrieval, StoredAnswers):
    MAX_RUNS = 1000
    MAX_SOURCES = 8

    def __init__(self, store, settings, operations, model=None):
        self.store, self.settings, self.operations = store, settings, operations
        self.model = model or QAModel(settings)
        self._lock = threading.Lock()
        from socai.assistant.embeddings import EmbeddingClient
        self.embedder = EmbeddingClient(settings)
        self._vectors = {}
        with store._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS assistant_documents (
                    document_id TEXT PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL,
                    kind TEXT NOT NULL, case_id TEXT, run_id TEXT, evidence_id TEXT, comment_id TEXT,
                    review_status TEXT NOT NULL, hosts TEXT NOT NULL, source_time TEXT,
                    indexed_at TEXT NOT NULL);
                CREATE VIRTUAL TABLE IF NOT EXISTS assistant_fts USING fts5(
                    document_id UNINDEXED, body, tokenize='unicode61 remove_diacritics 2');
            """)
            if "comment_id" not in {row[1] for row in db.execute("PRAGMA table_info(assistant_documents)")}:
                db.execute("ALTER TABLE assistant_documents ADD COLUMN comment_id TEXT")
            columns = {row[1] for row in db.execute("PRAGMA table_info(assistant_documents)")}
            for name, definition in (("run_scope", "TEXT NOT NULL DEFAULT 'alert'"),
                                     ("workload", "TEXT"), ("snapshot_id", "TEXT")):
                if name not in columns:
                    db.execute("ALTER TABLE assistant_documents ADD COLUMN " + name + " " + definition)

    def safe(self, value):
        # The investigator also knows locally loaded integration secrets that
        # are not fields of Settings (for example the n8n API key).
        return _redact(self.operations.safe(value), getattr(self.operations.engine, "_secrets", ()))

    def status(self):
        with self.store._connect() as db:
            count = db.execute("SELECT COUNT(*) FROM assistant_documents").fetchone()[0]
        return {"enabled": True, "model_configured": self.settings.public_config()["model_configured"],
                "model_name": self.settings.model_name, "read_only": True,
                "retrieval": "hybrid_bm25_dense_rrf" if self.embedder.enabled else "sqlite_fts5_bm25",
                "indexed_documents": count, "max_indexed_runs": self.MAX_RUNS, "max_sources": self.MAX_SOURCES,
                "tool_selection": "bounded_python_router", "chat_persisted": False,
                "scope": "SOC L1 assistance; analyst owns all case decisions"}


    def chat(self, payload: AssistantRequest, actor):
        request_id = str(uuid.uuid4())
        filters = self._effective_filters(payload) if payload.mode != "general" else {}
        plan_message = self._elliptical_question(payload)
        if plan_message:
            prior = self._effective_filters(AssistantRequest(message=plan_message[:2000]))
            own_time = "since" in filters or "until" in filters
            for key in ("host", "case_id", "since", "until"):
                if key in prior and key not in filters and not (own_time and key in {"since", "until"}):
                    filters[key] = prior[key]
            filters["_inherited_from_previous_question"] = sorted(k for k in prior if k in {"host", "case_id", "since", "until"})
        mode = "history" if plan_message else self._mode(payload, filters)
        guessed = []

        def semantic_intent():
            if not guessed:
                guessed.append(self.embedder.intent(payload.message) if self.embedder.enabled else None)
            return guessed[0]
        if mode == "general" and payload.mode == "auto" and semantic_intent():
            mode = "history"          # "bọn tấn công hay dùng chiêu gì" is about our data, not general knowledge
        trace = [{"step": "route", "tool": "bounded_python_router", "status": "completed", "detail": "history retrieval" if mode == "history" else "general explanation; no SOC history claims"}]
        result = {"request_id": request_id, "answer": "", "mode": mode, "citations": [],
                  "retrieval": {"query": self.safe(payload.message), "selected_documents": 0, "matched_documents": 0, "indexed_documents": 0, "filters": {}, "method": "not_requested"},
                  "trace": trace, "model": {"name": self.settings.model_name, "provider": self.settings.model_provider, "status": "not_called", "calls": 0}, "warnings": []}
        identity_question = re.fullmatch(r"(?:xin chao|chao|hello|hi|hey|ban la ai|toi dang noi chuyen voi ai|who are you|what can you do|ban co the lam gi|ban dung model nao|what model are you)[.!?\s]*", folded(payload.message).strip())
        if identity_question:
            result["mode"] = "general"
            result["answer_origin"] = "application_identity"
            if payload.response_language == "en":
                result["answer"] = "I am the analyst assistant in this SOC workspace. I explain stored alerts, case evidence and general SOC concepts. Historical answers cite sources; I do not execute commands or close cases. The configured local model is " + (self.settings.model_name or "not configured") + "."
            else:
                result["answer"] = "Tôi là trợ lý analyst của SOC workspace này: giải thích alert, đối chiếu bằng chứng case và hỗ trợ kiến thức SOC. Câu trả lời lịch sử có nguồn; tôi không thực thi lệnh hoặc tự đóng case. Model local đang cấu hình: " + (self.settings.model_name or "chưa cấu hình") + "."
            trace.append({"step": "identity", "tool": "application_identity", "status": "completed", "detail": "Application identity; no retrieval or model generation"})
            return self._finish(result, payload, actor)
        meta = self._about_previous_answer(payload)
        if meta:
            result["mode"] = "general"
            result["answer"], result["answer_origin"] = meta, "application_meta"
            trace.append({"step": "meta", "tool": "previous_answer_provenance", "status": "completed", "detail": "Explains how the previous answer was produced; no retrieval or model generation"})
            return self._finish(result, payload, actor)
        if not self._lock.acquire(blocking=False):
            result["answer"] = ("The assistant is processing another question. Please try again shortly." if payload.response_language == "en" else "Trợ lý đang xử lý một câu hỏi khác. Vui lòng thử lại sau.")
            result["model"]["status"] = "busy"
            result["warnings"].append("assistant_busy")
            return self._finish(result, payload, actor)
        documents = []
        try:
            action_request = folded(payload.message)
            if (re.search(r"\b(hay|please|do it|thuc hien|execute)\b", action_request)
                    and re.search(r"\b(dong|xoa|close|delete|block|isolate|chay lenh|run command)\b", action_request)
                    and not re.search(r"\b(giai thich|huong dan|explain|how to)\b", action_request)):
                result["answer"] = ("The assistant provides QA and evidence comparison. It cannot close/delete cases, remove logs or perform response actions. Review the evidence and use Case Management for authorized decisions." if payload.response_language == "en" else "Trợ lý chỉ hỗ trợ hỏi đáp và đối chiếu bằng chứng, không đóng/xóa case, xóa log hay thực hiện phản ứng. Analyst cần xem xét bằng chứng và xử lý case trong giao diện Quản lý case.")
                result["warnings"].append("read_only_action_denied")
                trace.append({"step": "policy", "tool": "read_only_assistant", "status": "denied", "detail": "No case mutation, command execution or response action is available"})
                return self._finish(result, payload, actor)
            if mode == "history":
                ambiguous = filters.pop("_ambiguous_cases", None)
                if ambiguous:
                    result["answer_origin"] = "scope_clarification"
                    result["answer"] = ("Several cases share this title. Select a case ID before analysis:\n" if payload.response_language == "en"
                                        else "Có nhiều case trùng tiêu đề. Chọn case ID để phân tích đúng phạm vi:\n") + "\n".join(item["title"] + " · " + item["case_id"] for item in ambiguous)
                    result["retrieval"]["case_choices"] = self.safe(ambiguous)
                    result["warnings"].append("ambiguous_case_title")
                    trace.append({"step": "resolve_scope", "tool": "structured_case_lookup", "status": "needs_selection", "detail": "Ambiguous exact title; no cases merged and no generation"})
                    return self._finish(result, payload, actor)
                aggregate = self._stored_aggregate(payload, filters)
                if aggregate:
                    result["answer"], result["citations"], counts = aggregate
                    result["answer_origin"] = "application_aggregate"
                    result["retrieval"].update(method="parameterized_store_aggregate", selected_documents=1, filters=filters,
                                               count_scope="all authoritative SQLite records, not indexed or retrieved subsets", counts=counts)
                    trace.append({"step": "aggregate", "tool": "allowlisted_sqlite_counts", "status": "completed", "detail": "Authoritative counts in one read snapshot; no generated SQL or model call"})
                    return self._finish(result, payload, actor)
                # Count / list / rank / indicator questions need every matching record, not a top-k chunk subset.
                started = time.monotonic()
                followup = bool(payload.history and re.search(rag_query.ANAPHORA, folded(payload.message)))
                with self.store._connect() as db:
                    planned = rag_query.answer_question(db, plan_message or payload.message, filters, payload.response_language, followup=followup or bool(plan_message))
                if not planned and not (filters.get("run_id") or filters.get("case_id")):
                    guess = semantic_intent()
                    if guess:
                        with self.store._connect() as db:
                            planned = rag_query.answer_question(db, payload.message + " ; " + guess[1], filters, payload.response_language, followup=followup)
                        if planned:
                            trace.append({"step": "semantic_intent", "tool": "embedding_intent_match", "status": "completed",
                                          "detail": f"question understood as '{guess[0]}' (similarity {guess[2]}); slots from the question itself"})
                if planned:
                    answer, citations, meta = planned
                    result["answer"], result["citations"] = self.safe(answer), self.safe(citations)
                    result["answer_origin"] = "application_query"
                    result["retrieval"].update(method="parameterized_store_query", selected_documents=len(citations), matched_documents=meta.get("matches", 0),
                                               filters=self.safe(filters), query_plan=self.safe(meta),
                                               count_scope="all authoritative alerts (latest alert-scope assessment each), not retrieved chunks")
                    trace.append({"step": "structured_query", "tool": "allowlisted_sqlite_query", "status": "completed",
                                  "detail": "intent=" + str(meta.get("intent")) + "; parameterised read over the whole store; no generated SQL or model call",
                                  "duration_ms": round((time.monotonic() - started) * 1000)})
                    return self._finish(result, payload, actor)
                # Explicit old case/run selectors take priority inside the
                # bounded index, so an archived alert remains inspectable after
                # more than MAX_RUNS newer executions have arrived.
                snapshot = self._refresh(filters)
                trace.append({"step": "index", "tool": "refresh_redacted_fts_index", "status": "completed", "detail": str(snapshot["indexed_runs"]) + " recent runs indexed", "duration_ms": snapshot["duration_ms"]})
                started = time.monotonic()
                documents, retrieval = self._retrieve(payload, filters)
                result["retrieval"] = self.safe(retrieval | snapshot | {"time_basis": "Source event time, fallback ingestion time; relative calendar days/weeks are UTC"})
                trace.append({"step": "retrieve", "tool": retrieval["method"], "status": "completed", "detail": str(len(documents)) + " bounded source chunks", "duration_ms": round((time.monotonic() - started) * 1000)})
                if snapshot["scope_limited"]:
                    result["warnings"].append("index_limited_to_recent_1000_runs")
                result["warnings"].append("retrieved_subset_not_exhaustive; citations_validate_provenance_not_truth")
                if not documents:
                    result["answer"] = ("No matching sources were found in the stored SOC data. Name a host, an IP, a case or a time window, or try for example: \"what needs my attention?\", \"any PowerShell alerts?\", \"summary of the last 24 hours\"." if payload.response_language == "en" else "Không tìm thấy nguồn phù hợp trong dữ liệu SOC đã lưu. Hãy nêu host, IP, case hoặc khoảng thời gian, hoặc thử hỏi: \"có gì cần xử lý?\", \"có alert nào về PowerShell không?\", \"tóm tắt 24 giờ qua\".")
                    result["warnings"].append("no_sources")
                    return self._finish(result, payload, actor)
            available, generation_views = [], {}
            for index, item in enumerate(documents, 1):
                view = source_view(self.store, item, self.safe)
                generation_views["S" + str(index)] = {
                    "excerpt": view.pop("generation_excerpt", view["excerpt"]),
                    "excerpt_truncated": view.pop("generation_excerpt_truncated", view.get("excerpt_truncated", False)),
                }
                view.pop("generation_facts", None)
                citation = {"id": "S" + str(index), "title": item["title"], "case_id": item["case_id"], "run_id": item["run_id"], "evidence_id": item["evidence_id"], "comment_id": item.get("comment_id"), "kind": item["kind"], "review_status": item["review_status"],
                            "run_scope": item.get("run_scope") or ("alert" if item["run_id"] else "reference"),
                            "workload": item.get("workload"), "snapshot_id": item.get("snapshot_id"),
                            **view}
                available.append(citation)
            lookup = self._stored_lookup(payload, result["retrieval"]["filters"], available) if mode == "history" else None
            if lookup:
                result["answer"], result["citations"], intent = lookup
                result["answer_origin"] = "application_lookup"
                result["retrieval"]["lookup_intent"] = intent
                trace.append({"step": "stored_lookup", "tool": intent, "status": "completed", "detail": "Exact stored content with provenance; no new model generation or investigation"})
                return self._finish(result, payload, actor)
            stored = self._stored_overview(payload, result["retrieval"]["filters"], available) if mode == "history" else None
            if stored:
                result["answer"], result["citations"] = stored
                result["answer_origin"] = "application_summary"
                result["model"].update(calls=0, status="not_called")
                trace.append({"step": "stored_overview", "tool": "stored_case_facts", "status": "completed", "detail": "Existing inconclusive finding with missing telemetry; no new generation or investigation"})
                return self._finish(result, payload, actor)
            if self.settings.model_provider == "none" or not self.settings.model_name:
                result["model"]["status"] = "not_configured"
                result["answer"] = ("No QA model is configured. Retrieved sources are available below for analyst review." if payload.response_language == "en" else "Chưa cấu hình model cho trợ lý hỏi đáp. Các nguồn tìm được hiển thị bên dưới để analyst tự đối chiếu.")
                result["citations"] = available
                result["warnings"].append("model_not_configured")
                return self._finish(result, payload, actor)
            task = qa_task(payload.message, mode)
            system = qa_prompt(mode, task, payload.response_language)
            result["model"]["prompt_version"] = PROMPT_VERSION
            result["model"]["task"] = task
            # Human source cards retain structured facts. The generator gets one
            # readable excerpt per source, rather than both facts and the same
            # excerpt serialized again in its prompt.
            citation_by_id = {citation["id"]: citation for citation in available}
            context = [{key: citation.get(key) for key in ("id", "title", "kind", "run_id", "case_id", "evidence_id", "comment_id", "run_scope", "workload", "review_status", "source_role", "snapshot_id", "source_time")}
                       | generation_views[citation["id"]]
                       | {"projection_coverage": {key: citation.get("projection_coverage", {})[key] for key in
                           ("projection_complete", "generation_fields_omitted", "generation_members_supplied", "source_members_total", "bounded_branches_omitted")
                           if key in citation.get("projection_coverage", {})}}
                       for citation in available]
            needs_previous_answer = bool(re.search(r"\b(why|you said|your answer|previous answer|ban vua|cau tra loi|ket luan truoc|tai sao|vi sao|nguon s[0-9]+)\b|\[S[0-9]+\]", folded(payload.message)))
            history = self.safe([turn.model_dump() | {"content": turn.content[:1600 if turn.role=="assistant" else 1200]}
                for turn in payload.history[-4:] if mode != "history" or turn.role == "user" or needs_previous_answer])
            scope = {key: result["retrieval"].get(key) for key in ("filters", "matching_runs_in_index", "count_scope", "scope_limited", "time_basis")}
            user = {"mode": mode, "task": task, "response_language": payload.response_language, "question": self.safe(payload.message),
                    "conversation_context_untrusted": history,
                    "sources_untrusted": context, "retrieval_scope": scope}
            if mode == "history":
                user["local_triage_tools_for_suggestions"] = {item["name"]: item["description"] for item in CATALOG if item["category"] == "local"}
                user["assistant_can_execute_investigation_tools"] = False
                user["current_rag_retrieval"] = {"performed": True, "method": result["retrieval"]["method"], "source_chunks_supplied": len(context)}
                user["citation_requirements"] = {"available_ids": [item["id"] for item in context],
                    "cite_at_least_one_primary_id": [item["id"] for item in context if item["kind"] in {"source_alert", "case_state", "evidence", "analyst_review", "analyst_note", "ai_report"}],
                    "also_cite_at_least_one_trace_id": [item["id"] for item in context if item["kind"] == "tool_execution_trace"],
                    "meaning": "Cite primary evidence for event claims; cite execution trace when asked which checks ran. Source IDs establish provenance, not truth."}
            budget = min(getattr(self.settings, "qa_max_prompt_chars", 48000), self.settings.max_prompt_chars)
            user["previous_source_aliases_untrusted"] = self._source_aliases(payload, context) if needs_previous_answer else []
            def prompt_chars():
                return len(system) + len(encode(user))
            truncated = False
            if mode == "history" and prompt_chars() > budget:
                user["local_triage_tools_for_suggestions"] = list(user["local_triage_tools_for_suggestions"])
                truncated = True
            while history and prompt_chars() > budget:
                history.pop(0)
                truncated = True
            # Preserve the leading authoritative trace, alert and case state.
            # Trim optional excerpts, then optional documents, before inference.
            if prompt_chars() > budget:
                for chunk in reversed(context):
                    minimum = 850 if chunk["kind"] == "tool_execution_trace" else 350
                    excess = prompt_chars() - budget
                    if excess <= 0:
                        break
                    new_length = max(minimum, len(chunk["excerpt"]) - excess - 20)
                    if new_length < len(chunk["excerpt"]):
                        chunk["excerpt"] = chunk["excerpt"][:new_length]
                        chunk["excerpt_truncated"] = True
                        truncated = True
            while len(context) > 2 and prompt_chars() > budget:
                context.pop()
                truncated = True
            # A command reference must not outlive the visible primary command
            # when a tight prompt budget trims that source excerpt.
            if not any(item["kind"] in {"source_alert", "case_state"} and re.search(r"(?i)(?<![\w-])get-service(?![\w-])", item["excerpt"]) for item in context):
                context[:] = [item for item in context if not (item["kind"] == "reference" and item["title"] == POWERSHELL_SERVICE_REFERENCE["title"])]
            if truncated:
                result["warnings"].append("prompt_context_truncated_to_char_budget")
            allowed = {item["id"] for item in context}
            user["previous_source_aliases_untrusted"] = self._source_aliases(payload, context) if needs_previous_answer else []
            # Return the exact excerpts actually supplied to the model.
            available = [citation_by_id[item["id"]] | {"excerpt": item["excerpt"], "excerpt_truncated": item["excerpt_truncated"] or item["excerpt"] != generation_views[item["id"]]["excerpt"]} for item in context]
            result["retrieval"]["selected_documents"] = len(context)
            if mode == "history":
                user["current_rag_retrieval"]["source_chunks_supplied"] = len(context)
            result["retrieval"]["prompt_chars"] = prompt_chars()
            result["retrieval"]["prompt_char_limit"] = budget
            trace_ids = {item["id"] for item in context if item["kind"] == "tool_execution_trace"}
            primary_ids = {item["id"] for item in context if item["kind"] in {"source_alert", "case_state", "evidence", "analyst_review", "analyst_note"}
                           or (item["kind"] == "ai_report" and report_content_question(payload.message))}
            trace_required = bool(re.search(r"\b(da lam gi|da kiem tra|da goi|goi tool|luot tool|tool counts?|which tools|performed|checks were|did the agent|execution trace|nhat ky thuc thi)\b", folded(payload.message)))
            user["citation_requirements"] = {"available_ids": sorted(allowed), "cite_at_least_one_primary_id": sorted(primary_ids),
                                               "also_cite_at_least_one_trace_id": sorted(trace_ids) if trace_required else [],
                                               "meaning": "Source IDs establish provenance; only make claims supported by the cited source."}
            started = time.monotonic()
            try:
                if prompt_chars() > budget:
                    raise ModelError("prompt_budget_exceeded", "Required context does not fit the configured character budget")
                def validate(text):
                    try:
                        parsed = json.loads(text)
                    except (ValueError, TypeError):
                        raise ModelError("invalid_response", "Return one valid JSON object, without fences or prose outside JSON") from None
                    answer, references, normalizations = validate_qa_answer(parsed, mode=mode, allowed=allowed,
                        primary_ids=primary_ids, trace_ids=trace_ids, trace_required=trace_required)
                    if normalizations:
                        result["model"]["format_normalizations"] = normalizations
                        trace.append({"step": "normalize_format", "tool": "citation_presentation", "status": "completed",
                                      "detail": ", ".join(normalizations) + "; no source IDs or missing evidence invented"})
                    return answer, references
                messages = [{"role": "system", "content": system}, {"role": "user", "content": encode(user)}]
                attempts = []
                total_usage = {"input_tokens": 0, "output_tokens": 0}
                model_deadline = time.monotonic() + self.settings.request_timeout
                for attempt in range(2):
                    call_started = time.monotonic()
                    try:
                        remaining = model_deadline - time.monotonic()
                        if remaining < 0.5:
                            raise ModelError("deadline_exceeded", "The shared generation/repair deadline was reached")
                        text, usage = self.model(messages, timeout=remaining) if isinstance(self.model, (QAModel, GatedModel)) else self.model(messages)
                    except ModelError as transport_error:
                        attempts.append({"attempt": attempt + 1, "status": transport_error.code, "duration_ms": round((time.monotonic() - call_started) * 1000)})
                        result["model"].update(calls=len(attempts), attempts=attempts, usage=total_usage)
                        raise
                    for key in total_usage:
                        value = usage.get(key) if isinstance(usage, dict) else None
                        total_usage[key] = total_usage[key] + value if total_usage[key] is not None and isinstance(value, int) else None
                    try:
                        answer, references = validate(text)
                        attempts.append({"attempt": attempt + 1, "status": "completed", "usage": usage, "duration_ms": round((time.monotonic() - call_started) * 1000)})
                        break
                    except ModelError as validation_error:
                        attempts.append({"attempt": attempt + 1, "status": validation_error.code, "validation_reason": str(validation_error)[:500], "usage": usage, "duration_ms": round((time.monotonic() - call_started) * 1000)})
                        result["model"].update(calls=len(attempts), attempts=attempts, usage=total_usage)
                        trace.append({"step": "validate_attempt", "tool": "citation_allowlist", "status": "failed", "detail": "attempt " + str(attempt + 1) + ": " + validation_error.code + ": " + str(validation_error)[:500], "duration_ms": attempts[-1]["duration_ms"]})
                        if attempt == 1:
                            raise
                        sample_ids = list(dict.fromkeys([*(sorted(primary_ids)[:1] or sorted(allowed)[:1]), *(sorted(trace_ids)[:1] if trace_required else [])]))
                        example = ("Format example only, not a factual conclusion: " + encode({"answer": "Only source-supported claims " + "".join("[" + item + "]" for item in sample_ids), "citation_ids": sample_ids})
                                   + ". Available IDs: " + ",".join(sorted(allowed))) if mode == "history" else 'General mode: citation_ids must be [] and answer must contain no source markers or runtime tool-count disclaimer.'
                        correction = "Correct the previous draft. Validation error: " + str(validation_error) + ". Return the COMPLETE corrected JSON. Preserve only facts supported by original sources. Do not treat test markers as proof. Inconclusive means insufficient evidence requiring follow-up, never ignore/close. " + example
                        allowance = budget - sum(len(item["content"]) for item in messages) - len(correction) - 20
                        if allowance < 200:
                            raise validation_error
                        draft = self.safe(text)[:min(3000, allowance)]
                        messages = messages + [{"role": "assistant", "content": draft}, {"role": "user", "content": correction}]
                        result["warnings"].append("model_repair_attempted")
                        trace.append({"step": "repair", "tool": "local_qa_model", "status": "started", "detail": "One bounded format/citation repair; no tools or case actions"})
                        result["retrieval"]["repair_prompt_chars"] = sum(len(item["content"]) for item in messages)
                result["answer"] = self.safe(answer.strip())
                result["citations"] = [item for item in available if item["id"] in references]
                result["model"].update(status="completed", usage=total_usage, calls=len(attempts), attempts=attempts,
                    provider_metadata=getattr(self.model, "last_metadata", None))
                trace.append({"step": "generate", "tool": "local_qa_model", "status": "completed", "detail": str(len(attempts)) + " generation(s), at most one citation repair; no executable tools", "duration_ms": round((time.monotonic() - started) * 1000)})
                trace.append({"step": "validate", "tool": "citation_allowlist", "status": "completed", "detail": "References resolve to retrieved documents; semantic correctness still requires analyst review"})
            except (json.JSONDecodeError, KeyError, TypeError):
                result["model"]["status"] = "invalid_response"
                result["answer"] = ("The model response was not accepted because its format was invalid. Review the retrieved sources or ask a more specific question." if payload.response_language == "en" else "Model chưa trả về câu trả lời đúng định dạng. Chưa chấp nhận nội dung sinh ra; hãy đối chiếu các nguồn hoặc thử hỏi cụ thể hơn.")
                result["citations"] = available
                result["warnings"].append("invalid_response")
                trace.append({"step": "generate_or_validate", "tool": "local_qa_model", "status": "failed", "detail": "invalid_response", "duration_ms": round((time.monotonic() - started) * 1000)})
            except ModelError as error:
                result["model"]["status"] = error.code
                result["model"]["failure_stage"] = "validate" if error.code in {"invalid_citations", "insufficient_primary_citations", "invalid_response"} else "generate"
                result["model"]["failure_detail"] = str(error)[:500]
                digest = self._evidence_digest(available, payload.response_language) if (
                    mode == "history" and error.code in {"invalid_citations", "insufficient_primary_citations"}) else None
                if digest:
                    # The unvalidated draft is discarded; the analyst still gets the stored facts that matched, each cited.
                    result["answer"], result["citations"] = digest
                    result["answer_origin"] = "application_evidence_digest"
                    result["warnings"].append(error.code)
                    trace.append({"step": "validate", "tool": "citation_allowlist", "status": "failed", "detail": error.code + ": " + str(error)[:300], "duration_ms": round((time.monotonic() - started) * 1000)})
                    trace.append({"step": "evidence_digest", "tool": "stored_record_digest", "status": "completed",
                                  "detail": "Model draft rejected; answered with cited stored facts of the retrieved records, no generated claims"})
                    return self._finish(result, payload, actor)
                result["answer"] =("The model response was not accepted (" + error.code + "). The model may be busy, timed out or returned invalid references. Retrieved sources remain available below." if payload.response_language == "en" else "Chưa chấp nhận được câu trả lời của model (" + error.code + "). Có thể model đang bận, hết thời gian hoặc trả nguồn không hợp lệ. Các nguồn tìm được vẫn có thể xem bên dưới.")
                result["citations"] = available
                result["warnings"].append(error.code)
                trace.append({"step": result["model"]["failure_stage"], "tool": "local_qa_model", "status": "failed", "detail": error.code + ": " + str(error)[:500], "duration_ms": round((time.monotonic() - started) * 1000)})
            return self._finish(result, payload, actor)
        finally:
            self._lock.release()


    def _finish(self, result, payload, actor):
        if result["model"].get("calls"):
            result.setdefault("answer_origin", "model")
        run_id = (result.get("retrieval") or {}).get("filters", {}).get("run_id")
        if result.get("answer_origin") == "model" and result["mode"] == "history" and run_id and result["answer"]:
            # A written explanation of one alert opens with the stored verdict, so the prose cannot be read as contradicting it.
            record = self.store.get_run(run_id) or {}
            marker = next((c["id"] for c in result["citations"] if c.get("run_id") == run_id), None)
            if record.get("ai_verdict") and marker:
                lang = "en" if payload.response_language == "en" else "vi"
                priority = (record.get("result") or {}).get("ai_priority", {}).get("priority") or record.get("priority")
                analyst = record.get("analyst_verdict")
                head = (f"Stored AI verdict: {rag_query.VERDICT_LABEL[lang].get(record['ai_verdict'], record['ai_verdict'])} · {rag_query.SEVERITY_WORD[lang].get(priority, '—')}"
                        + (f" · analyst: {rag_query.VERDICT_LABEL[lang].get(analyst, analyst)}" if analyst else " · not yet reviewed by an analyst") if lang == "en" else
                        f"Kết luận AI đã lưu: {rag_query.VERDICT_LABEL[lang].get(record['ai_verdict'], record['ai_verdict'])} · {rag_query.SEVERITY_WORD[lang].get(priority, '—')}"
                        + (f" · analyst: {rag_query.VERDICT_LABEL[lang].get(analyst, analyst)}" if analyst else " · analyst chưa review"))
                result["answer"] = head + f" [{marker}]\n\n" + result["answer"]
        # Conversation text is intentionally not retained. Audit only provenance
        # and a one-way question hash, using the existing append-only audit chain.
        self.operations.audit(actor, "assistant.question", "assistant", result["request_id"], {
            "question_sha256": hashlib.sha256(payload.message.encode()).hexdigest(), "mode": result["mode"],
            "source_refs": [{key: item.get(key) for key in ("id", "case_id", "run_id", "evidence_id", "comment_id", "kind", "run_scope", "workload", "snapshot_id")} for item in result["citations"]],
            "model_status": result["model"]["status"], "selected_documents": result["retrieval"]["selected_documents"]})
        return self.safe(result)
