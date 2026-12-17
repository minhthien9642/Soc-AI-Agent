from __future__ import annotations

import json
import re

from socai.assistant.sources import observed_command_fields
from socai.assistant.text import folded, search_terms, report_content_question


class Retrieval:
    def _retrieve(self, payload, filters):
        query = payload.message
        report_question = report_content_question(query)
        terms = search_terms(query)
        if payload.history and len(terms) < 3:
            previous = next((turn.content for turn in reversed(payload.history) if turn.role == "user"), "")
            terms = list(dict.fromkeys(terms + search_terms(previous)))[:16]
        conditions, args = [], []
        for name in ("case_id", "run_id"):
            if name in filters:
                conditions.append("d." + name + "=?")
                args.append(filters[name])
        if "host" in filters:
            conditions.append("EXISTS (SELECT 1 FROM json_each(d.hosts) h WHERE lower(h.value)=?)")
            args.append(filters["host"])
        if filters.get("_run_ids"):
            ids = list(filters["_run_ids"])[:50]
            conditions.append("d.run_id IN (" + ",".join("?" * len(ids)) + ")")
            args.extend(ids)
        for name, operator in (("since", ">="), ("until", "<=")):
            if name in filters:
                conditions.append("julianday(d.source_time) " + operator + " julianday(?)")
                args.append(filters[name])
        where = " AND ".join(conditions) or "1=1"
        with self.store._connect() as db:
            matching_runs = db.execute("SELECT COUNT(DISTINCT d.run_id) FROM assistant_documents d WHERE " + where, args).fetchone()[0]
            expression = " OR ".join('"' + term + '"' for term in terms)
            rows = []
            if expression:
                rows = db.execute("SELECT d.*,bm25(assistant_fts) AS score FROM assistant_fts JOIN assistant_documents d USING(document_id) WHERE assistant_fts MATCH ? AND " + where + " ORDER BY score LIMIT ?", [expression, *args, self.MAX_SOURCES * 3]).fetchall()
            method = "sqlite_fts5_bm25"
            # Dense ranking of the runs allowed by the structured filters, fused with the BM25 order (RRF).
            if self._vectors and not filters.get("run_id"):
                from socai.assistant.embeddings import rrf
                allowed = {row[0] for row in db.execute("SELECT DISTINCT d.run_id FROM assistant_documents d WHERE " + where + " AND d.run_id IS NOT NULL", args)}
                dense = [key for key, score in self.embedder.rank(query, {key: vector for key, vector in self._vectors.items() if key in allowed}) if score >= 0.3]
                if dense:
                    keyword = list(dict.fromkeys(row["run_id"] for row in rows if row["run_id"]))
                    by_run = {}
                    for row in rows:
                        by_run.setdefault(row["run_id"], []).append(dict(row))
                    fused = []
                    for run_id in rrf(keyword, dense):
                        if run_id not in by_run:
                            row = db.execute("SELECT d.*,0 AS score FROM assistant_documents d WHERE d.run_id=? ORDER BY CASE d.kind WHEN 'source_alert' THEN 0 WHEN 'case_state' THEN 1 ELSE 2 END LIMIT 1", (run_id,)).fetchone()
                            by_run[run_id] = [dict(row)] if row else []
                        fused += by_run[run_id]
                    rows = fused + [dict(row) for row in rows if not row["run_id"]]
                    method = "hybrid_bm25_dense_rrf"
            generic_recent = bool(re.search(r"\b(tom tat|liet ke|gan day|recent|summarize|list)\b", folded(query))) and not terms
            if not rows and (filters or not terms or generic_recent):
                rows = db.execute("SELECT d.*,0 AS score FROM assistant_documents d WHERE " + where + " AND d.run_id IS NOT NULL ORDER BY d.source_time DESC,CASE d.kind WHEN 'analyst_review' THEN 0 WHEN 'case_state' THEN 1 ELSE 2 END LIMIT ?", [*args, self.MAX_SOURCES * 3]).fetchall()
                method = "parameterized_structured_lookup"
            # Select relevant runs first, then reserve authoritative companions.
            # Generated reports stay searchable to locate a run, but their free
            # text is deliberately excluded from generation: unreviewed LLM
            # hallucinations must not become the next assistant's evidence.
            chosen, seen = [], set()
            matching_ids = []
            seen_cases = set()
            for row in rows:
                if not row["run_id"]:
                    continue
                candidate_id = row["run_id"]
                case_id = row["case_id"]
                # An explicit run selector is exact. Otherwise a case question
                # gets one coherent latest captured case execution, not duplicate
                # alert/case traces and copies of the same raw source.
                case_question = bool(filters.get("case_id") or re.search(r"\b(case|cum|nhom|dieu tra)\b", folded(query)))
                if "run_id" not in filters and case_id:
                    if case_id in seen_cases:
                        continue
                    seen_cases.add(case_id)
                    if case_question:
                        preferred = db.execute("SELECT run_id FROM runs WHERE scope='case' AND scope_case_id=? AND snapshot_id IS NOT NULL ORDER BY revision DESC LIMIT 1", (case_id,)).fetchone()
                        if preferred and db.execute("SELECT 1 FROM assistant_documents d WHERE d.run_id=? AND " + where + " LIMIT 1", [preferred["run_id"], *args]).fetchone():
                            candidate_id = preferred["run_id"]
                if candidate_id not in matching_ids:
                    matching_ids.append(candidate_id)
                if len(matching_ids) == 2:
                    break
            def select(item):
                if item["document_id"] not in seen and len(chosen) < self.MAX_SOURCES:
                    chosen.append(dict(item))
                    seen.add(item["document_id"])
            for run_id in matching_ids:
                companions = db.execute("SELECT * FROM assistant_documents WHERE run_id=? AND kind IN ('tool_execution_trace','source_alert','case_state') ORDER BY CASE kind WHEN 'tool_execution_trace' THEN 0 WHEN 'source_alert' THEN 1 ELSE 2 END", (run_id,)).fetchall()
                for item in companions:
                    select(item)
                if report_question:
                    for item in db.execute("SELECT * FROM assistant_documents WHERE run_id=? AND kind='ai_report'", (run_id,)):
                        select(item)
            priority = {"analyst_review": 0, "evidence": 1, "analyst_note": 2, "source_alert": 3, "case_state": 4, "tool_execution_trace": 5, "playbook": 6, "reference": 6, "ai_report": 99}
            # A command reference is appropriate only for retrieved raw command
            # fields. The question/title alone must not manufacture telemetry.
            observed_commands = []
            for run_id in matching_ids:
                item = db.execute("SELECT a.normalized,r.scope,r.snapshot_id FROM runs r JOIN alerts a USING(alert_id) WHERE r.run_id=?", (run_id,)).fetchone()
                if item:
                    # Derived document bodies are bounded excerpts and may end
                    # midway through JSON. Parse the original valid store value.
                    if item["scope"] == "case":
                        captured = db.execute("SELECT body FROM case_snapshots WHERE snapshot_id=?", (item["snapshot_id"],)).fetchone()
                        alerts = json.loads(captured["body"]).get("alerts", []) if captured else []
                        for member in alerts:
                            alert = self.safe(member.get("normalized", {}))
                            observed_commands.extend(field["value"] for field in observed_command_fields(alert.get("raw", {})))
                    else:
                        alert = self.safe(json.loads(item["normalized"]))
                        observed_commands.extend(field["value"] for field in observed_command_fields(alert.get("raw", {})))
            relevant_refs = set()
            if any(re.search(r"(?i)(?<![\w-])get-service(?![\w-])", command) for command in observed_commands):
                relevant_refs.update(("reference:powershell-get-service", "playbook:powershell"))
            # Do not retrieve this specific command reference just because the
            # question contains Get-Service while another case is selected.
            candidates = [dict(row) for row in rows if (row["kind"] != "ai_report" or report_question) and
                          (row["document_id"] != "reference:powershell-get-service" or row["document_id"] in relevant_refs)]
            # A preferred case run might not occur in the FTS shortlist. Its
            # bounded non-source observations/reviews still belong to the bundle.
            for run_id in matching_ids:
                candidates.extend(dict(row) for row in db.execute("SELECT * FROM assistant_documents WHERE run_id=? AND kind IN ('evidence','analyst_review','analyst_note') ORDER BY indexed_at DESC LIMIT 8", (run_id,)))
            for ref in sorted(relevant_refs):
                item = db.execute("SELECT * FROM assistant_documents WHERE document_id=?", (ref,)).fetchone()
                if item:
                    candidates.append(dict(item))
            # A review is relevant even if its wording does not match the query.
            for run_id in matching_ids:
                candidates.extend(dict(row) for row in db.execute("SELECT * FROM assistant_documents WHERE run_id=? AND kind='analyst_review' ORDER BY document_id LIMIT 2", (run_id,)))
            candidates.sort(key=lambda item: (priority.get(item["kind"], 50), item["kind"] == "evidence" and '"tool":"source_alert"' in item["body"]))
            for item in candidates:
                if item["run_id"] is None or item["run_id"] in matching_ids:
                    if item["kind"] == "evidence":
                        # Source telemetry is already visible through source_alert
                        # or the frozen case-state view; do not spend context on
                        # another serialized copy from each execution.
                        observation = db.execute("SELECT json_extract(observation,'$.tool') FROM evidence WHERE evidence_id=?", (item.get("evidence_id"),)).fetchone()
                        if observation and observation[0] == "source_alert":
                            continue
                    select(item)
        return chosen[:self.MAX_SOURCES], {"query": query, "method": method, "matching_runs_in_index": matching_runs,
            "matched_documents": len(rows), "selected_documents": min(len(chosen), self.MAX_SOURCES), "filters": filters,
            "count_scope": "matching indexed runs by structured filters; not a semantic result count", "terms": terms,
            "ai_report_text_excluded_from_generation": not report_question, "authoritative_execution_companions": True,
            "source_intent": "stored_ai_report_content" if report_question else "source_evidence"}
