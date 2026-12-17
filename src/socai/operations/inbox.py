from __future__ import annotations

from datetime import datetime, timezone


class AlertInbox:
    def list_runs(self, *, limit=100, offset=0, status=None, priority=None, verdict=None, review=None, query="", case_id=None):
        where, values = [], []
        for column, value in [("r.analysis_status", status), ("r.priority", priority), ("r.ai_verdict", verdict), ("r.review_status", review), ("a.case_id", case_id)]:
            if value:
                where.append(column + "=?"); values.append(value)
        if query:
            where.append("(r.run_id LIKE ? OR a.normalized LIKE ?)"); values.extend(["%" + query[:200] + "%"] * 2)
        clause = " WHERE " + " AND ".join(where) if where else ""
        with self.store._connect() as db:
            total = db.execute("SELECT COUNT(*) FROM runs r JOIN alerts a USING(alert_id)" + clause, values).fetchone()[0]
            rows = db.execute("SELECT r.run_id,r.alert_id,a.case_id,r.scope,r.workload,r.scope_case_id,r.snapshot_id,r.available_at,r.analysis_status,r.priority,r.ai_verdict,r.error_code,r.review_status,r.analyst_verdict,r.revision,r.created_at,r.updated_at,json_remove(a.normalized,'$.raw') AS normalized FROM runs r JOIN alerts a USING(alert_id)" + clause + " ORDER BY r.created_at DESC LIMIT ? OFFSET ?", (*values, max(1, min(limit, 200)), max(0, offset))).fetchall()
        return {"items": [self.store._row(row) for row in rows], "total": total, "limit": limit, "offset": offset}

    def list_alerts(self, *, limit=50, offset=0, status=None, priority=None, review=None, query="", case_id=None, since=None, until=None, sort="received_desc", ready_review=False, verdict=None, effective_priority=None):
        """An alert inbox: one latest alert assessment per immutable source event.

        Case jobs and superseded reanalysis revisions never become extra alerts.
        Paging is by source intake time, so reanalysis does not move old telemetry
        to the front of a live inbox. No authoritative event is deleted here.
        """
        where = ["r.scope='alert'", "r.revision=(SELECT MAX(newest.revision) FROM runs newest WHERE newest.alert_id=r.alert_id AND newest.scope='alert')"]
        values = []
        if ready_review:
            where.extend(["r.review_status='pending'", "r.analysis_status IN ('completed','needs_context','failed')"])
        for column, value in (("r.analysis_status", status), ("r.priority", priority), ("r.review_status", review), ("a.case_id", case_id)):
            if value:
                where.append(column + "=?")
                values.append(value)
        if verdict:
            # "none" = no AI verdict yet (queued, running, failed or coalesced)
            if verdict not in {"malicious", "benign", "inconclusive", "none"}:
                raise ValueError("Unsupported AI verdict filter")
            where.append("r.ai_verdict IS NULL" if verdict == "none" else "r.ai_verdict=?")
            values.extend([] if verdict == "none" else [verdict])
        if effective_priority:
            # The priority the analyst acts on: the AI-adjusted triage priority, falling back to the rule's.
            levels = ["p1", "p2"] if effective_priority == "urgent" else [effective_priority]
            if any(level not in {"p1", "p2", "p3", "p4"} for level in levels):
                raise ValueError("Unsupported priority filter")
            where.append("COALESCE(json_extract(r.result,'$.ai_priority.priority'),r.priority) IN (" + ",".join("?" * len(levels)) + ")")
            values.extend(levels)
        bounds = []
        for value in (since, until):
            if value is None:
                bounds.append(None)
                continue
            try:
                stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if stamp.tzinfo is None:
                    raise ValueError
            except (ValueError, TypeError, AttributeError):
                raise ValueError("Inbox time bounds require ISO timestamps with timezone") from None
            bounds.append(stamp.astimezone(timezone.utc).isoformat())
        if all(bounds) and bounds[0] > bounds[1]:
            raise ValueError("Inbox start time must precede end time")
        for operator, value in zip((">=", "<="), bounds):
            if value:
                where.append("julianday(a.created_at)" + operator + "julianday(?)")
                values.append(value)
        orders = {"received_desc": "a.created_at DESC,a.alert_id DESC", "received_asc": "a.created_at ASC,a.alert_id ASC",
                  "priority": "r.priority ASC,a.created_at DESC,a.alert_id DESC",
                  "ai_priority": "COALESCE(json_extract(r.result,'$.ai_priority.priority'),r.priority) ASC,a.created_at DESC,a.alert_id DESC"}
        if sort not in orders:
            raise ValueError("Unsupported inbox sort")
        if query:
            where.append("(a.alert_id LIKE ? OR r.run_id LIKE ? OR json_extract(a.normalized,'$.title') LIKE ? OR json_extract(a.normalized,'$.entities') LIKE ?)")
            values.extend(["%" + query[:200] + "%"] * 4)
        clause = " WHERE " + " AND ".join(where)
        limit, offset = max(1, min(int(limit), 200)), max(0, int(offset))
        with self.store._connect() as db:
            total = db.execute("SELECT COUNT(*) FROM alerts a JOIN runs r USING(alert_id)" + clause, values).fetchone()[0]
            rows = db.execute("""SELECT r.run_id,r.alert_id,a.case_id,r.scope,r.workload,r.analysis_status,r.priority,
                r.ai_verdict,r.error_code,r.review_status,r.analyst_verdict,r.revision,r.created_at,r.updated_at,r.available_at,
                a.created_at AS received_at,json_remove(a.normalized,'$.raw') AS normalized,
                (SELECT owner FROM soc_cases c WHERE c.case_id=a.case_id) AS case_owner,
                (SELECT u.display_name FROM soc_cases c JOIN users u ON c.owner=u.user_id WHERE c.case_id=a.case_id) AS case_owner_name,
                json_extract(r.result,'$.assessment.summary') AS ai_summary,
                json_extract(r.result,'$.ai_priority.priority') AS ai_priority,
                json_extract(r.result,'$.ai_priority.reason') AS ai_priority_reason,
                COALESCE(json_extract(r.result,'$.triage_disposition'),json_extract(r.runtime,'$.triage_disposition')) AS triage_disposition,
                json_extract(r.runtime,'$.representative_alert_id') AS representative_alert_id,
                json_extract(r.runtime,'$.occurrence_count') AS occurrence_count,
                json_extract(a.normalized,'$.raw.sigma_rule.tags') AS attack_tags,
                COALESCE(json_extract(a.normalized,'$.raw.source_ip'),json_extract(a.normalized,'$.raw.srcip'),json_extract(a.normalized,'$.raw.data.srcip')) AS source_ip,
                json_extract(a.normalized,'$.raw.destination_port') AS destination_port
                FROM alerts a JOIN runs r USING(alert_id)""" + clause + " ORDER BY " + orders[sort] + " LIMIT ? OFFSET ?", (*values, limit, offset)).fetchall()
        return {"items": [self.store._row(row) for row in rows], "total": total, "limit": limit, "offset": offset,
                "scope": "one_latest_alert_assessment_per_source_event", "history_preserved": True}
