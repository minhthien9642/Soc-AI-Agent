from __future__ import annotations

import json
import re

from socai.storage.store import encode
from socai.triage.evidence import command_fields, event_timestamp, key_name


LABELS = {
    "case_status": "Trạng thái case", "analysis_status": "Trạng thái phân tích",
    "ai_verdict_unverified": "Nhận định AI chưa xác nhận", "review_status": "Analyst review",
    "analyst_verdict": "Kết luận analyst", "owner": "Người phụ trách", "disposition": "Kết luận case",
    "resolution_note": "Căn cứ xử lý", "snapshot_id": "Snapshot", "snapshot_version": "Phiên bản snapshot",
    "total_alerts": "Alert tại thời điểm chụp", "selected_alerts": "Raw đại diện đã chọn",
    "represented_alerts": "Tổng lượt được đại diện", "omitted_alerts": "Raw không gửi riêng",
    "omitted_behavior_groups": "Nhóm hành vi chưa đưa vào", "truncated": "Phạm vi có giới hạn",
    "source_system": "Nguồn", "source_event_id": "ID sự kiện nguồn", "event_time": "Thời gian sự kiện",
    "host": "Host", "user": "Tài khoản", "command": "Command được log ghi nhận",
    "image": "Tiến trình", "parentimage": "Tiến trình cha", "processguid": "Process GUID",
    "parentprocessguid": "Parent process GUID", "action": "Hành động được ghi nhận",
    "outcome": "Kết quả được ghi nhận", "success": "Trường success", "destinationip": "IP đích",
    "sourceip": "IP nguồn", "srcip": "IP nguồn", "dstip": "IP đích", "bytessent": "Byte gửi",
    "message": "Nội dung log", "tool": "Công cụ", "data_quality": "Chất lượng nguồn",
    "usable": "Có thể đối chiếu", "error_code": "Lỗi nguồn", "scope": "Phạm vi nguồn",
    "decoded": "Nội dung giải mã", "decoded_text": "Nội dung giải mã", "executed": "Đã thực thi bởi công cụ",
    "authorization_status": "Bối cảnh cấp phép", "note": "Ghi chú", "verdict": "Kết luận ghi nhận",
    "ip": "IP được ghi nhận (chưa xác định hướng)", "domain": "Tên miền", "hash": "Hash",
    "notes": "Căn cứ analyst", "ai_summary_unverified": "Nội dung AI đã lưu, chưa phải bằng chứng sự kiện",
    "ai_recommendations_unverified": "Khuyến nghị AI đã lưu, chưa phải hành động đã thực hiện",
}
VALUES = {"inconclusive": "Chưa đủ bằng chứng", "benign": "Đề xuất hoạt động hợp lệ", "malicious": "Đề xuất có dấu hiệu tấn công",
          "pending": "Chưa được analyst xác nhận", "completed": "Hoàn tất", "needs_context": "Cần bổ sung ngữ cảnh",
          "failed": "Lỗi xử lý", "queued": "Đang chờ", "running": "Đang xử lý", "unknown": "Chưa xác định",
          "missing": "Thiếu dữ liệu", "observed": "Log/bản ghi được cung cấp", "derived": "Kết quả suy ra từ dữ liệu",
          "no_match": "Không có bản ghi phù hợp", "not_applicable": "Không áp dụng"}


def scalar(value, *, limit=360):
    if value is None:
        return "Chưa có dữ liệu"
    if isinstance(value, bool):
        return "Có" if value else "Không"
    text = str(value)
    return VALUES.get(text, text[:limit] + ("… [đã rút gọn]" if len(text) > limit else ""))


def first_object(body):
    try:
        return json.JSONDecoder().raw_decode(body[body.index("{"):])[0]
    except (ValueError, TypeError):
        return {}


def _fields(value, *, path="", limits=None, depth=0):
    """Bounded typed leaves, including nested lists, without serializing JSON.

    Source data remains untrusted. Credential fields are excluded before they
    become source-card labels as well as before prompt redaction.
    """
    limits = limits if limits is not None else {"visited": 0, "omitted": 0}
    limits["visited"] += 1
    if depth > 16 or limits["visited"] > 12000:
        limits["omitted"] += 1
        return
    if isinstance(value, dict):
        for index, (key, child) in enumerate(value.items()):
            name = key_name(key)
            if name in {"password", "passwd", "pwd", "secret", "token", "authorization", "cookie", "privatekey"} or name.endswith(("apikey", "password", "secret", "accesstoken", "refreshtoken")):
                continue
            if index >= 500:
                limits["omitted"] += len(value) - index
                break
            child_path = f"{path}.{key}" if path else str(key)
            yield from _fields(child, path=child_path, limits=limits, depth=depth + 1)
    elif isinstance(value, list):
        for index, child in enumerate(value[:200]):
            yield from _fields(child, path=f"{path}[{index}]", limits=limits, depth=depth + 1)
        limits["omitted"] += max(0, len(value) - 200)
    elif value is not None:
        yield path, re.sub(r"\[\d+\]$", "", path.rsplit(".", 1)[-1]), value


def _render(facts, budget, *, value_limit=None):
    """Return a readable excerpt and the exact supplied fields, never a cut line."""
    lines, supplied, used = [], [], 0
    for fact in facts:
        value = fact["value"]
        shortened = value_limit is not None and len(value) > value_limit
        if shortened:
            value = value[:value_limit] + "… [đã rút gọn]"
        line = f"{fact['label']}: {value}"
        if used + len(line) + bool(lines) > budget:
            break
        lines.append(line)
        supplied.append(fact | {"value": value, "value_truncated": fact.get("value_truncated", False) or shortened})
        used += len(line) + (1 if len(lines) > 1 else 0)
    return "\n".join(lines), supplied


def source_view(store, item, safe):
    """Separate a small source-card preview from bounded generation evidence."""
    facts, seen = [], set()
    limits = {"visited": 0, "omitted": 0}
    source_coverage = {"source_members_total": 0, "source_members_projected": 0}
    source_role = "reported_source_not_verified"
    def add(key, value, label=None, *, limit=8192, path=None):
        if value is not None and value != "" and value != []:
            text = scalar(value, limit=limit)
            if key in {"analyst_verdict", "disposition", "verdict"} and isinstance(value, str):
                text = {"benign": "Hoạt động hợp lệ", "malicious": "Có dấu hiệu tấn công",
                        "inconclusive": "Chưa đủ bằng chứng"}.get(value, text)
            fact = {"key": key, "label": label or LABELS.get(key, key.replace("_", " ")), "value": text,
                    "field_path": path or key, "reported_value": value[:limit] if isinstance(value, str) else value,
                    "value_truncated": len(str(value)) > limit}
            identity = (key, fact["label"], text, fact["field_path"])
            if identity not in seen:
                seen.add(identity)
                facts.append(fact)

    def alert(source, *, label="", path="normalized"):
        entities = source.get("entities") or {}
        for kind, key, title in (("hosts", "host", "Host"), ("users", "user", "Tài khoản"),
                                 ("ips", "ip", "IP được ghi nhận (chưa xác định hướng)"),
                                 ("domains", "domain", "Tên miền"), ("hashes", "hash", "Hash")):
            add(key, ", ".join(map(str, entities.get(kind, []))), label + title, path=f"{path}.entities.{kind}")
        stamp, timestamp_field = event_timestamp(source)
        if stamp:
            source_path = f"{path}.event_time" if timestamp_field == "normalized.event_time" else f"{path}.raw.{timestamp_field}"
            add("event_time", stamp.isoformat(), label + "Thời gian sự kiện", path=source_path)
            add("timestamp_source_field", timestamp_field, label + "Trường thời gian nguồn", path=source_path)
        else:
            add("event_time", "Chưa có timestamp sự kiện đáng tin cậy", label + "Thời gian sự kiện")
        raw = source.get("raw") or {}
        for command_path, value in command_fields(source).items():
            add("command", value, label + "Command được log ghi nhận", path=f"{path}.raw.{command_path}")
        selected = {"image", "parentimage", "processguid", "parentprocessguid", "action", "outcome", "success",
                    "destinationip", "sourceip", "srcip", "dstip", "bytessent", "message", "ip", "hashes", "hash", "domain"}
        for field, key, value in _fields(raw, path=f"{path}.raw", limits=limits):
            name = key_name(key)
            if name in selected:
                add(name, value, label + LABELS.get(name, name), path=field)

    with store._connect() as db:
        row = db.execute("SELECT r.*,a.normalized,c.status AS case_status,c.owner,c.disposition,c.resolution_note FROM runs r JOIN alerts a USING(alert_id) LEFT JOIN soc_cases c ON c.case_id=COALESCE(r.scope_case_id,a.case_id) WHERE r.run_id=?", (item.get("run_id"),)).fetchone() if item.get("run_id") else None
        run = dict(row) if row else {}
        if item["kind"] == "source_alert" and row:
            source_coverage.update(source_members_total=1, source_members_projected=1)
            alert(safe(json.loads(row["normalized"])))
            add("scope", "Trường do nguồn log báo cáo; không tự xác minh ý đồ, quyền hoặc thực thi thành công")
        elif item["kind"] == "case_state" and row:
            add("scope", "Snapshot điều tra case" if run.get("scope") == "case" else "Triage một alert")
            for key in ("case_status", "analysis_status", "review_status", "analyst_verdict"):
                add(key, run.get(key))
            if not run.get("analyst_verdict"):
                add("analyst_verdict", "Chưa có kết luận analyst")
            add("ai_verdict_unverified", run.get("ai_verdict"))
            if not run.get("ai_verdict"):
                add("ai_verdict_unverified", "Chưa có kết luận AI được chấp nhận")
            captured = db.execute("SELECT body FROM case_snapshots WHERE snapshot_id=?", (run.get("snapshot_id"),)).fetchone() if run.get("snapshot_id") else None
            if captured:
                snapshot = safe(json.loads(captured["body"]))
                add("snapshot_id", snapshot.get("snapshot_id"))
                add("snapshot_version", snapshot.get("version"))
                for key in ("total_alerts", "selected_alerts", "represented_alerts", "omitted_alerts", "omitted_behavior_groups"):
                    add(key, snapshot.get("coverage", {}).get(key))
                members = snapshot.get("alerts", [])
                source_coverage.update(source_members_total=len(members), source_members_projected=min(len(members), 200))
                for number, member in enumerate(members[:200], 1):
                    add("source_alert_id", member.get("alert_id"), f"Nguồn {number} · ID alert", path=f"snapshot.alerts[{number - 1}].alert_id")
                    alert(member.get("normalized", {}), label=f"Nguồn {number} · ", path=f"snapshot.alerts[{number - 1}].normalized")
                if len(members) > 200:
                    limits["omitted"] += len(members) - 200
                    add("scope", f"Projector giới hạn 200 / {len(members)} nguồn trong snapshot; không coi phần còn lại là không có dữ liệu")
            for key in ("owner", "disposition", "resolution_note"):
                add(key, run.get(key))
        elif item["kind"] == "ai_report" and row:
            source_role = "stored_ai_report_not_event_evidence"
            result = safe(json.loads(run["result"])) if run.get("result") else {}
            assessment = result.get("assessment") or {}
            add("scope", "Nội dung báo cáo AI đã lưu của đúng run; đây là nhận định được ghi nhận, không phải bằng chứng sự kiện đã xác minh")
            add("review_status", run.get("review_status"))
            add("ai_verdict_unverified", assessment.get("verdict", run.get("ai_verdict")), path="result.assessment.verdict")
            add("ai_summary_unverified", assessment.get("summary"), path="result.assessment.summary")
            for index, text in enumerate(assessment.get("recommendations") or []):
                add("ai_recommendations_unverified", text, path=f"result.assessment.recommendations[{index}]")
            add("attack_outcome_ai_unverified", assessment.get("attack_outcome"), "Kết quả theo báo cáo AI, chưa xác minh", path="result.assessment.attack_outcome")
            for index, reference in enumerate(assessment.get("evidence_refs") or []):
                add("report_evidence_reference", reference, "Nguồn mà báo cáo AI viện dẫn", path=f"result.assessment.evidence_refs[{index}]")
            add("scope", "Khuyến nghị là đề xuất đã lưu; không khẳng định công cụ hoặc thao tác đó đã được thực hiện")
        elif item["kind"] == "tool_execution_trace":
            data = first_object(item["body"])
            if row:
                # Read counts from their authoritative event rows. A 4K FTS
                # index copy can cut the leading JSON when many calls exist;
                # parsing that copy must never turn real work into zero calls.
                trace_rows = db.execute("""SELECT kind,status,node,
                    json_extract(data,'$.tool') AS tool,
                    json_extract(data,'$.observation.data_quality') AS quality
                    FROM events WHERE run_id=? AND kind IN
                    ('tool.started','tool.finished','tool.completed','policy.denied','tool.denied')
                    ORDER BY event_id""", (item["run_id"],)).fetchall()
                known = bool(db.execute("SELECT 1 FROM events WHERE run_id=? AND kind IN ('llm.started','tool.started','context.collected') LIMIT 1", (item["run_id"],)).fetchone())
                starts = [event for event in trace_rows if event["kind"] == "tool.started"]
                finishes = [event for event in trace_rows if event["kind"] in {"tool.finished", "tool.completed"}]
                def tool_name(event):
                    return str(event["tool"] or event["node"].removeprefix("tool_"))[:128]
                qualities = {}
                for event in finishes:
                    quality = event["quality"] or "unknown"
                    qualities[quality] = qualities.get(quality, 0) + 1
                data = {"recorded_tool_starts": len(starts), "recorded_tool_finishes": len(finishes),
                    "recorded_tools_started": [tool_name(event) for event in starts],
                    "recorded_completed_tools": list(dict.fromkeys(tool_name(event) for event in finishes if event["status"] == "completed")),
                    "recorded_denials": sum(event["status"] == "denied" for event in trace_rows),
                    "provenance_execution_known": known, "finish_data_qualities": qualities,
                    "completion_meaning": "Hoàn tất ghi nhận một lượt tool không chứng minh bằng chứng dùng được, cấp phép, thực thi trên host hoặc an toàn",
                    "zero_tool_statement": "Nhật ký của riêng run này không ghi nhận lượt tool điều tra; không kết luận về thực thi trên host hoặc các run khác" if known and not starts else "Thiếu nhật ký không chứng minh không có điều tra hoặc thực thi trên host"}
            add("scope", "Nhật ký của riêng phiên điều tra case" if item.get("run_scope") == "case" else "Nhật ký của riêng phiên triage alert")
            add("tool_calls", data.get("recorded_tool_starts", 0), "Lượt công cụ được ghi nhận")
            add("tool_finishes", data.get("recorded_tool_finishes", 0), "Lượt công cụ đã kết thúc")
            add("tools", ", ".join(data.get("recorded_tools_started", [])), "Công cụ đã gọi")
            add("completed_tools", ", ".join(data.get("recorded_completed_tools", [])), "Công cụ kết thúc với trạng thái hoàn tất")
            add("denied_tools", data.get("recorded_denials", 0), "Lượt công cụ bị từ chối")
            add("known", bool(data.get("provenance_execution_known")), "Có nhật ký thực thi để đối chiếu")
            for quality, count in data.get("finish_data_qualities", {}).items():
                add("quality_" + quality, f"{scalar(quality)} · {count}", "Chất lượng kết quả công cụ")
            add("scope", data.get("completion_meaning"), "Ý nghĩa hoàn tất")
            if data.get("provenance_execution_known") and not data.get("recorded_tool_starts"):
                add("zero_tool_statement", data.get("zero_tool_statement"), "Giới hạn nhật ký")
            add("scope", "Không phải bằng chứng lệnh đã chạy trên host; zero tool không chứng minh an toàn")
        elif item["kind"] == "evidence":
            evidence = db.execute("SELECT observation FROM evidence WHERE evidence_id=? AND run_id=?", (item.get("evidence_id"), item.get("run_id"))).fetchone()
            data = safe(json.loads(evidence["observation"])) if evidence else first_object(item["body"])
            for key in ("tool", "data_quality", "usable", "error_code"):
                add(key, data.get(key))
            if data.get("tool") == "source_alert":
                source_coverage.update(source_members_total=1, source_members_projected=1)
                alert(data.get("data") or {})
            else:
                source = data.get("data") or {}
                if data.get("tool") == "inspect_encoded_command":
                    add("scope", "Giải mã là biến đổi văn bản đã lưu; decoded_text không phải lệnh được công cụ thực thi trên host")
                if data.get("tool") in {"get_event_timeline", "get_related_events"}:
                    add("scope", "Timeline chỉ gồm các nguồn đã ingest; quan hệ tìm kiếm không chứng minh quan hệ nhân quả")
                if data.get("tool") == "get_process_chain":
                    add("scope", "Cây tiến trình được dựng từ các trường GUID có nguồn; phần thiếu hoặc unresolved không được suy đoán")
                # Preserve list-of-dicts and nested tool observations, including
                # findings[].decoded_text, events[].entities, nodes[].fields,
                # coverage and limitations. Field paths keep provenance clear.
                for path, key, value in _fields(source, path="observation.data", limits=limits):
                    title = LABELS.get(key, key.replace("_", " "))
                    relative = path.removeprefix("observation.data.")
                    add(key, value, f"{relative} · {title}", path=path)
                if data.get("tool") == "case_snapshot":
                    add("scope", "Dữ liệu nguồn nằm trong snapshot case; đây không phải một alert mới")
            add("scope", "Observation của công cụ; missing/no match không chứng minh benign")
        else:
            data = first_object(item["body"])
            if item["kind"] in {"reference", "playbook"}:
                for text in data.get("guidance", []):
                    add("guidance", text, "Hướng dẫn tham khảo")
                add("url", data.get("url"), "Nguồn tham khảo")
            elif item["kind"] in {"analyst_note", "analyst_review"}:
                source_role = "analyst_review_record" if item["kind"] == "analyst_review" else "analyst_investigation_note_not_a_verdict"
                # The FTS body is intentionally a short index excerpt and may
                # not contain a complete JSON object for a long analyst note.
                # Resolve the exact typed record rather than parsing a cut copy.
                document_id = item.get("document_id") or ""
                review_id = document_id.split(":review:", 1)[1] if ":review:" in document_id else None
                if item["kind"] == "analyst_review" and review_id:
                    review = db.execute("SELECT body,created_at FROM reviews WHERE review_id=? AND run_id=?", (review_id, item.get("run_id"))).fetchone()
                    if review:
                        data = {"review": safe(json.loads(review["body"])) | {"created_at": review["created_at"]}}
                elif item["kind"] == "analyst_note" and item.get("comment_id"):
                    note = db.execute("SELECT comment_id,body,display_name,created_at FROM case_comments WHERE comment_id=? AND case_id=?", (item["comment_id"], item.get("case_id"))).fetchone()
                    if note:
                        data = {"note": safe(dict(note))}
                value = data.get("note", data.get("review", {}))
                if isinstance(value, dict):
                    for key in ("analyst_verdict", "notes", "verdict", "body", "note", "analyst", "display_name", "created_at"):
                        add(key, value.get(key), limit=10000, path=("review." if item["kind"] == "analyst_review" else "note.") + key)
                else:
                    add("note", value)
                add("scope", "Nội dung analyst ghi nhận; ghi chú không tự thay thế phê duyệt")
    if not facts:
        add("scope", "Mở bản ghi gốc để đối chiếu; không có phần xem trước đủ tin cậy")
    # A short UI card and generation evidence serve different budgets. Preserve
    # all projected fields for generation until an explicit bounded budget is
    # reached, and report omissions instead of silently taking facts[:24].
    all_facts = safe(facts)
    generation_excerpt, generation_facts = _render(all_facts[:4096], 24000)
    excerpt, preview_facts = _render(all_facts[:24], 3200, value_limit=360)
    omitted_generation = len(all_facts) - len(generation_facts)
    omitted_preview = len(all_facts) - len(preview_facts)
    generation_truncated = bool(omitted_generation or limits["omitted"] or any(fact.get("value_truncated") for fact in generation_facts))
    preview_truncated = bool(omitted_preview or generation_truncated or any(fact.get("value_truncated") for fact in preview_facts))
    def member_counts(values):
        counts = {}
        for fact in values:
            match = re.match(r"snapshot\.alerts\[(\d+)\]", fact.get("field_path", ""))
            if match:
                counts[match[1]] = counts.get(match[1], 0) + 1
        return counts
    members_all, members_generation = member_counts(all_facts), member_counts(generation_facts)
    incomplete_members = set()
    for fact in generation_facts:
        match = re.match(r"snapshot\.alerts\[(\d+)\]", fact.get("field_path", ""))
        if match and fact.get("value_truncated"):
            incomplete_members.add(match[1])
    coverage = {**source_coverage, "projected_fields": len(all_facts),
                "generation_fields_supplied": len(generation_facts), "generation_fields_omitted": omitted_generation,
                "preview_fields_supplied": len(preview_facts), "preview_fields_omitted": omitted_preview,
                "generation_members_supplied": len(members_generation),
                "generation_members_complete": sum(members_generation.get(member) == count and member not in incomplete_members for member, count in members_all.items()),
                "generation_values_truncated": sum(bool(fact.get("value_truncated")) for fact in generation_facts),
                "bounded_branches_omitted": limits["omitted"], "projection_complete": not generation_truncated,
                "projection_scope": "Selected forensic alert fields or typed tool/review/report fields; credentials excluded"}
    return {"facts": preview_facts, "excerpt": excerpt, "excerpt_truncated": preview_truncated,
            "generation_facts": generation_facts, "generation_excerpt": generation_excerpt,
            "generation_excerpt_truncated": generation_truncated, "projection_coverage": coverage,
            "source_role": source_role, "source_time": item.get("source_time"), "facts_are_reported_not_verified": True}


# Curated reference facts are explanations, never host telemetry. No web request
# is made by the assistant: this small, reviewed entry is stored in the FTS index.
POWERSHELL_SERVICE_REFERENCE = {
    "document_id": "reference:powershell-get-service",
    "kind": "reference", "title": "PowerShell Get-Service: meaning and triage limits",
    "body": encode({
        "provenance": "Curated command reference, not evidence of execution or authorization",
        "url": "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-service?view=powershell-5.1",
        "guidance": [
            "Get-Service without parameters lists services on the local computer; it does not itself start or stop services.",
            "The command alone does not establish benign intent or malicious discovery. Compare the observed parent process, user, time and approved work.",
            "A plain Get-Service command has no encoded payload to decode. Only recommend decoding if encoded command/script content is actually observed.",
        ],
    }),
}


def observed_command_fields(raw):
    """Small, literal previews with exact field paths; never evaluate commands."""
    found = []
    # Share the investigator's bounded, credential-skipping field traversal.
    for path, value in command_fields({"raw": raw}).items():
        found.append({"field": path[-80:], "value": value[:160], "truncated": len(value) > 160})
        if len(found) >= 3:
            break
    while found and len(encode(found)) > 600:
        found.pop()
    return found
