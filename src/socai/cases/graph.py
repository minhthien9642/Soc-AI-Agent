from __future__ import annotations

import hashlib
import ipaddress
import json
import uuid

from socai.triage.evidence import command_fields, event_timestamp, host_identity, key_name, leaves


# Service identities run most processes; linking them would connect every alert on a host.
from socai.cases.pipeline import SERVICE_ACCOUNTS as SYSTEM_ACCOUNTS  # noqa: E402  (one definition of service identities)


def _ip(value):
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def _field(raw, *names):
    """First non-empty value of a named telemetry field anywhere in the event (names are key_name-normalised)."""
    wanted = set(names)
    for path, value in leaves(raw):
        if key_name(path.rsplit(".", 1)[-1]) in wanted and isinstance(value, (str, int)) and not isinstance(value, bool) and str(value).strip():
            return str(value).strip()[:1024]
    return None


def case_graph(store, case_id, *, limit=80):
    limit = max(1, min(200, int(limit)))
    with store._connect() as db:
        case = db.execute("SELECT * FROM soc_cases WHERE case_id=?", (case_id,)).fetchone()
        if case is None:
            raise KeyError(case_id)
        total = db.execute("SELECT COUNT(*) FROM case_members WHERE case_id=?", (case_id,)).fetchone()[0]
        rows = db.execute("""SELECT a.alert_id,a.normalized,a.created_at,r.run_id,r.priority,r.analysis_status,r.ai_verdict,r.review_status
            FROM case_members m JOIN alerts a USING(alert_id) JOIN runs r USING(alert_id)
            WHERE m.case_id=? AND r.scope='alert' AND r.revision=(SELECT MAX(n.revision) FROM runs n WHERE n.alert_id=a.alert_id AND n.scope='alert')
            ORDER BY COALESCE(julianday(json_extract(a.normalized,'$.event_time')),julianday(a.created_at)) DESC,a.alert_id DESC LIMIT ?""", (case_id, limit)).fetchall()
    nodes, edges, times, process_links, reported_parents = {}, {}, [], [], []

    def identifier(kind, value):
        return kind + ":" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]

    def add(kind, value, label, alert_id=None, **extra):
        node_id = identifier(kind, value)
        if node_id not in nodes:
            nodes[node_id] = {"id": node_id, "type": kind, "label": str(label)[:160], "source_alert_ids": [], **extra}
        if alert_id and alert_id not in nodes[node_id]["source_alert_ids"]:
            nodes[node_id]["source_alert_ids"].append(alert_id)
        role = (extra.get("details") or {}).get("role")
        if role:
            # An address first seen as a plain entity learns whether it was the source or the destination of a session.
            details = nodes[node_id].setdefault("details", {})
            details["role"] = role if details.get("role") in (None, role) else "source_and_destination"
        return node_id

    def link(source, target, relation, label, alert_id, provenance="reported_telemetry"):
        edge_id = identifier("edge", source + "|" + target + "|" + relation)
        if edge_id not in edges:
            edges[edge_id] = {"id": edge_id, "source": source, "target": target, "relation": relation,
                "label": label, "provenance": provenance, "source_alert_ids": []}
        if alert_id not in edges[edge_id]["source_alert_ids"]:
            edges[edge_id]["source_alert_ids"].append(alert_id)

    case_node = add("case", case_id, case["title"], priority=case["priority"], status=case["status"], details={"case_id": case_id, "owner": case["owner"]})
    for row in rows:
        record = dict(row)
        normalized = json.loads(record.pop("normalized"))
        alert_id = record["alert_id"]
        stamp, time_field = event_timestamp(normalized)
        if stamp:
            times.append(stamp.isoformat())
        entity = normalized.get("entities") or {}
        alert = add("alert", alert_id, normalized.get("title") or "Alert", alert_id,
            priority=row["priority"], status=row["analysis_status"], event_time=stamp.isoformat() if stamp else None,
            details={**record, "source_system": normalized.get("source_system"), "event_time_field": time_field,
                     "source_event_id": normalized.get("source_event_id"), "event_time": stamp.isoformat() if stamp else None})
        link(case_node, alert, "contains", "Thuộc case", alert_id, "case_membership")
        host_key = host_identity(normalized)
        raw_agent = normalized.get("raw", {}).get("agent", {})
        reporter_name = raw_agent.get("name") if isinstance(raw_agent, dict) else None
        alert_nodes = {}
        for kind, plural, relation, label in (("host", "hosts", "reported_on", "Thiết bị"),
            ("user", "users", "reported_account", "Tài khoản"), ("ip", "ips", "reported_ip", "IP trong event")):
            for value in entity.get(plural, [])[:8]:
                if not isinstance(value, str) or not value.strip():
                    continue
                # User and host names are scoped to the reporting environment;
                # an IP is an observable, never an inferred network connection.
                entity_key = (str(normalized.get("source_system")) + "|" if kind != "ip" else "") + value.casefold()
                if kind == "host" and host_key:
                    reporter_match = isinstance(reporter_name, str) and value.casefold() == reporter_name.casefold()
                    named_host_match = host_key.startswith("host:") and value.casefold() == host_key[5:]
                    if reporter_match or named_host_match or len(entity.get("hosts", [])) == 1:
                        entity_key = host_key
                item = add(kind, entity_key, value, alert_id, details={"value": value, "source_system": normalized.get("source_system")})
                link(alert, item, relation, label, alert_id)
                alert_nodes.setdefault(kind, []).append((item, value, entity_key))
        containers, conflicts = {}, set()
        for field, value in leaves(normalized.get("raw", {})):
            name = key_name(field.rsplit(".", 1)[-1])
            if name in {"image", "processguid", "parentprocessguid", "parentimage"} and isinstance(value, str):
                prefix = field.rpartition(".")[0]
                fields_in_group = containers.setdefault(prefix, {})
                if name in fields_in_group and fields_in_group[name] != value[:1024]:
                    conflicts.add(prefix)
                fields_in_group.setdefault(name, value[:1024])
        process_groups = [(prefix, fields) for prefix, fields in containers.items() if fields.get("image") or fields.get("processguid")]
        prefix, fields = process_groups[0] if process_groups else ("", {})
        def guid(value):
            try:
                parsed = uuid.UUID((value or "").strip().strip("{}"))
                return str(parsed) if parsed.int else None
            except (ValueError, TypeError, AttributeError):
                return None
        process_guid = guid(fields.get("processguid")) if prefix not in conflicts else None
        parent_guid = guid(fields.get("parentprocessguid")) if prefix not in conflicts else None
        if fields.get("image") or process_guid:
            process_key = (host_key + "|" + process_guid) if host_key and process_guid else alert_id
            commands = [(field, value) for field, value in command_fields(normalized).items() if field.rpartition(".")[0] == prefix][:3]
            process = add("process", process_key, fields.get("image") or process_guid, alert_id,
                details={"image": fields.get("image"), "process_guid": process_guid, "parent_process_guid": parent_guid,
                    "command_fields": [{"field": field, "value": value[:3200], "truncated": len(value)>3200} for field, value in commands],
                    "observation": "reported process fields", "source_field_group": prefix,
                    "process_groups_present": len(process_groups), "process_groups_in_node": 1,
                    "conflicting_identifiers": prefix in conflicts})
            link(alert, process, "reported_process", "Tiến trình ghi nhận", alert_id)
            process_links.append((host_key, process_guid, parent_guid, process, alert_id))
            if fields.get("parentimage") and prefix not in conflicts:
                reported_parents.append((host_key, parent_guid, fields["parentimage"], process, alert_id))
        else:
            process = None
        # Relations stated by this one event's own fields. Each edge names the field family it comes from.
        raw = normalized.get("raw", {})
        hosts_here = [node for node, _, key in alert_nodes.get("host", []) if key == host_key] or [node for node, _, _ in alert_nodes.get("host", [])][:1]
        host_node = hosts_here[0] if hosts_here else None
        actor = process or host_node
        destination = _ip(_field(raw, "destinationip", "dstip", "destip") or "")
        if destination and actor:
            port = _field(raw, "destinationport", "dstport")
            target = add("ip", destination.casefold(), destination, alert_id, details={"value": destination, "role": "destination"})
            link(actor, target, "connected_to", "Kết nối tới" + (f" :{port}" if port else ""), alert_id, "observed_network")
        file_path = _field(raw, "filepath", "targetfilename")
        if file_path and actor:
            target = add("file", (host_key or alert_id) + "|" + file_path.casefold(), file_path, alert_id, details={"path": file_path, "observation": "reported file field"})
            link(actor, target, "wrote_file", "Tạo / ghi file", alert_id, "observed_file")
        source = _ip(_field(raw, "sourceip", "srcip", "ipaddress") or "")
        if source and host_node and not destination:
            origin = add("ip", source.casefold(), source, alert_id, details={"value": source, "role": "source"})
            link(origin, host_node, "source_of", "Truy cập từ", alert_id, "observed_source")
        if process:
            for user_node, value, _ in alert_nodes.get("user", []):
                if value.strip().casefold() not in SYSTEM_ACCOUNTS:
                    link(user_node, process, "ran_process", "Chạy tiến trình", alert_id)
    observed_processes = {(host, guid): process for host, guid, _, process, _ in process_links if host and guid}
    for host, _, parent_guid, process, alert_id in process_links:
        parent = observed_processes.get((host, parent_guid)) if host and parent_guid else None
        if parent and parent != process:
            link(parent, process, "parent_process_guid", "Parent GUID", alert_id, "observed_process_guid")
    # A parent named only in the child's own event (not itself observed in this case) is still drawn, marked as reported.
    for host, parent_guid, parent_image, process, alert_id in reported_parents:
        if host and parent_guid and (host, parent_guid) in observed_processes:
            continue
        key = (host + "|" + parent_guid) if host and parent_guid else alert_id + "|parent|" + parent_image.casefold()
        parent = add("process", key, parent_image, alert_id, details={"image": parent_image, "process_guid": parent_guid,
            "observation": "parent named in the child event; not itself observed in this case"})
        if parent != process:
            link(parent, process, "parent_process", "Khởi chạy", alert_id, "reported_parent_fields")
    # Every relationship is backed by a supplied case member. Raw events and
    # execution traces are intentionally absent from this analyst read model.
    return {"case_id": case_id, "nodes": list(nodes.values()), "edges": list(edges.values()),
        "coverage": {"total_alerts": total, "selected_alerts": len(rows), "omitted_alerts": max(0, total-len(rows)), "truncated": len(rows)<total},
        "time_range": {"first": min(times) if times else None, "last": max(times) if times else None},
        "scope": "Reported case evidence; relationships are not proof of successful execution, compromise or a causal attack chain"}
