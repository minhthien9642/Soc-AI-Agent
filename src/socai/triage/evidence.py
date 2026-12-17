from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta, timezone

from socai.storage.store import _entity_input


SCAN_LIMIT = 500
MAX_COMMAND_CHARS = 32768
MAX_DECODED_BYTES = 12288
MAX_DECODED_CHARS = 8192
PROCESS_FIELDS = {
    "processguid", "parentprocessguid", "processid", "parentprocessid", "image",
    "parentimage", "commandline", "parentcommandline", "pid", "ppid", "executable",
}
COMMAND_FIELDS = {"commandline", "parentcommandline", "scriptblocktext", "scriptblock", "command", "encodedcommand"}
REFERENCE_PATTERN = re.compile(r"(?i)(?<![A-Za-z0-9])(?:CVE-\d{4}-\d{4,12}|T\d{4}(?:\.\d{3})?)(?![A-Za-z0-9.])")


def key_name(value):
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def leaves(value, path="", *, max_leaves=4000):
    """Skip credential fields and cap hostile nesting/list traversal before collecting text."""
    count = 0
    def walk(item, item_path, depth):
        nonlocal count
        if depth > 12 or count >= max_leaves:
            return
        if isinstance(item, dict):
            for key, child in list(item.items())[:500]:
                name = key_name(key)
                if name in {"password", "passwd", "pwd", "secret", "token", "authorization", "cookie", "privatekey"} or name.endswith(("apikey", "password", "secret", "accesstoken", "refreshtoken")):
                    continue
                child_path = f"{item_path}.{key}" if item_path else str(key)
                yield from walk(child, child_path[:2048], depth + 1)
        elif isinstance(item, list):
            for index, child in enumerate(item[:100]):
                yield from walk(child, f"{item_path}[{index}]", depth + 1)
        elif isinstance(item, (str, int, float)) and not isinstance(item, bool):
            count += 1
            yield item_path, item
    yield from walk(value, path, 0)


def parse_time(value, *, utc_field=False):
    if not isinstance(value, str) or len(value) > 80:
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            if not utc_field:
                return None
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def event_timestamp(normalized):
    if parsed := parse_time(normalized.get("event_time")):
        return parsed, "normalized.event_time"
    # Microsoft defines Sysmon UtcTime and Windows SystemTime as UTC. Other
    # timezone-less timestamps remain unknown rather than assuming machine TZ.
    for path, value in leaves(normalized.get("raw", {})):
        if key_name(path.rsplit(".", 1)[-1]) in {"utctime", "systemtime"}:
            if parsed := parse_time(value, utc_field=True):
                return parsed, path
    return None, None


def host_identity(normalized):
    raw = normalized.get("raw", {})
    agent = raw.get("agent", {}) if isinstance(raw, dict) else {}
    if isinstance(agent, dict) and isinstance(agent.get("id"), (str, int)) and not isinstance(agent.get("id"), bool):
        agent_id = str(agent["id"]).strip()
        if agent_id and len(agent_id) <= 256:
            return f"{normalized['source_system']}:agent:{agent_id}"
    for path, value in leaves(raw):
        if key_name(path.rsplit(".", 1)[-1]) in {"computer", "computername"} and isinstance(value, str) and value.strip():
            return "host:" + value.strip().casefold()
    hosts = normalized.get("entities", {}).get("hosts", [])
    if len(hosts) == 1 and isinstance(hosts[0], str) and hosts[0].strip():
        return "host:" + hosts[0].strip().casefold()
    return None


def provenance(record):
    normalized = record["normalized"]
    stamp, field = event_timestamp(normalized)
    return {"alert_id": record.get("alert_id"), "source_system": normalized["source_system"],
            "source_event_id": normalized.get("source_event_id"),
            "event_time": stamp.isoformat() if stamp else None,
            "timestamp_source_field": field, "host_identity": host_identity(normalized)}


def candidate_records(store, run_id, *, same_host=False):
    """Read at most 500 ingested alerts; no access to a nonexistent SIEM index."""
    if scoped := getattr(store, "scoped_records", None):
        return scoped(run_id, same_host=same_host)
    current = store.get_run(run_id)
    if current is None:
        raise KeyError(run_id)
    wanted = {(kind, str(value).casefold()) for kind, values in current["normalized"]["entities"].items() for value in values}
    host = host_identity(current["normalized"])
    records = [current]
    with store._connect() as db:
        rows = db.execute("SELECT alert_id,normalized,created_at FROM alerts WHERE alert_id<>? ORDER BY created_at DESC LIMIT ?", (current["alert_id"], SCAN_LIMIT)).fetchall()
    for row in rows:
        normalized = json.loads(row["normalized"])
        other_host = host_identity(normalized)
        entities = {(kind, str(value).casefold()) for kind, values in normalized["entities"].items() for value in values}
        matched = bool(host and host == other_host) if same_host else bool((host and host == other_host) or wanted & entities)
        if matched:
            records.append({"alert_id": row["alert_id"], "normalized": normalized, "created_at": row["created_at"]})
    return records, len(rows)


def event_timeline(store, run_id, *, limit=20, window_minutes=60):
    records, scanned = candidate_records(store, run_id)
    anchor, _ = event_timestamp(records[0]["normalized"])
    timed, unknown, excluded = [], [], 0
    for record in records:
        normalized = record["normalized"]
        stamp, _ = event_timestamp(normalized)
        item = {**provenance(record), "title": normalized["title"], "priority": normalized["priority"],
                "entities": normalized["entities"], "is_current_alert": record["alert_id"] == records[0]["alert_id"]}
        if stamp is None:
            unknown.append(item)
        elif anchor is not None and abs(stamp - anchor) > timedelta(minutes=window_minutes):
            excluded += 1
        else:
            timed.append(item)
    timed.sort(key=lambda item: (item["event_time"], item["alert_id"]))
    return {"events": timed[:limit], "events_without_usable_time": unknown[:limit],
            "current_alert_id": records[0]["alert_id"],
            "anchor_event_time": anchor.isoformat() if anchor else None,
            "window_minutes": window_minutes, "window_applied": anchor is not None,
            "window_excluded_count": excluded, "matching_event_count": len(timed),
            "missing_time_count": len(unknown), "truncated": len(timed) > limit or len(unknown) > limit,
            "coverage": {"source": "local_ingested_alerts", "candidate_scan_limit": SCAN_LIMIT,
                         "candidate_rows_scanned": scanned, "not_a_full_siem_search": True},
            "limitations": ["Related entities indicate investigation leads, not causal relationships.",
                            "Missing or timezone-less timestamps are listed separately; ingestion time is never substituted for event time.",
                            "A missing anchor timestamp means the requested time window could not be applied."]}


def _guid(value):
    if not isinstance(value, str) or len(value) > 50:
        return None
    try:
        identifier = uuid.UUID(value.strip().strip("{}"))
        return str(identifier) if identifier.int else None
    except ValueError:
        return None


def process_chain(store, run_id):
    records, scanned = candidate_records(store, run_id, same_host=True)
    fields, nodes, references, bounded = [], {}, [], False
    for record in records:
        source = provenance(record)
        observed = {}
        for path, value in leaves(record["normalized"].get("raw", {})):
            name = key_name(path.rsplit(".", 1)[-1])
            if name in PROCESS_FIELDS:
                cleaned = str(_entity_input(str(value)))[:8000]
                if len(fields) < 100:
                    fields.append({"field": path, "value": cleaned, **source})
                # Use one actual process GUID from a single object, not unrelated
                # nested process records in the same arbitrary JSON envelope.
                parent = path.rsplit(".", 1)[0] if "." in path else ""
                observed.setdefault(parent, {})[name] = {"value": cleaned, "field": path}
        for group in list(observed.values())[:100]:
            guid = _guid(group.get("processguid", {}).get("value"))
            host = source["host_identity"]
            if not guid or not host:
                continue
            node_id = f"{host}|{guid}"
            if node_id not in nodes and len(nodes) >= 100:
                bounded = True
                continue
            node = nodes.setdefault(node_id, {"node_id": node_id, "process_guid": guid, "host_identity": host, "observations": []})
            if len(node["observations"]) < 5:
                node["observations"].append({"fields": group, **source})
            else:
                bounded = True
            parent_guid = _guid(group.get("parentprocessguid", {}).get("value"))
            if parent_guid:
                references.append({"parent_node_id": f"{host}|{parent_guid}", "child_node_id": node_id,
                                   "parent_process_guid": parent_guid, "child_process_guid": guid,
                                   "source_field": group["parentprocessguid"]["field"], **source})
    edges, unresolved, seen = [], [], set()
    for ref in references:
        pair = ref["parent_node_id"], ref["child_node_id"]
        if pair in seen:
            continue
        seen.add(pair)
        if ref["parent_node_id"] in nodes and ref["parent_node_id"] != ref["child_node_id"]:
            edges.append({**ref, "relation": "observed_parent_process_guid"})
        else:
            unresolved.append({**ref, "reason": "self_reference" if pair[0] == pair[1] else "parent_process_event_not_ingested"})
    return {"observed_process_fields": fields, "nodes": list(nodes.values()), "edges": edges[:100],
            "unresolved_parent_references": unresolved[:100], "complete_tree_available": False,
            "bounded": bounded or len(edges) > 100 or len(unresolved) > 100,
            "reconstruction_method": "Exact ProcessGUID/ParentProcessGUID equality on the same observed host identity; no PID or name-based guesses",
            "coverage": {"source": "local_ingested_alerts", "candidate_scan_limit": SCAN_LIMIT,
                         "candidate_rows_scanned": scanned, "matching_host_events": len(records)},
            "limitations": "The reconstructed graph is partial. Missing GUIDs, unknown hosts and missing parent events remain explicit; no complete ancestry is claimed."}


POWERSHELL_BASE64 = re.compile(r"(?i)(?:^|\s)[-/](?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[\"']?([A-Za-z0-9+/]{8,32768}={0,2})(?![A-Za-z0-9+/=])")
FROM_BASE64 = re.compile(r"(?i)FromBase64String\s*\(\s*[\"']([A-Za-z0-9+/]{8,32768}={0,2})[\"']\s*\)")
SHELL_BASE64 = re.compile(r"(?i)\b(?:echo|printf)\s+[\"']?([A-Za-z0-9+/]{8,32768}={0,2})[\"']?\s*\|\s*base64\s+(?:-d|--decode)\b")


def command_fields(normalized):
    return {path: value for path, value in leaves(normalized.get("raw", {}))
            if isinstance(value, str) and key_name(path.rsplit(".", 1)[-1]) in COMMAND_FIELDS}


def inspect_command(record, field=None):
    source = provenance(record)
    commands = command_fields(record["normalized"])
    if field is not None:
        commands = {field: commands[field]}
    results, bounded, seen = [], len(commands) > 20, set()
    for path, command in list(commands.items())[:20]:
        if len(command) > MAX_COMMAND_CHARS:
            bounded = True
        text = command[:MAX_COMMAND_CHARS]
        matches = [(item.group(1), "utf-16-le", "powershell_encoded_command") for item in POWERSHELL_BASE64.finditer(text)]
        matches += [(item.group(1), None, "dotnet_from_base64_string") for item in FROM_BASE64.finditer(text)]
        matches += [(item.group(1), "utf-8", "shell_base64_decode") for item in SHELL_BASE64.finditer(text)]
        if key_name(path.rsplit(".", 1)[-1]) == "encodedcommand" and re.fullmatch(r"[A-Za-z0-9+/]{8,32768}={0,2}", text.strip()):
            matches.append((text.strip(), "utf-16-le", "explicit_encoded_command_field"))
        for encoded, preferred, method in matches:
            marker = (path, encoded)
            if marker in seen:
                continue
            seen.add(marker)
            if len(results) >= 10:
                bounded = True
                break
            item = {"source_field": path, "source_command_sha256": hashlib.sha256(command.encode()).hexdigest(),
                    "method": method, "encoded_chars": len(encoded), "executed": False, **source}
            if len(encoded) > 16384:
                results.append({**item, "status": "encoded_size_exceeded", "decoded_text": None})
                bounded = True
                continue
            try:
                raw = base64.b64decode(encoded, validate=True)
            except (binascii.Error, ValueError):
                results.append({**item, "status": "invalid_base64", "decoded_text": None})
                continue
            if len(raw) > MAX_DECODED_BYTES:
                results.append({**item, "status": "decoded_size_exceeded", "decoded_text": None})
                bounded = True
                continue
            encodings = [preferred] if preferred else ["utf-8", "utf-16-le"]
            decoded, used = None, None
            for encoding in encodings:
                try:
                    candidate = raw.decode(encoding)
                    # Preserve newlines, but do not present binary data as script.
                    if candidate and sum(char.isprintable() or char in "\r\n\t" for char in candidate) / len(candidate) >= 0.9:
                        decoded, used = candidate, encoding
                        break
                except UnicodeError:
                    continue
            results.append({**item, "decoded_sha256": hashlib.sha256(raw).hexdigest(), "decoded_bytes": len(raw),
                            "status": "decoded" if decoded is not None else "binary_or_unknown_encoding",
                            "encoding": used, "decoded_text": _entity_input(decoded[:MAX_DECODED_CHARS]) if decoded is not None else None,
                            "decoded_text_truncated": decoded is not None and len(decoded) > MAX_DECODED_CHARS})
    return {"commands_inspected": min(len(commands), 20), "findings": results, "bounded": bounded,
            "max_decodings": 10, "recursive_decoding": False, "executed": False,
            "derived_from_observed_text": True, "is_event_evidence": False,
            "limitations": "Decoded text is untrusted derived content. Decoding neither executes it nor proves intent, successful execution, authorization or compromise."}


def observed_references(normalized):
    result = {}
    for path, value in leaves(normalized.get("raw", {})):
        if not isinstance(value, str):
            continue
        for match in REFERENCE_PATTERN.finditer(_entity_input(value)):
            fields = result.setdefault(match.group(0).upper(), [])
            if path not in fields and len(fields) < 20:
                fields.append(path)
    return result


URL_FIELDS = {"url", "urloriginal", "uri", "requesturi", "request", "path"}
def is_url_field(path):
    """url, request_uri, or ECS url.original."""
    parts = path.split(".")
    return key_name(parts[-1]) in URL_FIELDS or key_name("".join(parts[-2:])) in URL_FIELDS


SQL_SYNTAX = [
    ("quote_breakout", re.compile(r"""['"`]\s*(?:\)|;|--|#|/\*|\b(?:or|and|union|select|order|group)\b)""", re.I)),
    ("comment_terminator", re.compile(r"(?:--[\s+-]|--$|#\s*$|/\*)")),
    ("union_select_columns", re.compile(r"\bunion\b[\s+]+(?:all[\s+]+)?select\b[\s+]*(?:null|\d+|[\w$.()]+[\s+]*,|\*|[\w$.()]+[\s+]+from\b)", re.I)),
    ("tautology", re.compile(r"""(?:['"]?\s*\b(?:or|and)\b\s*['"]?\w+['"]?\s*=\s*['"]?\w+)""", re.I)),
    ("time_or_error_function", re.compile(r"\b(?:sleep|benchmark|pg_sleep|waitfor[\s+]+delay|extractvalue|updatexml)\s*\(", re.I)),
    ("schema_probe", re.compile(r"\b(?:information_schema|sysobjects|pg_catalog|sqlite_master)\b|\b(?:user|version|database)\(\)", re.I)),
    ("stacked_statement", re.compile(r";\s*(?:select|drop|insert|update|delete|exec)\b", re.I)),
]
SQL_KEYWORDS = re.compile(r"\b(?:select|union|drop|table|insert|delete|update|from|where|null|join)\b", re.I)
TRAVERSAL = re.compile(r"(?:\.\.[/\\]|%2e%2e(?:%2f|%5c|/|\\))", re.I)
SENSITIVE_TARGET = re.compile(r"(?:etc/(?:passwd|shadow|hosts)|\.env\b|id_rsa|boot\.ini|win\.ini|web\.config|\.git/config|\.htpasswd)", re.I)


def inspect_web_request(record):
    """Deterministic URL parameter analysis: exploit syntax vs. ordinary words. Nothing is fetched."""
    from urllib.parse import parse_qsl, unquote_plus, urlsplit
    source = provenance(record)
    urls = {path: value for path, value in leaves(record["normalized"].get("raw", {}))
            if isinstance(value, str) and is_url_field(path) and ("/" in value or "?" in value)}
    findings = []
    for path, url in list(urls.items())[:5]:
        url = url[:4096]
        parts = urlsplit(url if "://" in url else "http://local" + (url if url.startswith("/") else "/" + url))
        values = [("<path>", unquote_plus(parts.path))] + [(name, value) for name, value in parse_qsl(parts.query, keep_blank_values=True)]
        for name, value in values[:30]:
            syntax = [label for label, pattern in SQL_SYNTAX if pattern.search(value)]
            keywords = sorted({word.lower() for word in SQL_KEYWORDS.findall(value)})
            traversal = bool(TRAVERSAL.search(value))
            target = SENSITIVE_TARGET.search(value)
            words = re.findall(r"[A-Za-z]{2,}", value)
            natural = len(words) >= 3 and not syntax and not re.search(r"""['"`;()=<>*\\]""", value)
            if syntax or traversal or keywords:
                findings.append({"field": path, "parameter": name, "value": value[:300], "sql_syntax_markers": syntax,
                                 "sql_keywords": keywords, "path_traversal": traversal,
                                 "sensitive_target": target.group(0) if target else None,
                                 "natural_language_text": natural})
    if any(item["sql_syntax_markers"] or item["path_traversal"] for item in findings):
        reading = "exploit_syntax_present"
    elif findings:
        reading = "keywords_without_exploit_syntax"
    else:
        reading = "no_injection_or_traversal_markers"
    return {**source, "url_fields": list(urls)[:5], "findings": findings[:20], "reading": reading,
            "limitations": ["Syntax markers describe the request text only; they do not show the server executed it or was affected.",
                            "keywords_without_exploit_syntax means SQL words appear without quotes, comments, operators or column lists that a working injection needs."]}
