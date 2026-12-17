from __future__ import annotations

import json
import re

LEVELS = ("critical", "high", "medium", "low", "informational")
# ECS path in the matched log -> flat alert key used by store.normalize / evidence tools.
FIELD_MAP = [
    ("host.name", "hostname"), ("user.name", "user"), ("source.ip", "source_ip"), ("destination.ip", "destination_ip"),
    ("destination.port", "destination_port"), ("process.command_line", "commandLine"), ("process.executable", "image"),
    ("process.name", "process_name"), ("process.parent.name", "parentImage"), ("process.parent.command_line", "parentCommandLine"),
    # Sysmon process GUIDs: lets the case pipeline join alerts of different rules on one process chain (same_host_process_guid).
    ("process.entity_id", "processGuid"), ("process.parent.entity_id", "parentProcessGuid"),
    ("file.path", "file_path"), ("file.hash.sha256", "file_hash_sha256"), ("url.original", "url"),
    ("http.request.method", "http_method"), ("http.response.status_code", "http_status"), ("user_agent.original", "user_agent"),
    ("event.action", "action"), ("event.outcome", "result"), ("event.category", "event_category"), ("event.code", "event_code"),
    # Decisive fields of non-process Windows events (Sysmon 10 LSASS access, 11 file create, 13 registry, 4624/4625 logon).
    ("winlog.event_data.TargetImage", "target_image"), ("winlog.event_data.GrantedAccess", "granted_access"),
    ("winlog.event_data.TargetFilename", "target_filename"), ("winlog.event_data.TargetObject", "registry_key"),
    ("winlog.event_data.LogonType", "logon_type"), ("winlog.event_data.IpAddress", "logon_source_ip"),
    # What the event did, for the event types whose behavior is not a command line: process access (10), remote thread
    # (8), image load (7), pipes (17/18), DNS (22), registry values (13), services (7045/4697), scheduled tasks (4698),
    # audit-policy changes (4719), object access (4663) and PowerShell script blocks (4104).
    ("winlog.event_data.SourceImage", "source_image"), ("winlog.event_data.CallTrace", "call_trace"),
    ("winlog.event_data.StartModule", "start_module"), ("winlog.event_data.ImageLoaded", "image_loaded"),
    ("winlog.event_data.PipeName", "pipe_name"), ("winlog.event_data.QueryName", "dns_query"),
    ("winlog.event_data.EventType", "registry_event_type"), ("winlog.event_data.Details", "registry_value"),
    ("winlog.event_data.ServiceName", "service_name"), ("winlog.event_data.ImagePath", "service_image_path"),
    ("winlog.event_data.ServiceFileName", "service_file_name"), ("winlog.event_data.TaskName", "task_name"),
    ("winlog.event_data.TaskContent", "task_content"), ("winlog.event_data.AuditPolicyChanges", "audit_policy_changes"),
    ("winlog.event_data.SubcategoryGuid", "audit_subcategory"), ("winlog.event_data.ObjectName", "object_name"),
    ("winlog.event_data.AccessMask", "access_mask"), ("winlog.event_data.ScriptBlockText", "script_block_text"),
    ("winlog.event_data.TargetUserName", "target_user"),
    ("message", "message"),
]


# Sigma logsource category -> the Windows event IDs it describes (Sysmon IDs, plus the Security-log equivalents).
# Security Analytics 3.9 drops the logsource when it compiles a rule, so "Executable in ADS" (Sysmon 15 only) matches
# every process-creation event that carries an IMPHASH, and process-creation rules match file/registry events of the
# same image. The connector restores the constraint before an alert is raised.
LOGSOURCE_EVENT_IDS = {
    "process_creation": {1, 4688}, "process_termination": {5, 4689}, "network_connection": {3, 5156}, "file_change": {2},
    "file_event": {11}, "file_delete": {23, 26}, "file_access": {4663}, "file_rename": {11},
    "registry_add": {12}, "registry_delete": {12}, "registry_event": {12, 13, 14}, "registry_set": {13}, "registry_rename": {14},
    "image_load": {7}, "driver_load": {6}, "process_access": {10}, "create_remote_thread": {8}, "raw_access_thread": {9},
    "create_stream_hash": {15}, "pipe_created": {17, 18}, "wmi_event": {19, 20, 21}, "dns_query": {22}, "clipboard_capture": {24},
    "process_tampering": {25}, "sysmon_status": {4, 16}, "sysmon_error": {255},
    "ps_script": {4104}, "ps_module": {4103}, "ps_classic_start": {400}, "ps_classic_provider_start": {600}, "ps_classic_script": {800},
}


def logsource_category(rule_text):
    """The Sigma logsource category of a rule's YAML text, or None."""
    block = re.search(r"(?ms)^logsource:\s*\n((?:[ \t]+.*\n?)+)", str(rule_text or ""))
    category = re.search(r"(?m)^\s+category:\s*['\"]?([\w-]+)", block.group(1)) if block else None
    return category.group(1).lower() if category else None


def matches_logsource(category, document):
    """True unless the document is a Windows event whose ID the rule's logsource category excludes."""
    allowed = LOGSOURCE_EVENT_IDS.get(category or "")
    if not allowed:
        return True
    event_id = _get(document, "winlog.event_id") or _get(document, "event.code")
    try:
        return int(event_id) in allowed
    except (TypeError, ValueError):
        return True                          # not a Windows event: nothing to restore


def _get(document, path):
    current = document
    for part in path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, dict) and path in current:  # literal dotted key
            return current[path]
        else:
            return None
    if isinstance(current, list):
        current = current[0] if len(current) == 1 else current
    return current if not isinstance(current, dict) else None


def rule_level(query, rules=None):
    """Severity of the rule behind a finding query: the rule cache first, then a level tag."""
    rule = (rules or {}).get(query.get("id"))
    if rule and rule.get("level") in LEVELS:
        return rule["level"]
    for tag in query.get("tags") or []:
        if str(tag).lower() in LEVELS:
            return str(tag).lower()
    return "medium"


def finding_documents(finding):
    """Documents embedded in a finding (document_list), parsed; [] when the API omitted them."""
    documents = []
    for item in finding.get("document_list") or []:
        if not item.get("found", True):
            continue
        body = item.get("document")
        if isinstance(body, str):
            try:
                body = json.loads(body)
            except ValueError:
                continue
        if isinstance(body, dict):
            documents.append({"index": item.get("index") or finding.get("index"), "id": item.get("id"), "source": body})
    return documents


def envelopes(finding, documents, *, rules=None, detector_type=None):
    """One envelope per matched document and rule; source_event_id (index, document, rule) makes re-polling and re-scanning idempotent."""
    results = []
    queries = finding.get("queries") or [{}]
    for document in documents:
        source = document["source"]
        for query in queries:
            level = rule_level(query, rules)
            alert = {"timestamp": _get(source, "@timestamp") or finding.get("timestamp"),
                     "title": (rules or {}).get(query.get("id"), {}).get("title") or query.get("name") or "Security Analytics finding",
                     "severity": level, "detection_id": query.get("id"),
                     "sigma_rule": {"id": query.get("id"), "title": query.get("name"), "level": level,
                                    "tags": [tag for tag in query.get("tags") or [] if str(tag).lower() not in LEVELS]},
                     "finding": {"id": finding.get("id"), "detector_id": finding.get("detectorId") or finding.get("detector_id"),
                                 "detector_type": detector_type, "index": document["index"], "related_doc_ids": [document["id"]],
                                 "finding_time": finding.get("timestamp")}}
            for path, key in FIELD_MAP:
                value = _get(source, path)
                if value not in (None, "", []):
                    alert[key] = value
            # One log document matched by one rule is one alert: the key does not depend on the finding id, which changes
            # when a detector is recreated or an index is scanned again.
            results.append({"source_system": "opensearch-security-analytics",
                            "source_event_id": f"sa:{document['index']}:{document['id']}:{query.get('id')}",
                            "alert": alert})
    return results
