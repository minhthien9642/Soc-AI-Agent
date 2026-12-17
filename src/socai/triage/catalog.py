from __future__ import annotations


def _tool(name, description, properties=None, *, required=(), category="local", evidence_type="event", evidence_kind=None, arguments=None):
    properties = properties or {}
    kind = evidence_kind or {"event": "event_evidence", "derived": "derived_event", "reference": "reference", "context": "asset_context"}[evidence_type]
    return {"name": name, "description": description, "arguments": arguments or {key: value.get("description", value["type"]) for key, value in properties.items()},
            "input_schema": {"type": "object", "properties": properties, "required": list(required), "additionalProperties": False},
            "category": category, "risk_category": "web" if category in {"web", "hybrid"} else "local",
            "type": "read_only_evidence", "readonly": True, "read_only": True,
            "network_required": "conditional_on_cve" if category == "hybrid" else category == "web",
            "evidence_type": evidence_type, "evidence_kind": kind,
            "side_effects": "none; external providers can log the public indicator or CVE ID queried" if category != "local" else "none"}


CATALOG = [
    _tool("get_related_events", "Other ingested alerts sharing a typed entity. No match is not proof of safety.",
          {"limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 10, "description": "Maximum related alerts, from 1 to 20"}}),
    _tool("get_event_timeline", "Chronological entity-related ingested telemetry around the alert's observed event time. Missing times and limited collection coverage remain explicit.",
          {"limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20},
           "window_minutes": {"type": "integer", "minimum": 1, "maximum": 1440, "default": 60}}),
    _tool("query_siem_logs", "Historical OpenSearch log events inside a time window around this alert's event time that share an observed host, user, IP or hash. Configured indices only; a shared entity and time is a lead, not causation, and no match does not prove absence.",
          {"window_minutes": {"type": "integer", "minimum": 1, "maximum": 240, "default": 30, "description": "Minutes before and after the alert event time, 1 to 240"},
           "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20, "description": "Maximum events, 1 to 50"},
           "entity_type": {"type": "string", "enum": ["host", "user", "ip", "hash"], "description": "Optional: correlate on only this observed entity type"}}),
    _tool("get_finding_documents", "The exact raw log documents an OpenSearch Security Analytics finding reports as matching its Sigma rule (related_doc_ids)."),
    _tool("get_process_chain", "Observed process fields and partial parent-child edges from exact ProcessGUID/ParentProcessGUID equality on the same observed host; never infer ancestry from PID or image name."),
    _tool("inspect_encoded_command", "Decode bounded Base64 only from original observed command/script fields; never execute, expand, download or recursively evaluate the decoded text.",
          {"field": {"type": "string", "maxLength": 2048, "description": "Optional exact command field path in the original alert"}}, evidence_type="derived"),
    _tool("inspect_web_request", "URL parameter analysis: injection/traversal syntax vs SQL words in plain text; request text only, not impact.", evidence_type="derived"),
    _tool("get_asset_authorization", "Read trusted local asset inventory and time-bounded approved changes. Matching context is not proof that observed activity was authorized.", evidence_type="context"),
    _tool("retrieve_playbook", "Curated investigation guidance, not evidence that an event occurred.",
          {"topic": {"type": "string", "enum": ["triage", "powershell", "authentication", "network"], "default": "triage"}}, evidence_type="reference"),
    _tool("lookup_indicator", "Read-only reputation lookup of an exact public IP or file hash already observed in this alert. Requires external policy and a configured provider key; reputation never proves compromise.",
          {"provider": {"type": "string", "enum": ["virustotal", "abuseipdb"]},
           "indicator": {"type": "string", "maxLength": 128, "description": "Exact public IP or explicit file hash observed in original alert"}},
          required=("provider", "indicator"), category="web", evidence_type="context", evidence_kind="intel"),
    _tool("lookup_security_reference", "Look up an exact ATT&CK technique or CVE ID already observed in this alert: curated local MITRE guidance, or fixed official NVD CVE API when external policy permits. Reference existence does not prove exploitation.",
          {"reference": {"type": "string", "maxLength": 32, "pattern": "^(CVE-[0-9]{4}-[0-9]{4,12}|T[0-9]{4}(\\.[0-9]{3})?)$"}},
          required=("reference",), category="hybrid", evidence_type="reference"),
]


def model_tool_catalog(settings, catalog=None):
    """Describe usable capabilities without exposing credentials to the model."""
    from copy import deepcopy
    available, unavailable = [], []
    for original in catalog or CATALOG:
        tool = deepcopy(original)
        if tool['name'] in {'retrieve_playbook', 'lookup_security_reference'} and not getattr(settings, 'reference_tools_enabled', True):
            unavailable.append({'name': tool['name'], 'reason': 'reference sources temporarily disabled by configuration'})
            continue
        if tool['name'] in {'query_siem_logs', 'get_finding_documents'}:
            from socai.ingest.opensearch import configured
            if not configured(settings):
                unavailable.append({'name': tool['name'], 'reason': 'OpenSearch connector not configured'})
                continue
        if tool['name'] == 'lookup_indicator':
            providers = [name for name, key in [('virustotal', 'vt_api_key'), ('abuseipdb', 'abuseipdb_api_key')]
                         if getattr(settings, key, '')]
            if not getattr(settings, 'external_enabled', False) or not providers:
                unavailable.append({'name': tool['name'], 'reason': 'external policy disabled or no provider configured'})
                continue
            tool['input_schema']['properties']['provider']['enum'] = providers
        if tool['name'] == 'lookup_security_reference' and not getattr(settings, 'external_enabled', False):
            tool['description'] = 'Read curated local ATT&CK guidance for an observed technique ID. CVE network lookup is unavailable; references are not event evidence.'
            tool['input_schema']['properties']['reference']['pattern'] = r'^T[0-9]{4}(\.[0-9]{3})?$'
        available.append(tool)
    return available, unavailable
