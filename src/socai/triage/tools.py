from __future__ import annotations

import ipaddress
import json
import re
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, build_opener

from socai.inference.client import NoRedirect
from socai.storage.store import utcnow
from socai.triage.catalog import CATALOG
from socai.triage.evidence import (candidate_records, command_fields, event_timeline, inspect_command, inspect_web_request,
                             observed_references, process_chain)
from socai.triage.references import local_attack, nvd_reference


PLAYBOOKS = {
    "triage": ["Compare the detection with source telemetry and asset context.", "Separate attempted, blocked and confirmed compromise outcomes.", "Report missing evidence and conflicting observations.", "External reputation alone does not prove compromise or benign activity."],
    "powershell": ["Inspect actual command line, parent process, user and event time.", "Check script content and execution policy context when available.", "Encoded content is a lead, not a verdict; obtain authorization context."],
    "authentication": ["Correlate failed and successful logons for the same account and origin.", "Check source, target, time window and approved administrative activity.", "A successful logon alone does not prove unauthorized access."],
    "network": ["Determine actual connection direction, endpoint and process from telemetry.", "Check indicator reputation timestamps and collection coverage.", "Absence of reputation hits does not prove a connection is safe."],
}


class ToolDenied(ValueError):
    pass


class ToolRegistry:
    def __init__(self, store, settings):
        self.store, self.settings = store, settings

    @staticmethod
    def canonical_arguments(name, arguments):
        """Stable call identity after strict authorization; preserves unknown keys for denial."""
        if not isinstance(arguments, dict):
            raise ToolDenied("Tool arguments must be an object")
        values = dict(arguments)
        if name == "get_related_events":
            values.setdefault("limit", 10)
        elif name == "get_event_timeline":
            values.setdefault("limit", 20)
            values.setdefault("window_minutes", 60)
        elif name == "retrieve_playbook":
            values.setdefault("topic", "triage")
        elif name == "query_siem_logs":
            values.setdefault("window_minutes", 30)
            values.setdefault("limit", 20)
        elif name == "lookup_indicator" and isinstance(values.get("indicator"), str):
            values["indicator"] = values["indicator"].strip().lower()
        elif name == "lookup_security_reference" and isinstance(values.get("reference"), str):
            values["reference"] = values["reference"].upper()
        return values

    @staticmethod
    def observation(tool, *, data=None, quality="observed", usable=True, source=None, error_code=None, evidence_type=None):
        metadata = next((item for item in CATALOG if item["name"] == tool), {})
        evidence_type = evidence_type or metadata.get("evidence_type", "context")
        return {"tool": tool, "source_system": source or "local_ingested_alerts", "fetched_at": utcnow(),
                "event_time": None, "data_quality": quality, "usable": usable, "error_code": error_code,
                "evidence_type": evidence_type, "evidence_kind": metadata.get("evidence_kind", "context"),
                "is_event_evidence": evidence_type == "event", "readonly": True,
                "data": data if data is not None else {}}

    def authorize(self, run_id, name, arguments):
        if name in {"retrieve_playbook", "lookup_security_reference"} and not getattr(self.settings, "reference_tools_enabled", True):
            raise ToolDenied("Reference sources are disabled; only VirusTotal and AbuseIPDB external enrichment is configured")
        if name not in {tool["name"] for tool in CATALOG}:
            raise ToolDenied("Tool is not allowlisted")
        if not isinstance(arguments, dict):
            raise ToolDenied("Tool arguments must be an object")
        permitted = {tool["name"]: set(tool["arguments"]) for tool in CATALOG}[name]
        if not set(arguments) <= permitted:
            raise ToolDenied("Unexpected tool arguments")
        record = self.store.get_run(run_id)
        if record is None:
            raise KeyError(run_id)
        if name in {"get_related_events", "get_event_timeline"}:
            limit = arguments.get("limit", 10)
            maximum = 50 if name == "get_event_timeline" else 20
            if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= maximum:
                raise ToolDenied(f"limit must be an integer from 1 to {maximum}")
        if name == "get_event_timeline":
            window = arguments.get("window_minutes", 60)
            if not isinstance(window, int) or isinstance(window, bool) or not 1 <= window <= 1440:
                raise ToolDenied("window_minutes must be an integer from 1 to 1440")
        if name in {"query_siem_logs", "get_finding_documents"}:
            from socai.ingest.opensearch import configured
            if not configured(self.settings):
                raise ToolDenied("OpenSearch connector is not configured")
        if name == "query_siem_logs":
            window, limit = arguments.get("window_minutes", 30), arguments.get("limit", 20)
            if not isinstance(window, int) or isinstance(window, bool) or not 1 <= window <= 240:
                raise ToolDenied("window_minutes must be an integer from 1 to 240")
            if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 50:
                raise ToolDenied("limit must be an integer from 1 to 50")
            if "entity_type" in arguments and arguments["entity_type"] not in {"host", "user", "ip", "hash"}:
                raise ToolDenied("entity_type must be host, user, ip or hash")
        if name == "inspect_encoded_command" and "field" in arguments:
            field = arguments["field"]
            if not isinstance(field, str) or len(field) > 2048 or field not in command_fields(record["normalized"]):
                raise ToolDenied("field must be an exact original observed command or script field")
        if name == "retrieve_playbook":
            topic = arguments.get("topic", "triage")
            if not isinstance(topic, str) or topic not in PLAYBOOKS:
                raise ToolDenied("Unknown playbook topic")
        if name == "lookup_indicator":
            self._indicator_policy(record, arguments)
        if name == "lookup_security_reference":
            self._reference_policy(record, arguments)

    def execute(self, run_id, name, arguments, *, timeout=30):
        self.authorize(run_id, name, arguments)
        arguments = self.canonical_arguments(name, arguments)
        record = self.store.get_run(run_id)
        if name == "get_related_events":
            limit = arguments.get("limit", 10)
            if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 20:
                raise ToolDenied("limit must be an integer from 1 to 20")
            records, scanned = candidate_records(self.store, run_id)
            events = [{key: item[key] for key in ("alert_id", "normalized", "created_at")} for item in records[1:limit + 1]]
            return self.observation(name, data={"events": events, "coverage": "At most 500 recent ingested alerts; typed entity or same observed host match, no time-window inference", "candidate_rows_scanned": scanned, "no_match_is_not_benign": True}, quality="observed" if events else "no_match", usable=bool(events))
        if name == "get_event_timeline":
            timeline = event_timeline(self.store, run_id, limit=arguments.get("limit", 20), window_minutes=arguments.get("window_minutes", 60))
            return self.observation(name, data=timeline, quality="partial" if timeline["missing_time_count"] or timeline["truncated"] else "observed", usable=bool(timeline["events"] or timeline["events_without_usable_time"]))
        if name == "get_process_chain":
            data = process_chain(self.store, run_id)
            return self.observation(name, data=data, quality="partial" if data["observed_process_fields"] else "missing", usable=bool(data["observed_process_fields"]))
        if name == "inspect_encoded_command":
            data = inspect_command(record, arguments.get("field"))
            return self.observation(name, data=data, quality="derived" if data["findings"] else "no_match", usable=False)
        if name == "inspect_web_request":
            data = inspect_web_request(record)
            return self.observation(name, data=data, quality="derived" if data["findings"] else "no_match", usable=False)
        if name == "get_asset_authorization":
            if provider := getattr(self.store, "asset_context", None):
                context = provider(run_id)
                return self.observation(name, data=context, quality="partial" if context["assets"] else "missing", usable=False, source="local_asset_registry")
            return self.observation(name, data={"authorization_status": "unknown", "reason": "No CMDB or approved-change connector is configured"}, quality="unavailable", usable=False, source="authorization_connector", error_code="connector_not_configured")
        if name == "retrieve_playbook":
            topic = arguments.get("topic", "triage")
            if not isinstance(topic, str) or topic not in PLAYBOOKS:
                raise ToolDenied("Unknown playbook topic")
            return self.observation(name, data={"topic": topic, "guidance": PLAYBOOKS[topic], "version": "1", "is_event_evidence": False}, quality="reference", usable=False, source="curated_playbook")
        if name == "lookup_security_reference":
            reference, fields = self._reference_policy(record, arguments)
            result = local_attack(reference, fields) if reference.startswith("T") else nvd_reference(reference, fields, timeout)
            return self.observation(name, **result)
        if name == "lookup_indicator":
            return self._indicator(record, arguments, timeout)
        if name in {"query_siem_logs", "get_finding_documents"}:
            return self._siem(record, name, arguments)
        raise ToolDenied("Tool has no registered executor")

    def _siem(self, record, name, arguments):
        from socai.ingest.opensearch import SiemError, fetch_finding_documents, query_context
        try:
            if name == "query_siem_logs":
                data = query_context(self.settings, record["normalized"], window_minutes=arguments["window_minutes"],
                                     limit=arguments["limit"], entity_type=arguments.get("entity_type"))
                quality = "partial" if data["truncated"] or data["coverage"]["timed_out"] else "observed"
            else:
                data = fetch_finding_documents(self.settings, record["normalized"])
                quality = "observed" if data["found"] == data["requested"] else "partial"
        except SiemError as exc:
            usable_absence = exc.code in {"no_anchor_time", "no_entities", "no_finding_reference"}
            return self.observation(name, data={"reason": str(exc)}, source="opensearch",
                                    quality="missing" if usable_absence else "unavailable", usable=False, error_code=exc.code)
        if not data["events"]:
            return self.observation(name, data=data, source="opensearch", quality="no_match", usable=False)
        return self.observation(name, data=data, source="opensearch", quality=quality)

    def _reference_policy(self, record, arguments):
        reference = arguments.get("reference")
        if not isinstance(reference, str) or not re.fullmatch(r"CVE-\d{4}-\d{4,12}|T\d{4}(?:\.\d{3})?", reference) or len(reference) > 32:
            raise ToolDenied("reference must be an exact CVE or ATT&CK technique identifier")
        fields = observed_references(record["normalized"]).get(reference, [])
        if not fields:
            raise ToolDenied("Reference does not have provenance in this alert")
        if reference.startswith("CVE-") and not getattr(self.settings, "external_enabled", False):
            raise ToolDenied("External CVE reference lookup is disabled by policy")
        return reference, fields

    def _indicator_policy(self, record, arguments):
        provider, indicator = arguments.get("provider"), arguments.get("indicator")
        if provider not in {"virustotal", "abuseipdb"} or not isinstance(indicator, str):
            raise ToolDenied("provider and indicator are required")
        entities = record["normalized"]["entities"]
        indicator = indicator.strip().lower()
        if indicator not in entities["ips"] + entities["hashes"]:
            raise ToolDenied("Indicator does not have provenance in this alert")
        try:
            address = ipaddress.ip_address(indicator)
        except ValueError:
            address = None
        if address is not None and not address.is_global:
            raise ToolDenied("Non-public IP addresses cannot leave the local system")
        if provider == "abuseipdb" and address is None:
            raise ToolDenied("AbuseIPDB accepts IP addresses only")
        if address is None and not re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}", indicator):
            raise ToolDenied("Invalid file hash")
        if not getattr(self.settings, "external_enabled", False):
            raise ToolDenied("External indicator lookup is disabled by policy")
        return provider, indicator, address

    def _indicator(self, record, arguments, timeout):
        provider, indicator, address = self._indicator_policy(record, arguments)
        key = getattr(self.settings, "vt_api_key" if provider == "virustotal" else "abuseipdb_api_key", "")
        if not key:
            return self.observation("lookup_indicator", data={"provider": provider, "indicator": indicator}, quality="unavailable", usable=False, source=provider, error_code="provider_key_not_configured")
        from socai.triage.intel import cached_lookup
        root_store = getattr(self.store, "_store", self.store)
        return cached_lookup(root_store, self.settings, provider, indicator,
                             lambda: self._fetch_indicator(provider, indicator, address, key, timeout), self.observation)

    def _fetch_indicator(self, provider, indicator, address, key, timeout):
        if provider == "virustotal":
            endpoint = "https://www.virustotal.com/api/v3/" + ("ip_addresses/" if address else "files/") + quote(indicator, safe="")
            headers = {"x-apikey": key, "Accept": "application/json"}
        else:
            endpoint = "https://api.abuseipdb.com/api/v2/check?" + urlencode({"ipAddress": indicator, "maxAgeInDays": 30})
            headers = {"Key": key, "Accept": "application/json"}
        try:
            with build_opener(NoRedirect()).open(Request(endpoint, headers=headers), timeout=max(0.1, min(timeout, 30))) as response:
                body = response.read(2 * 1024 * 1024 + 1)
            if len(body) > 2 * 1024 * 1024:
                raise ValueError("response too large")
            from socai.triage.intel import provider_attributes
            data = provider_attributes(provider, json.loads(body))
            return self.observation("lookup_indicator", data={"provider": provider, "indicator": indicator, "attributes": data, "reputation_does_not_prove_compromise": True}, source=provider, quality="reputation")
        except HTTPError as exc:
            code = "rate_limited" if exc.code == 429 else "indicator_not_found" if exc.code == 404 else "provider_http_error"
            return self.observation("lookup_indicator", data={"provider": provider, "indicator": indicator, "http_status": exc.code}, source=provider, quality="unavailable", usable=False, error_code=code)
        except (URLError, OSError, TimeoutError, ValueError, TypeError, KeyError):
            return self.observation("lookup_indicator", data={"provider": provider, "indicator": indicator}, source=provider, quality="unavailable", usable=False, error_code="provider_unavailable")
