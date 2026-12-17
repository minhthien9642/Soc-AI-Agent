from __future__ import annotations

import base64
import fnmatch
import ipaddress
import json
import re
import ssl
from datetime import timedelta
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from socai.config import PROJECT_ROOT
from socai.triage.evidence import event_timestamp, leaves


MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_VALUES_PER_ENTITY = 5
INDEX_PATTERN = re.compile(r"[A-Za-z0-9*_.,\-]{1,512}")
FIELDS_FILE = PROJECT_ROOT / "config" / "opensearch" / "context-fields.json"

# ECS (Winlogbeat/Auditbeat/Filebeat), Wazuh and common flat names. Edit
# config/opensearch/context-fields.json to match your index mappings.
DEFAULT_FIELDS = {
    "host": ["host.name", "host.hostname", "agent.name", "winlog.computer_name"],
    "user": ["user.name", "winlog.event_data.User", "winlog.event_data.TargetUserName",
             "winlog.event_data.SubjectUserName", "data.win.eventdata.user", "auditd.summary.actor.primary"],
    "ip": ["source.ip", "destination.ip", "client.ip", "server.ip", "data.srcip", "data.dstip"],
    "hash": ["file.hash.sha256", "file.hash.sha1", "file.hash.md5", "process.hash.sha256", "process.hash.md5"],
}
# Fields worth showing the model, in order; everything else stays in the SIEM.
DEFAULT_PROJECTION = [
    "event.category", "event.type", "event.action", "event.code", "event.outcome", "event.dataset",
    "rule.name", "rule.description", "host.name", "user.name", "process.name", "process.executable",
    "process.command_line", "process.parent.name", "process.parent.command_line", "process.entity_id",
    "process.parent.entity_id", "file.path", "file.hash.sha256", "source.ip", "source.port",
    "destination.ip", "destination.port", "dns.question.name", "url.original", "http.request.method",
    "http.response.status_code", "http.response.body.bytes", "user_agent.original", "auditd.summary.object.primary",
    "winlog.event_id", "winlog.event_data.CommandLine", "winlog.event_data.ParentImage",
    "winlog.event_data.TargetFilename", "data.srcip", "data.dstip", "full_log", "message",
]


# Keyword fields counted over the whole window (event.outcome: failure 37 / success 1).
DEFAULT_SUMMARY = ["event.action", "event.outcome", "source.ip", "destination.ip", "http.response.status_code", "user.name"]


class SiemError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        raise SiemError("redirect_refused", "OpenSearch tried to redirect; no redirect was followed")


def configured(settings):
    return bool(getattr(settings, "opensearch_enabled", False) and getattr(settings, "opensearch_url", ""))


def index_patterns(settings):
    return [item.strip() for item in getattr(settings, "opensearch_index", "").split(",") if item.strip()]


def load_fields(path=FIELDS_FILE):
    fields, projection = dict(DEFAULT_FIELDS), list(DEFAULT_PROJECTION)
    if Path(path).is_file():
        document = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        for key in DEFAULT_FIELDS:
            if isinstance(document.get(key), list):
                fields[key] = [str(item) for item in document[key] if isinstance(item, str) and item][:20]
        if isinstance(document.get("projection"), list):
            projection = [str(item) for item in document["projection"] if isinstance(item, str) and item][:80]
    return fields, projection


def load_summary_fields(path=FIELDS_FILE):
    if Path(path).is_file():
        document = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        if isinstance(document.get("summary"), list):
            return [str(item) for item in document["summary"] if isinstance(item, str) and item][:10]
    return list(DEFAULT_SUMMARY)


def entity_values(normalized, entity_type=None):
    entities = normalized.get("entities", {})
    users = []
    for user in entities.get("users", []):
        # CORP\alice and alice@corp.local are stored as user.name "alice" by ECS shippers.
        users += [user, re.split(r"[\\/]", user)[-1].split("@")[0]]
    values = {"host": entities.get("hosts", []), "user": [item for item in users if item],
              "ip": entities.get("ips", []), "hash": entities.get("hashes", [])}
    if entity_type:
        values = {entity_type: values.get(entity_type, [])}
    return {key: list(dict.fromkeys(items))[:MAX_VALUES_PER_ENTITY] for key, items in values.items() if items}


def build_context_query(normalized, *, window_minutes, limit, time_field, fields, entity_type=None, summary_fields=None):
    """Three bounded searches over (time window AND any observed entity).

    summary: size 0, counts over the whole window (37 failed logins stay visible
    even when only 20 events fit); before/after: the events nearest the alert on
    each side, so truncation never drops what happened right at the anchor.
    """
    anchor, anchor_field = event_timestamp(normalized)
    if anchor is None:
        raise SiemError("no_anchor_time", "The alert has no usable event timestamp; an unbounded SIEM search is not run")
    selected = entity_values(normalized, entity_type)
    if not selected:
        raise SiemError("no_entities", "The alert has no observed host, user, IP or hash to correlate")
    should = []
    for kind, values in selected.items():
        for field in fields.get(kind, []):
            for value in values:
                if kind == "ip":
                    should.append({"term": {field: value}})
                else:
                    # Host names are lowercased during normalization; keyword fields keep source case.
                    should.append({"term": {field: {"value": value, "case_insensitive": True}}})
    start, end = anchor - timedelta(minutes=window_minutes), anchor + timedelta(minutes=window_minutes)

    def search(range_, size, order, aggs=None):
        body = {"size": size, "query": {"bool": {
            "filter": [{"range": {time_field: dict(range_, format="strict_date_optional_time")}}],
            "should": should, "minimum_should_match": 1}}}
        if size:
            body["sort"] = [{time_field: {"order": order, "unmapped_type": "date"}}]
        if aggs:
            body["track_total_hits"] = 10000
            body["aggs"] = aggs
        return body
    aggs = {"by_index": {"terms": {"field": "_index", "size": 10}}}
    for field in summary_fields if summary_fields is not None else DEFAULT_SUMMARY:
        aggs["field:" + field] = {"terms": {"field": field, "size": 5}}
    before = limit - limit // 2
    queries = {"summary": search({"gte": start.isoformat(), "lte": end.isoformat()}, 0, "asc", aggs),
               "before": search({"gte": start.isoformat(), "lte": anchor.isoformat()}, before, "desc"),
               "after": search({"gt": anchor.isoformat(), "lte": end.isoformat()}, limit - before, "asc")}
    window = {"anchor_event_time": anchor.isoformat(), "anchor_field": anchor_field,
              "start": start.isoformat(), "end": end.isoformat(), "window_minutes": window_minutes}
    return queries, window, selected


class OpenSearchClient:
    def __init__(self, settings):
        self.settings = settings
        url = urlsplit(getattr(settings, "opensearch_url", ""))
        if url.scheme not in {"http", "https"} or not url.hostname or url.username or url.password or url.query or url.fragment:
            raise SiemError("invalid_endpoint", "SOC_OPENSEARCH_URL must be an http(s) origin without credentials")
        self.base = getattr(settings, "opensearch_url").rstrip("/")
        context = ssl.create_default_context(cafile=getattr(settings, "opensearch_ca_cert", "") or None)
        if not getattr(settings, "opensearch_verify_tls", True):
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        self.opener = build_opener(ProxyHandler({}), _NoRedirect(), HTTPSHandler(context=context))

    def _headers(self):
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if key := getattr(self.settings, "opensearch_api_key", ""):
            headers["Authorization"] = "ApiKey " + key
        elif user := getattr(self.settings, "opensearch_username", ""):
            token = base64.b64encode(f"{user}:{getattr(self.settings, 'opensearch_password', '')}".encode()).decode()
            headers["Authorization"] = "Basic " + token
        return headers

    def request(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        request = Request(self.base + path, data=data, method=method, headers=self._headers())
        try:
            with self.opener.open(request, timeout=float(getattr(self.settings, "opensearch_timeout", 10))) as response:
                payload = response.read(MAX_RESPONSE_BYTES + 1)
        except HTTPError as exc:
            code = {401: "unauthorized", 403: "forbidden", 404: "index_not_found", 429: "rate_limited"}.get(exc.code, "http_" + str(exc.code))
            raise SiemError(code, f"OpenSearch returned HTTP {exc.code}") from None
        except SiemError:
            raise
        except (URLError, OSError, TimeoutError, ssl.SSLError) as exc:
            raise SiemError("unreachable", "OpenSearch is unreachable: " + type(exc).__name__) from None
        if len(payload) > MAX_RESPONSE_BYTES:
            raise SiemError("response_too_large", "OpenSearch response exceeded the configured limit")
        try:
            return json.loads(payload)
        except ValueError:
            raise SiemError("invalid_response", "OpenSearch returned non-JSON content") from None

    def search(self, indices, body):
        return self.request("POST", "/" + quote(",".join(indices), safe=",*") + "/_search", body)

    def mget(self, index, ids):
        return self.request("POST", "/" + quote(index, safe="") + "/_mget", {"ids": list(ids)})

    def ping(self):
        return self.request("GET", "/")


def _flatten(source):
    """Dotted paths with list positions folded: event.category[0..n] -> event.category: [...]."""
    flat = {}
    for path, value in leaves(source):
        key = re.sub(r"\[\d+\]", "", path)
        if key in flat:
            flat[key] = (flat[key] if isinstance(flat[key], list) else [flat[key]]) + [value]
        else:
            flat[key] = value
    return flat


def _project(source, projection, max_value_chars):
    flat = _flatten(source)
    chosen = {path: flat[path] for path in projection if path in flat}
    if not chosen:  # Unknown mapping: keep the first scalar fields rather than nothing.
        chosen = dict(list(flat.items())[:15])
    return {key: (value[:max_value_chars] + "…" if isinstance(value, str) and len(value) > max_value_chars else value)
            for key, value in chosen.items()}


def _matched(flat_text, selected):
    text = flat_text.lower()
    return sorted({f"{kind}:{value}" for kind, values in selected.items() for value in values if str(value).lower() in text})


def _hit(hit, time_field, projection, selected, max_value_chars):
    source = hit.get("_source") or {}
    flat = _flatten(source)
    return {"index": hit.get("_index"), "document_id": hit.get("_id"), "timestamp": flat.get(time_field),
            "matched_entities": _matched(json.dumps(source, ensure_ascii=False, default=str), selected),
            "fields": _project(source, projection, max_value_chars)}


def _bounded(events, max_chars):
    kept, used = [], 0
    for event in events:
        size = len(json.dumps(event, ensure_ascii=False, default=str))
        if kept and used + size > max_chars:
            break
        kept.append(event)
        used += size
    return kept


def query_context(settings, normalized, *, window_minutes=None, limit=None, entity_type=None, client=None, max_chars=None):
    """Historical SIEM events around the alert's event time sharing an observed entity."""
    fields, projection = load_fields()
    window_minutes = int(window_minutes or getattr(settings, "opensearch_window_minutes", 30))
    limit = int(limit or getattr(settings, "opensearch_max_events", 20))
    time_field = getattr(settings, "opensearch_time_field", "@timestamp")
    queries, window, selected = build_context_query(normalized, window_minutes=window_minutes, limit=limit,
                                                    time_field=time_field, fields=fields, entity_type=entity_type,
                                                    summary_fields=load_summary_fields())
    client = client or OpenSearchClient(settings)
    indices = index_patterns(settings)
    responses = {name: client.search(indices, body) for name, body in queries.items()}
    summary = responses["summary"]
    total = (summary.get("hits") or {}).get("total")
    total = total.get("value") if isinstance(total, dict) else total
    sides = [((responses[name].get("hits") or {}).get("hits") or [])[:queries[name]["size"]] for name in ("before", "after")]
    # Nearest-first on both sides, so the size bound drops the most distant events.
    nearest, seen = [], set()
    for position in range(max(len(side) for side in sides)):
        for side in sides:
            if position < len(side) and (side[position].get("_index"), side[position].get("_id")) not in seen:
                seen.add((side[position].get("_index"), side[position].get("_id")))
                nearest.append(_hit(side[position], time_field, projection, selected, 300))
    kept = _bounded(nearest, int(max_chars or getattr(settings, "opensearch_max_chars", 8000)))
    kept.sort(key=lambda event: str(event["timestamp"] or ""))
    aggregations = summary.get("aggregations") or {}
    counts = {name.removeprefix("field:"): {str(row.get("key")): row.get("doc_count") for row in value.get("buckets") or []}
              for name, value in aggregations.items() if name.startswith("field:") and value.get("buckets")}
    buckets = (aggregations.get("by_index") or {}).get("buckets") or []
    return {"events": kept, "returned": len(kept), "total_matching": total,
            "truncated": bool(total and total > len(kept)) or len(kept) < len(nearest),
            "window_counts": counts,
            "indices": {row.get("key"): row.get("doc_count") for row in buckets},
            "window": window, "correlated_on": selected, "index_patterns": indices,
            "coverage": {"source": "opensearch", "query": "time window AND any observed entity; counts over the whole window, events nearest the alert",
                         "not_a_full_siem_search": True, "timed_out": any(bool(item.get("timed_out")) for item in responses.values())},
            "limitations": ["Events share an entity and a time window with the alert; that is a lead, not a causal link.",
                            "Only configured index patterns and mapped entity fields were searched; no match does not prove absence.",
                            "Field values are truncated to 300 characters; the full document stays in OpenSearch."]}


def finding_references(normalized):
    """Security Analytics findings name the exact documents that matched a rule."""
    raw = normalized.get("raw") or {}
    alert = raw.get("alert", raw) if isinstance(raw, dict) else {}
    finding = alert.get("finding") if isinstance(alert.get("finding"), dict) else alert
    ids = finding.get("related_doc_ids") or finding.get("relatedDocIds")
    index = finding.get("index")
    if isinstance(ids, list) and isinstance(index, str) and ids:
        return index, [str(item)[:128] for item in ids[:20] if isinstance(item, (str, int))]
    return None, []


def fetch_finding_documents(settings, normalized, *, client=None):
    index, ids = finding_references(normalized)
    if not index:
        raise SiemError("no_finding_reference", "The alert names no Security Analytics related documents")
    if not INDEX_PATTERN.fullmatch(index) or "*" in index or "," in index \
            or not any(fnmatch.fnmatchcase(index, pattern) for pattern in index_patterns(settings)):
        raise SiemError("index_not_allowed", "The finding's index is outside the configured SOC_OPENSEARCH_INDEX patterns")
    _, projection = load_fields()
    client = client or OpenSearchClient(settings)
    docs = client.mget(index, ids).get("docs") or []
    time_field = getattr(settings, "opensearch_time_field", "@timestamp")
    found = [_hit(doc, time_field, projection, {}, 1000) for doc in docs if doc.get("found")]
    return {"events": found, "requested": len(ids), "found": len(found), "index": index,
            "coverage": {"source": "opensearch", "query": "exact related_doc_ids from the finding"}}


def valid_index_setting(value):
    return all(INDEX_PATTERN.fullmatch(item.strip()) for item in value.split(",") if item.strip()) and bool(value.strip())


def is_loopback(url):
    host = urlsplit(url).hostname or ""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"
