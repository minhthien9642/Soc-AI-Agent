from __future__ import annotations

import ipaddress
import json
import re
import time
import uuid
from datetime import datetime, timezone


def eligible_indicators(normalized):
    entities = normalized.get("entities", {})
    result = []
    for value in entities.get("ips", []):
        try:
            if ipaddress.ip_address(value).is_global:
                result.append(value)
        except ValueError:
            pass
    result += [value.lower() for value in entities.get("hashes", [])
               if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", value)]
    return list(dict.fromkeys(result))


HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}


def indicator_type(value):
    try:
        return "ipv%d" % ipaddress.ip_address(value).version
    except ValueError:
        return HASH_TYPES.get(len(value), "unknown")


def provider_attributes(provider, document):
    """The comparable subset of a provider response; the same fields whoever performed the lookup."""
    if provider == "virustotal":
        attributes = document["data"]["attributes"]
        return {key: attributes.get(key) for key in ("last_analysis_stats", "last_analysis_date", "last_modification_date", "reputation", "country", "as_owner", "type_description")}
    attributes = document["data"]
    return {key: attributes.get(key) for key in ("abuseConfidenceScore", "totalReports", "lastReportedAt", "isWhitelisted", "countryCode", "usageType", "isp")}


def playbook_provider(value):
    """Which provider the n8n playbook asks: AbuseIPDB for public IPs (larger quota), VirusTotal for file hashes."""
    return "abuseipdb" if indicator_type(value).startswith("ip") else "virustotal"


TI_CACHE_SCHEMA = """
  CREATE TABLE IF NOT EXISTS ti_cache(provider TEXT,indicator TEXT,body TEXT,
    expires_at REAL NOT NULL DEFAULT 0,lease_until REAL NOT NULL DEFAULT 0,token TEXT,
    PRIMARY KEY(provider,indicator));
  CREATE TABLE IF NOT EXISTS ti_quota(provider TEXT PRIMARY KEY,day TEXT,calls INTEGER NOT NULL,
    next_at REAL NOT NULL DEFAULT 0);
"""


def configured_providers(settings):
    return [name for name, key in (("abuseipdb", "abuseipdb_api_key"), ("virustotal", "vt_api_key"))
            if getattr(settings, key, "")]


def enrichment_gate(normalized, settings, evidence=(), *, budget=None):
    """Deterministic precondition for enrichment; the model only decides among offered IOCs.

    An alert without an exact public IP or file hash has nothing a reputation
    provider can answer, so no lookup is offered however sparse the alert is.
    """
    entities = normalized.get("entities", {})
    eligible = eligible_indicators(normalized)
    skipped = [{"indicator": value, "reason": "non_public_ip"} for value in entities.get("ips", []) if value not in eligible]
    providers = configured_providers(settings)
    done = {(item.get("data", {}).get("provider"), item.get("data", {}).get("indicator"))
            for item in evidence if item.get("tool") == "lookup_indicator"}
    candidates = []
    for value in eligible:
        kind = indicator_type(value)
        # AbuseIPDB answers IPs only; IP reputation first because its free quota is larger.
        usable = [name for name in providers if name == "virustotal" or kind.startswith("ip")]
        remaining = [name for name in usable if (name, value) not in done]
        candidates.append({"indicator": value, "type": kind, "providers": remaining, "looked_up": [name for name in usable if (name, value) in done]})
    used = len([item for item in evidence if item.get("tool") == "lookup_indicator"])
    budget = int(getattr(settings, "triage_ti_lookups", 1)) if budget is None else budget
    if not getattr(settings, "external_enabled", False):
        status = "disabled_by_policy"
    elif not eligible:
        status = "no_eligible_ioc"  # the root reason: nothing a reputation provider could answer
    elif not providers:
        status = "no_provider_key"
    elif not any(item["providers"] for item in candidates):
        status = "already_enriched"
    elif used >= budget:
        status = "budget_exhausted"
    else:
        status = "offered_to_ai"
    return {"status": status, "candidates": candidates, "skipped": skipped, "providers": providers,
            "lookups_used": used, "lookup_budget": budget,
            "other_entities": {key: len(entities.get(key, [])) for key in ("domains", "hosts", "users")}}


def enrichment_summary(normalized, settings, evidence, history=()):
    """What happened to enrichment in a finished run, for reports and the dashboard."""
    before = [item for item in evidence if item.get("tool") != "lookup_indicator"]
    gate = enrichment_gate(normalized, settings, before)
    lookups = [item for item in evidence if item.get("tool") == "lookup_indicator"]
    reasons = [entry["decision"].get("reason") for entry in history
               if isinstance(entry, dict) and isinstance(entry.get("decision"), dict)
               and entry["decision"].get("tool") == "lookup_indicator" and entry["decision"].get("reason")]
    if any((item.get("data") or {}).get("origin") in {"n8n_playbook", "playbook_cache"} for item in lookups):
        decision = "playbook"
    elif lookups:
        decision = "ai_requested"
    elif gate["status"] == "offered_to_ai":
        decision = "ai_declined"
    else:
        decision = gate["status"]
    results = []
    for item in lookups:
        data = item.get("data") or {}
        results.append({"evidence_id": item.get("evidence_id"), "provider": data.get("provider"),
                        "indicator": data.get("indicator"), "error_code": item.get("error_code"),
                        "cache_hit": bool((item.get("cache") or {}).get("hit")), **reputation_signal(data)})
    return {"decision": decision, "gate_status": gate["status"], "candidates": gate["candidates"],
            "skipped": gate["skipped"], "providers": gate["providers"], "ai_reasons": reasons[:3], "results": results}


def reputation_signal(data):
    """Normalize provider attributes into one comparable signal; never a verdict."""
    attributes = data.get("attributes") or {}
    if data.get("provider") == "virustotal":
        stats = attributes.get("last_analysis_stats") or {}
        malicious, suspicious = int(stats.get("malicious") or 0), int(stats.get("suspicious") or 0)
        total = sum(int(value or 0) for value in stats.values() if isinstance(value, (int, float)))
        level = "high" if malicious >= 5 else "medium" if malicious or suspicious >= 3 else "low" if total else "unknown"
        return {"level": level, "detail": f"{malicious}/{total} engine đánh dấu độc hại" if total else "chưa có kết quả phân tích"}
    if data.get("provider") == "abuseipdb":
        score = attributes.get("abuseConfidenceScore")
        if not isinstance(score, (int, float)):
            return {"level": "unknown", "detail": "không có điểm tin cậy"}
        level = "high" if score >= 75 else "medium" if score >= 25 else "low"
        return {"level": level, "detail": f"abuse score {score}% · {attributes.get('totalReports') or 0} báo cáo"}
    return {"level": "unknown", "detail": ""}


def cached_lookup(store, settings, provider, indicator, fetch, observation):
    # Lightweight test stores without a durable connection keep the original executor.
    if not hasattr(store, "_connect"):
        return fetch()
    now = time.time()
    day = datetime.now(timezone.utc).date().isoformat()
    token = uuid.uuid4().hex
    unavailable = lambda code: observation("lookup_indicator", data={"provider": provider, "indicator": indicator},
        source=provider, quality="unavailable", usable=False, error_code=code)
    with store._connect() as db:
        db.executescript(TI_CACHE_SCHEMA)
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM ti_cache WHERE provider=? AND indicator=?", (provider, indicator)).fetchone()
        if row and row["body"] and row["expires_at"] > now:
            value = json.loads(row["body"])
            value["cache"] = {"hit": True, "expires_at": row["expires_at"], "provider_fetched_at": value.get("fetched_at")}
            return value
        if row and row["lease_until"] > now:
            return unavailable("provider_lookup_in_progress")
        quota = db.execute("SELECT * FROM ti_quota WHERE provider=?", (provider,)).fetchone()
        calls = quota["calls"] if quota and quota["day"] == day else 0
        if calls >= getattr(settings, "ti_daily_limit", 400):
            return unavailable("local_daily_quota_exhausted")
        if quota and quota["next_at"] > now:
            return unavailable("local_provider_rate_limited")
        interval = getattr(settings, "ti_vt_interval" if provider == "virustotal" else "ti_abuse_interval", 15.0 if provider == "virustotal" else 1.0)
        db.execute("INSERT INTO ti_quota VALUES(?,?,?,?) ON CONFLICT(provider) DO UPDATE SET day=excluded.day,calls=excluded.calls,next_at=excluded.next_at", (provider, day, calls+1, now+interval))
        db.execute("INSERT INTO ti_cache(provider,indicator,lease_until,token) VALUES(?,?,?,?) ON CONFLICT(provider,indicator) DO UPDATE SET lease_until=excluded.lease_until,token=excluded.token", (provider, indicator, now+35, token))
    try:
        value = fetch()
    except Exception:
        value = unavailable("provider_unavailable")
    ttl = getattr(settings, "ti_cache_seconds", 3600) if not value.get("error_code") else 60
    with store._connect() as db:
        db.execute("UPDATE ti_cache SET body=?,expires_at=?,lease_until=0 WHERE provider=? AND indicator=? AND token=?",
                   (json.dumps(value, ensure_ascii=False), time.time()+ttl, provider, indicator, token))
        if value.get("error_code") == "rate_limited":
            db.execute("UPDATE ti_quota SET next_at=MAX(next_at,?) WHERE provider=?", (time.time()+60, provider))
    return dict(value, cache={"hit": False, "expires_at": time.time()+ttl})
