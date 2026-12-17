from __future__ import annotations

import ipaddress
import math

THRESHOLD = 0.7
TAU_MINUTES = 60.0            # a link loses ~half its weight after 40 minutes
WINDOW_MINUTES = 120          # candidate alerts further apart are never compared
HUB_DISTINCT = 20             # an entity seen with more distinct hosts (or a host with more accounts) links nothing
MAX_CASE_ALERTS = 150         # Sentinel/Defender cap; a full case starts a new one
WEIGHTS = {"host": 0.5, "user": 0.5, "service_user": 0.3, "public_ip": 0.6, "private_ip": 0.25,
           "destination_ip": 0.15, "file_hash": 0.6, "rule": 0.1}
STRONG = {"host", "user", "service_user", "public_ip", "file_hash"}
SYSTEM_ACCOUNTS = {"system", "nt authority\\system", "localsystem", "local service", "network service", "anonymous logon",
                   "-", "unknown", "n/a", "null", "none"}
KILL_CHAIN = ["reconnaissance", "resource_development", "initial_access", "execution", "persistence", "privilege_escalation",
              "defense_evasion", "credential_access", "discovery", "lateral_movement", "collection", "command_and_control",
              "exfiltration", "impact"]


def _ip_family(value):
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    if address.is_loopback or address.is_unspecified or address.is_link_local or address.is_multicast:
        return None
    return "public_ip" if address.is_global else "private_ip"


def account_family(name):
    short = str(name).split("\\")[-1].strip().casefold()
    if not short or short in SYSTEM_ACCOUNTS or str(name).strip().casefold() in SYSTEM_ACCOUNTS:
        return None
    # machine accounts and service identities act on many hosts; they still count, with less weight
    if short.endswith("$") or short.startswith(("svc", "service", "sa_", "sa-")) or short in {"administrator", "root"}:
        return "service_user"
    return "user"


def entities(normalized, raw_facts):
    """Typed entity values of one alert: {family: [values]} plus tactics. raw_facts comes from CasePipeline._facts."""
    found = {}

    def add(family, value):
        if family and value:
            found.setdefault(family, set()).add(str(value).strip().casefold())

    if raw_facts.get("host_identity"):
        add("host", raw_facts["host_identity"])
    for user in (normalized.get("entities") or {}).get("users", []):
        add(account_family(user), str(user).split("\\")[-1])
    for ip in raw_facts.get("source_ips") or []:
        add(_ip_family(ip), ip)
    for ip in raw_facts.get("destination_ips") or []:
        family = _ip_family(ip)
        add("destination_ip" if family == "public_ip" else None, ip)       # internal destinations are too common to link
    for digest in (normalized.get("entities") or {}).get("hashes", []):
        add("file_hash", digest)
    raw = normalized.get("raw") or {}
    sigma = raw.get("sigma_rule") if isinstance(raw.get("sigma_rule"), dict) else {}
    rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
    add("rule", sigma.get("id") or raw.get("detection_id") or rule.get("id"))
    tactics = sorted({str(tag).lower().removeprefix("attack.") for tag in sigma.get("tags") or []} & set(KILL_CHAIN))
    return {"entities": {family: sorted(values) for family, values in found.items()}, "tactics": tactics}


def damping(distinct):
    """1.0 for an entity seen on one host, smaller for widely shared ones, 0 for hubs (GraphWeaver black-hole guard)."""
    if distinct > HUB_DISTINCT:
        return 0.0
    return 1.0 / (1.0 + 0.25 * math.log2(max(1, distinct)))


def tactic_bonus(new_tactics, case_tactics):
    added = set(new_tactics) - set(case_tactics)
    if not added:
        return 0.0
    latest = max((KILL_CHAIN.index(t) for t in case_tactics), default=-1)
    return 0.15 if any(KILL_CHAIN.index(t) > latest for t in added) and case_tactics else 0.05


def score(new, old, minutes_apart, frequency, case_tactics=()):
    """(score, links) of a new alert against an alert already in a case. frequency(family, value) -> distinct count."""
    decay = math.exp(-abs(minutes_apart) / TAU_MINUTES)
    links, total, strong = [], 0.0, False
    for family, values in new["entities"].items():
        shared = set(values) & set(old["entities"].get(family, []))
        if not shared:
            continue
        value = sorted(shared)[0]
        weight = WEIGHTS[family] * damping(frequency(family, value)) * decay
        if weight <= 0:
            continue
        total += weight
        strong = strong or family in STRONG
        links.append({"entity": family, "value": value, "weight": round(weight, 3)})
    if not strong:
        return 0.0, links
    bonus = tactic_bonus(new["tactics"], case_tactics)
    if bonus:
        links.append({"entity": "tactic_progression", "value": ",".join(sorted(set(new["tactics"]) - set(case_tactics))), "weight": bonus})
    return round(total + bonus, 3), links
