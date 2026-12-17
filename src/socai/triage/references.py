from __future__ import annotations

import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, build_opener

from socai.inference.client import NoRedirect


# Short independently written investigation notes; this is intentionally a small
# versioned offline reference, not a copy of the entire ATT&CK knowledge base.
ATTACK_REFERENCE = {
    "T1059": ("Command and Scripting Interpreter", "Review interpreter invocation, command text, parent process and authorization. The interpreter's presence alone does not establish malicious execution."),
    "T1059.001": ("PowerShell", "Inspect original command or script telemetry and parent process. Decode encoded arguments locally, then check authorization and follow-on activity."),
    "T1059.003": ("Windows Command Shell", "Review cmd.exe arguments, initiating process and actual child events. A command line does not by itself establish that every requested action succeeded."),
    "T1110": ("Brute Force", "Correlate account, origin, failed and successful authentication events and collection window. Validate authorized testing and account lockout context."),
    "T1078": ("Valid Accounts", "Check account ownership, normal usage, source and authentication context. Successful authentication alone does not prove account misuse."),
    "T1105": ("Ingress Tool Transfer", "Correlate an observed transfer with network, process and file telemetry. Download utilities also serve legitimate administrative purposes."),
    "T1027": ("Obfuscated Files or Information", "Inspect the observed encoding or obfuscation and related execution evidence. Encoded content alone does not establish malicious intent."),
}
REFERENCE_REVIEWED_AT = "2026-10-19"
MAX_REFERENCE_BYTES = 2 * 1024 * 1024


def local_attack(reference, fields):
    record = ATTACK_REFERENCE.get(reference)
    suffix = reference.replace(".", "/")
    data = {"reference": reference, "observed_source_fields": fields[:20],
            "source_url": f"https://attack.mitre.org/techniques/{suffix}/",
            "retrieval": "curated_local_reference", "reference_version": "soc-reference-v1",
            "reviewed_at": REFERENCE_REVIEWED_AT, "is_event_evidence": False}
    if record is None:
        return {"data": {**data, "reason": "Technique is outside the curated local subset; no live MITRE fetch was attempted"},
                "quality": "unavailable", "usable": False, "source": "mitre_attack_curated", "error_code": "reference_not_in_local_catalog"}
    return {"data": {**data, "name": record[0], "investigation_guidance": record[1]},
            "quality": "reference", "usable": False, "source": "mitre_attack_curated"}


def nvd_reference(reference, fields, timeout):
    endpoint = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urlencode({"cveId": reference})
    data = {"reference": reference, "observed_source_fields": fields[:20],
            "source_url": f"https://nvd.nist.gov/vuln/detail/{reference}", "is_event_evidence": False,
            "reference_does_not_prove_exploitation": True}
    try:
        with build_opener(NoRedirect()).open(Request(endpoint, headers={"Accept": "application/json", "User-Agent": "SOC-AI-Local/1.0"}), timeout=max(0.1, min(timeout, 30))) as response:
            body = response.read(MAX_REFERENCE_BYTES + 1)
        if len(body) > MAX_REFERENCE_BYTES:
            raise ValueError("response exceeds fixed byte limit")
        document = json.loads(body)
        vulnerabilities = document["vulnerabilities"]
        cve = next((item["cve"] for item in vulnerabilities if item.get("cve", {}).get("id") == reference), None)
        if not cve:
            return {"data": data, "quality": "unavailable", "usable": False, "source": "nvd", "error_code": "reference_not_found"}
        description = next((item.get("value", "") for item in cve.get("descriptions", []) if item.get("lang") == "en"), "")
        metrics = []
        for version in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            for item in cve.get("metrics", {}).get(version, [])[:3]:
                score = item.get("cvssData", {})
                metrics.append({"version": score.get("version"), "source": item.get("source"),
                                "base_score": score.get("baseScore"), "severity": score.get("baseSeverity") or item.get("baseSeverity"),
                                "vector": score.get("vectorString")})
        return {"data": {**data, "published": cve.get("published"), "last_modified": cve.get("lastModified"),
                         "vulnerability_status": cve.get("vulnStatus"), "description": description[:8000],
                         "cvss_metrics": metrics, "metric_absence_is_not_low_risk": True},
                "quality": "reference", "usable": False, "source": "nvd"}
    except HTTPError as exc:
        error = "rate_limited" if exc.code == 429 else "reference_not_found" if exc.code == 404 else "provider_http_error"
        return {"data": {**data, "http_status": exc.code}, "quality": "unavailable", "usable": False, "source": "nvd", "error_code": error}
    except (URLError, OSError, TimeoutError, ValueError, TypeError, KeyError, AttributeError):
        return {"data": data, "quality": "unavailable", "usable": False, "source": "nvd", "error_code": "provider_unavailable"}
