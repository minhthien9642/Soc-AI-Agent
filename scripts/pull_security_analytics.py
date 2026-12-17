"""Pull OpenSearch Security Analytics findings and submit them to SOC triage.

Polls GET /_plugins/_security_analytics/findings/_search per detector (read-only),
keeps findings of rules at or above --min-level, converts each matched document
into a SOC alert envelope (socai.ingest.security_analytics) and submits it through
n8n (default) or straight to the Python API (--direct). A local state file
remembers submitted finding IDs; ingestion is idempotent on source_event_id too,
so a crash between submit and save cannot create duplicates.

    .venv\\Scripts\\python.exe scripts\\pull_security_analytics.py --dry-run
    .venv\\Scripts\\python.exe scripts\\pull_security_analytics.py --direct
    .venv\\Scripts\\python.exe scripts\\pull_security_analytics.py --loop 60
"""
from __future__ import annotations

import argparse
from dataclasses import replace
import json
import os
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
from socai.config import Settings, load_env_file  # noqa: E402
from socai.ingest.security_analytics import LEVELS, envelopes, finding_documents, logsource_category, matches_logsource  # noqa: E402
from socai.ingest.opensearch import OpenSearchClient, SiemError  # noqa: E402

SA = "/_plugins/_security_analytics"
STATE = ROOT / "data/runtime/security-analytics-pull.json"


def detectors(client):
    response = client.request("POST", SA + "/detectors/_search", {"size": 200, "query": {"match_all": {}}})
    result = {}
    for hit in response.get("hits", {}).get("hits", []):
        detector = hit["_source"].get("detector", hit["_source"])
        result[hit["_id"]] = {"name": detector.get("name"), "type": detector.get("detector_type")}
    return result


def findings(client, detector_id, seen=(), page=200):
    """Unseen findings, oldest first. Reads newest-first and stops at the first page that holds nothing new, so a poll
    costs one small request however many findings the detector has accumulated."""
    fresh, start = [], 0
    while True:
        response = client.request("GET", f"{SA}/findings/_search?detector_id={detector_id}&size={page}&startIndex={start}&sortOrder=desc")
        items = response.get("findings", [])
        new = [item for item in items if item["id"] not in seen]
        fresh += new
        start += page
        if not new or start >= response.get("total_findings", 0):
            return reversed(fresh)


RULES = {"loaded_at": 0.0, "categories": {}}


def rule_categories(client, max_age=600):
    """{rule id: Sigma logsource category} for prepackaged and custom rules, refreshed every ten minutes."""
    if time.time() - RULES["loaded_at"] > max_age:
        categories = {}
        for prepackaged in ("true", "false"):
            start = 0
            while True:
                hits = client.request("POST", f"{SA}/rules/_search?pre_packaged={prepackaged}", {"from": start, "size": 500, "query": {"match_all": {}}}).get("hits", {}).get("hits", [])
                for hit in hits:
                    source = hit["_source"]
                    text = source.get("rule") if isinstance(source.get("rule"), str) else (source.get("rule") or {}).get("rule")
                    categories[hit["_id"]] = logsource_category(text)
                start += 500
                if not hits:
                    break
        RULES.update(loaded_at=time.time(), categories=categories)
    return RULES["categories"]


def documents_for(client, finding):
    documents = finding_documents(finding)
    if documents or not finding.get("related_doc_ids"):
        return documents
    # Older responses carry no document_list: read the exact matched documents.
    docs = client.request("POST", "/" + finding["index"] + "/_mget", {"ids": finding["related_doc_ids"]}).get("docs", [])
    return [{"index": doc["_index"], "id": doc["_id"], "source": doc["_source"]} for doc in docs if doc.get("found")]


def collect(client, *, min_level="high", seen=(), only_docs=None, skipped=None):
    """(finding, envelopes) for findings of rules at or above min_level whose Sigma logsource matches the event."""
    allowed = set(LEVELS[:LEVELS.index(min_level) + 1])
    categories = rule_categories(client)
    for detector_id, detector in detectors(client).items():
        for finding in findings(client, detector_id, seen):
            queries = [query for query in finding.get("queries", []) if {str(tag).lower() for tag in query.get("tags") or []} & allowed]
            if not queries or (only_docs is not None and not set(finding.get("related_doc_ids", [])) & only_docs):
                yield finding, []
                continue
            items = []
            for document in documents_for(client, finding):
                for query in queries:
                    if matches_logsource(categories.get(query.get("id")), document["source"]):
                        items += envelopes(dict(finding, queries=[query]), [document], detector_type=detector["type"])
                    elif skipped is not None:
                        skipped[query.get("name")] = skipped.get(query.get("name"), 0) + 1
            yield finding, items


def load_state():
    try:
        return json.loads(STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"submitted": []}


def run_once(args, client):
    from send_alert import IngressRejected, submit
    state = load_state()
    seen = set(state["submitted"])
    only = set(json.loads(args.only_docs.read_text(encoding="utf-8"))) if args.only_docs else None
    base = os.environ.get("SOC_RUNTIME_BASE_URL", "http://127.0.0.1:8000") if args.direct else os.environ.get("N8N_BASE_URL", "http://localhost:5678")
    key = os.environ.get("SOC_RUNTIME_SERVICE_KEY" if args.direct else "SOC_INGEST_API_KEY", "")
    count, skipped = 0, {}
    for finding, items in collect(client, min_level=args.min_level, seen=seen, only_docs=only, skipped=skipped):
        for envelope in items:
            if args.dry_run:
                alert = envelope["alert"]
                print(json.dumps({"source_event_id": envelope["source_event_id"], "title": alert["title"], "severity": alert["severity"],
                                  "host": alert.get("hostname"), "source_ip": alert.get("source_ip"), "time": alert["timestamp"]}, ensure_ascii=False))
            else:
                try:
                    ack = submit(envelope, base, key, direct=args.direct)
                except IngressRejected as error:
                    if error.status != 409:
                        raise
                    # A re-scan or recreated detector gives the same log document and rule a new finding id: the alert with
                    # this source_event_id is already stored, so this copy is skipped instead of blocking every later finding.
                    print(json.dumps({"source_event_id": envelope["source_event_id"], "skipped": "already_ingested_different_finding"},
                                     ensure_ascii=False), file=sys.stderr, flush=True)
                    continue
                print(json.dumps({"source_event_id": envelope["source_event_id"], **ack}, ensure_ascii=False), flush=True)
        if not args.dry_run:
            state["submitted"] = (state["submitted"] + [finding["id"]])[-20000:]
            STATE.parent.mkdir(parents=True, exist_ok=True)
            STATE.write_text(json.dumps(state), encoding="utf-8")
        count += 1
        if args.max and count >= args.max:
            break
    if skipped:
        print("logsource mismatch (not forwarded): " + json.dumps(skipped, ensure_ascii=False), file=sys.stderr, flush=True)
    return count


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="OpenSearch URL (default SOC_OPENSEARCH_URL or http://127.0.0.1:9200)")
    parser.add_argument("--min-level", choices=LEVELS, default="high")
    parser.add_argument("--direct", action="store_true", help="Submit to the Python API instead of the n8n webhook")
    parser.add_argument("--dry-run", action="store_true", help="Print envelopes; submit nothing; state unchanged")
    parser.add_argument("--only-docs", type=Path, help="JSON list of document IDs to submit (e.g. a labeled subset)")
    parser.add_argument("--max", type=int, default=0, help="Stop after N findings")
    parser.add_argument("--loop", type=int, default=0, help="Poll every N seconds")
    args = parser.parse_args(argv)
    load_env_file()
    settings = Settings.from_env()
    url = args.url or settings.opensearch_url or "http://127.0.0.1:9200"
    client = OpenSearchClient(replace(settings, opensearch_url=url))
    while True:
        try:
            count = run_once(args, client)
            print(f"processed {count} findings", file=sys.stderr, flush=True)
        except (SiemError, ValueError, OSError) as exc:   # OpenSearch or n8n unavailable: retry next round
            print(f"pull failed: {exc}", file=sys.stderr, flush=True)
            if not args.loop:
                return 1
        if not args.loop:
            return 0
        time.sleep(args.loop)


if __name__ == "__main__":
    sys.exit(main())
