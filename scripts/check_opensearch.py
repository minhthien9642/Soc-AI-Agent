"""Check the OpenSearch context connector configured in .env (read-only).

Without --file: connect and print the cluster name/version.
With --file: run the exact context query triage would run for that alert JSON
and print what the model would see. Credentials are never printed.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from socai.config import Settings  # noqa: E402
from socai.ingest.opensearch import (OpenSearchClient, SiemError, configured, fetch_finding_documents,  # noqa: E402
                              finding_references, index_patterns, query_context)
from socai.storage.store import normalize  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", type=Path, help="Alert JSON (raw alert or {source_system, alert} envelope)")
    parser.add_argument("--window", type=int, help="Minutes before/after the alert event time")
    parser.add_argument("--entity", choices=("host", "user", "ip", "hash"))
    parser.add_argument("--show-query", action="store_true", help="Print the OpenSearch query body")
    args = parser.parse_args(argv)
    settings = Settings.from_env()
    if not configured(settings):
        print("OpenSearch is off. Set SOC_OPENSEARCH_ENABLED=true and SOC_OPENSEARCH_URL in .env.")
        return 2
    print(f"Endpoint: {settings.opensearch_url} | indices: {', '.join(index_patterns(settings))} | time field: {settings.opensearch_time_field}")
    try:
        info = OpenSearchClient(settings).ping()
        print(f"Connected: cluster={info.get('cluster_name')} version={info.get('version', {}).get('number')}")
        if not args.file:
            return 0
        document = json.loads(args.file.read_text(encoding="utf-8-sig"))
        envelope = document if "alert" in document else {"source_system": "opensearch", "alert": document}
        normalized = normalize(envelope)
        if args.show_query:
            from socai.ingest.opensearch import build_context_query, load_fields
            body, _, _ = build_context_query(normalized, window_minutes=args.window or settings.opensearch_window_minutes,
                                             limit=settings.opensearch_max_events, time_field=settings.opensearch_time_field,
                                             fields=load_fields()[0], entity_type=args.entity)
            print(json.dumps(body, indent=2, ensure_ascii=False))
        data = query_context(settings, normalized, window_minutes=args.window, entity_type=args.entity)
        print(f"Window {data['window']['start']} .. {data['window']['end']} | matching {data['total_matching']} | shown {data['returned']} | per index {data['indices']}")
        for event in data["events"]:
            print(f"- {event['timestamp']} [{event['index']}] {', '.join(event['matched_entities'])}")
            print("    " + json.dumps(event["fields"], ensure_ascii=False)[:400])
        if finding_references(normalized)[0]:
            found = fetch_finding_documents(settings, normalized)
            print(f"Finding documents: {found['found']}/{found['requested']} from {found['index']}")
        return 0
    except SiemError as exc:
        print(f"FAILED [{exc.code}]: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
