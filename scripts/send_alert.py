"""Submit one JSON alert to SOC ingress; the running worker processes it next."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from socai.config import load_env_file
from socai.inference.client import NoRedirect
from socai.storage.store import encode


class IngressRejected(ValueError):
    """Ingress refused this one alert (HTTP status in .status); retrying the same alert cannot succeed."""

    def __init__(self, message, status):
        super().__init__(message)
        self.status = status


def submit(envelope, base_url, key, *, direct=False, attempts=3):
    parsed = urlsplit(base_url)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or (parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"})):
        raise ValueError("Configure a local HTTP or remote HTTPS ingress without URL credentials")
    if not key or len(key) < 24:
        raise ValueError("Configure the local ingest/service key or run bootstrap first")
    body = encode(envelope).encode()
    if len(body) > 1_048_576:
        raise ValueError("Alert exceeds 1 MiB")
    if not 1 <= attempts <= 5:
        raise ValueError("Retry attempts must be 1..5")
    endpoint = base_url.rstrip("/") + ("/api/alerts" if direct else "/webhook/soc-ai")
    headers = {"Content-Type": "application/json", "Idempotency-Key": hashlib.sha256(body).hexdigest(),
               "X-SOC-Service-Key" if direct else "X-SOC-Ingest-Key": key}
    opener = build_opener(NoRedirect())
    for attempt in range(attempts):
        try:
            request = Request(endpoint, data=body, headers=headers, method="POST")
            with opener.open(request, timeout=30) as response:
                status, raw = response.status, response.read(1_048_577)
            if status != 202 or len(raw) > 1_048_576:
                raise ValueError("Ingress did not return a valid durable acknowledgement")
            document = json.loads(raw)
            if not isinstance(document, dict) or not isinstance(document.get("run_id"), str) or not isinstance(document.get("case_id"), str):
                raise ValueError("Ingress acknowledgement is missing investigation identifiers")
            return {key: document.get(key) for key in ("run_id", "alert_id", "case_id", "analysis_status", "priority", "duplicate")}
        except HTTPError as error:
            if error.code not in {429, 500, 502, 503, 504} or attempt == attempts - 1:
                raise IngressRejected("Ingress returned HTTP " + str(error.code) + "; no successful ingestion is assumed", error.code) from None
        except (URLError, TimeoutError, OSError):
            if attempt == attempts - 1:
                raise ValueError("Ingress is unavailable; retry the same alert and identity later") from None
        if attempt < attempts - 1:
            time.sleep(min(2 ** attempt, 8))
    raise ValueError("Ingress did not acknowledge the alert")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", required=True, type=Path, help="One JSON alert or an existing {source_system,alert} envelope")
    parser.add_argument("--source", default="opensearch")
    parser.add_argument("--event-id", help="Unique source record identifier, not Windows/Sysmon event type")
    parser.add_argument("--direct", action="store_true", help="Use Python ingestion directly when intentionally bypassing n8n")
    args = parser.parse_args(argv)
    try:
        load_env_file()
        if args.file.stat().st_size > 1_048_576:
            raise ValueError("Alert file exceeds 1 MiB")
        def reject(value):
            raise ValueError("Non-finite JSON values are invalid")
        alert = json.loads(args.file.read_text(encoding="utf-8-sig"), parse_constant=reject)
        if not isinstance(alert, dict) or not alert:
            raise ValueError("Alert must be a non-empty JSON object")
        envelope = alert if isinstance(alert.get("alert"), dict) and isinstance(alert.get("source_system"), str) else {"source_system": args.source, "alert": alert}
        if args.event_id:
            envelope["source_event_id"] = args.event_id
        base = os.environ.get("SOC_RUNTIME_BASE_URL", "http://127.0.0.1:8000") if args.direct else os.environ.get("N8N_BASE_URL", "http://localhost:5678")
        key = os.environ.get("SOC_RUNTIME_SERVICE_KEY" if args.direct else "SOC_INGEST_API_KEY", "")
        print(json.dumps(submit(envelope, base, key, direct=args.direct), ensure_ascii=False))
        return 0
    except FileNotFoundError:
        print("Alert file not found. Create the JSON file passed to --file first.", file=sys.stderr)
        return 1
    except json.JSONDecodeError as error:
        print(f"Invalid JSON alert file (line {error.lineno}, column {error.colno}).", file=sys.stderr)
        return 1
    except UnicodeError:
        print("Alert file must contain UTF-8 encoded JSON.", file=sys.stderr)
        return 1
    except (ValueError, OSError) as error:
        # No raw payload, URL, key, response body or provider exception is logged.
        message = str(error) if isinstance(error, ValueError) and not isinstance(error, (json.JSONDecodeError, UnicodeError)) else "Cannot read a valid JSON alert file"
        print(message, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
