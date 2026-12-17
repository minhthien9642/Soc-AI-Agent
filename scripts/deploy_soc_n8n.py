"""Deploy the SOC alert triage playbook to n8n through its public API.

Creates or updates five credentials (runtime service key, webhook ingest key, AbuseIPDB, VirusTotal, Telegram bot)
and three workflows (playbook errors, Telegram notify, alert triage playbook). Credential values are read from
.env and sent only to n8n; exports contain credential references. The previous unified workflow is backed up,
deactivated and removed so its webhook path can be reused.

    .venv\\Scripts\\python.exe scripts\\deploy_soc_n8n.py            # export only
    .venv\\Scripts\\python.exe scripts\\deploy_soc_n8n.py --deploy   # create/update and activate
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_DIR = ROOT / "n8n" / "workflows"
MANIFEST_PATH = ROOT / "data" / "runtime" / "n8n-deployment.json"
sys.path.insert(0, str(ROOT / "src"))
from socai.integrations.n8n import (ERRORS_NAME, LEGACY_WORKFLOW_NAMES, NOTIFY_NAME, PLAYBOOK_NAME,  # noqa: E402
                                      WORKFLOW_REVISION, build_errors, build_notify, build_playbook, build_workflows)

CREDENTIALS = {
    # role: (name, type, env key, header, allowed domain)
    "backend": ("SOC AI Backend Local", "httpHeaderAuth", "SOC_RUNTIME_SERVICE_KEY", "X-SOC-Service-Key", None),
    "ingest": ("SOC AI Ingest Local", "httpHeaderAuth", "SOC_INGEST_API_KEY", "X-SOC-Ingest-Key", None),
    # Basic auth on the playbook's verdict callback (n8n wait-node resume URL); the runtime signs in as soc-runtime.
    "callback": ("SOC AI Verdict Callback", "httpBasicAuth", "SOC_INGEST_API_KEY", None, None),
    "abuseipdb": ("SOC AbuseIPDB", "httpHeaderAuth", "ABUSEIPDB_API_KEY", "Key", "api.abuseipdb.com"),
    "virustotal": ("SOC VirusTotal", "httpHeaderAuth", "VIRUSTOTAL_API_KEY", "x-apikey", "www.virustotal.com"),
    "telegram": ("SOC Telegram Bot", "telegramApi", "TELEGRAM_BOT_TOKEN", None, None),
}


class DeploymentError(RuntimeError):
    pass


def validate_base_url(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Invalid service URL")
    if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Remote services require HTTPS")
    return value.rstrip("/")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class N8nClient:
    def __init__(self, base_url: str, api_key: str, secrets: list[str]):
        self.base_url, self._api_key = validate_base_url(base_url), api_key
        self._secrets = [value for value in [api_key, *secrets] if value]
        self._opener = urllib.request.build_opener(_NoRedirect())

    def request(self, method: str, path: str, body: Any = None) -> Any:
        payload = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
        request = urllib.request.Request(self.base_url + "/api/v1" + path, data=payload, method=method,
                                         headers={"X-N8N-API-KEY": self._api_key, "Content-Type": "application/json"})
        try:
            with self._opener.open(request, timeout=120) as response:
                raw = response.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                error = json.loads(exc.read(16384))
                detail = str(error.get("message", "")) if isinstance(error, dict) else ""
            except (ValueError, OSError):
                pass
            for secret in self._secrets:
                detail = detail.replace(secret, "[redacted]")
            detail = re.sub(r"[\r\n\x00-\x1f]", " ", detail)[:300]
            raise DeploymentError(f"n8n API {method} {path.split('?')[0]} returned HTTP {exc.code}" + (f": {detail}" if detail else "")) from None
        except urllib.error.URLError:
            raise DeploymentError("n8n is not reachable at " + self.base_url) from None

    def list_all(self, resource: str) -> list[dict[str, Any]]:
        values, cursor = [], None
        while True:
            query = {"limit": "100", **({"cursor": cursor} if cursor else {})}
            page = self.request("GET", f"/{resource}?" + urllib.parse.urlencode(query))
            values.extend(page.get("data", []))
            cursor = page.get("nextCursor")
            if not cursor:
                return values


def load_environment(path: Path) -> dict[str, str]:
    """Read local configuration without executing it; values are never printed."""
    values: dict[str, str] = {}
    if path.exists():
        for raw in path.read_text(encoding="utf-8-sig").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            key, separator, value = line.removeprefix("export ").partition("=")
            if separator and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key.strip()):
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
                    value = value[1:-1]
                values[key.strip()] = value
    values.update(os.environ)
    return values


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def _redact(value: Any, secrets: list[str]) -> Any:
    if isinstance(value, dict):
        return {key: _redact(item, secrets) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact(item, secrets) for item in value]
    if isinstance(value, str):
        for secret in secrets:
            if secret:
                value = value.replace(secret, "[redacted]")
    return value


def write_exports(workflows: list[dict[str, Any]], target: Path = WORKFLOW_DIR) -> None:
    target.mkdir(parents=True, exist_ok=True)
    for old in target.glob("*.json"):
        old.unlink()
    for workflow in workflows:
        filename = re.sub(r"[^a-z0-9]+", "-", workflow["name"].lower()).strip("-") + ".json"
        _write_json(target / filename, workflow)


def credential_data(role: str, value: str, backend_url: str) -> dict[str, str]:
    name, kind, _, header, domain = CREDENTIALS[role]
    if kind == "telegramApi":
        return {"accessToken": value}
    if kind == "httpBasicAuth":
        return {"user": "soc-runtime", "password": value}
    data = {"name": header, "value": value}
    if role == "backend":
        hostname = urllib.parse.urlsplit(backend_url).hostname or "127.0.0.1"
        data.update(allowedHttpRequestDomains="domains", allowedDomains=f"[{hostname}]" if ":" in hostname else hostname)
    elif role == "ingest":
        data["allowedHttpRequestDomains"] = "none"
    else:
        data.update(allowedHttpRequestDomains="domains", allowedDomains=domain)
    return data


def sync_credentials(client: N8nClient, config: dict[str, str], backend_url: str, manifest: dict[str, Any]) -> dict[str, dict[str, str]]:
    existing = client.list_all("credentials")
    references = {}
    for role, (name, kind, env_key, _, _) in CREDENTIALS.items():
        data = credential_data(role, config[env_key], backend_url)
        matches = [item for item in existing if item.get("name") == name and item.get("type") == kind]
        if len(matches) > 1:
            raise DeploymentError("Several n8n credentials are named " + name)
        if matches:
            reference = {"id": str(matches[0]["id"]), "name": name}
            client.request("PATCH", "/credentials/" + urllib.parse.quote(reference["id"], safe=""), {"data": data})
        else:
            created = client.request("POST", "/credentials", {"name": name, "type": kind, "data": data})
            reference = {"id": str(created["id"]), "name": name}
        references[role] = reference
    manifest["credentials"] = references
    return references


def upsert_workflow(client: N8nClient, workflow: dict[str, Any], listed: list[dict[str, Any]], backups: Path, secrets: list[str]) -> str:
    matches = [item for item in listed if item.get("name") == workflow["name"]]
    if len(matches) > 1:
        raise DeploymentError("Several n8n workflows are named " + workflow["name"])
    if matches:
        workflow_id = str(matches[0]["id"])
        previous = client.request("GET", "/workflows/" + workflow_id)
        _write_json(backups / f"{workflow_id}-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.json", _redact(previous, secrets))
        client.request("PUT", "/workflows/" + workflow_id, workflow)
        return workflow_id
    return str(client.request("POST", "/workflows", workflow)["id"])


def retire_legacy(client: N8nClient, listed: list[dict[str, Any]], backups: Path, secrets: list[str]) -> list[str]:
    retired = []
    for item in listed:
        if item.get("name") not in LEGACY_WORKFLOW_NAMES:
            continue
        workflow_id = str(item["id"])
        previous = client.request("GET", "/workflows/" + workflow_id)
        _write_json(backups / f"{workflow_id}-retired-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.json", _redact(previous, secrets))
        if previous.get("active"):
            client.request("POST", f"/workflows/{workflow_id}/deactivate", {})
        for attempt in range(10):  # n8n answers 409 while it is still unpublishing the webhook
            try:
                client.request("DELETE", "/workflows/" + workflow_id)
                break
            except DeploymentError as error:
                if "HTTP 409" not in str(error) or attempt == 9:
                    raise
                time.sleep(2)
        retired.append(item["name"])
    return retired


def deploy(config: dict[str, str], manifest_path: Path = MANIFEST_PATH, export_dir: Path = WORKFLOW_DIR) -> dict[str, Any]:
    required = ["N8N_API_KEY", "TELEGRAM_CHAT_ID"] + [spec[2] for spec in CREDENTIALS.values()]
    missing = [key for key in required if not config.get(key, "").strip()]
    if missing:
        raise DeploymentError("Missing local configuration keys: " + ", ".join(missing))
    n8n_url = validate_base_url(config.get("N8N_BASE_URL", "http://localhost:5678"))
    backend_url = validate_base_url(config.get("SOC_RUNTIME_BASE_URL", "http://127.0.0.1:8000"))
    secrets = [config[key] for key in required if key != "TELEGRAM_CHAT_ID"]
    client = N8nClient(n8n_url, config["N8N_API_KEY"], secrets)
    backups = manifest_path.parent / "n8n-backups"
    manifest: dict[str, Any] = {"n8n_base_url": n8n_url, "backend_base_url": backend_url, "workflows": {}}
    chat, thread = config["TELEGRAM_CHAT_ID"], config.get("TELEGRAM_MESSAGE_THREAD_ID") or None
    references = sync_credentials(client, config, backend_url, manifest)
    listed = client.list_all("workflows")
    retired = retire_legacy(client, listed, backups, secrets)
    listed = [item for item in listed if item.get("name") not in LEGACY_WORKFLOW_NAMES]
    errors_id = upsert_workflow(client, build_errors(references, chat, thread), listed, backups, secrets)
    notify_id = upsert_workflow(client, build_notify(references, chat, thread), listed, backups, secrets)
    playbook_id = upsert_workflow(client, build_playbook(backend_url, references, chat, thread, errors_id), listed, backups, secrets)
    for name, workflow_id, activate in ((ERRORS_NAME, errors_id, False), (NOTIFY_NAME, notify_id, True), (PLAYBOOK_NAME, playbook_id, True)):
        if activate:
            client.request("POST", f"/workflows/{workflow_id}/activate", {})
        state = client.request("GET", "/workflows/" + workflow_id)
        manifest["workflows"][name] = {"id": workflow_id, "active": bool(state.get("active"))}
    manifest.update(version=WORKFLOW_REVISION, retired=retired, updated_at=datetime.now(timezone.utc).isoformat())
    write_exports(build_workflows(backend_url, references, chat, thread, errors_id), export_dir)
    _write_json(manifest_path, manifest)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--env-file", type=Path, default=ROOT / ".env")
    parser.add_argument("--deploy", action="store_true", help="Create/update credentials and workflows in n8n and activate them.")
    args = parser.parse_args(argv)
    config = load_environment(args.env_file)
    try:
        if not args.deploy:
            references = {role: {"id": "CONFIGURE_" + role.upper(), "name": spec[0]} for role, spec in CREDENTIALS.items()}
            workflows = build_workflows(config.get("SOC_RUNTIME_BASE_URL", "http://127.0.0.1:8000"), references,
                                        config.get("TELEGRAM_CHAT_ID") or "CONFIGURE_CHAT_ID", config.get("TELEGRAM_MESSAGE_THREAD_ID") or None)
            write_exports(workflows)
            print(f"Exported {len(workflows)} workflows to {WORKFLOW_DIR}; n8n was not changed.")
            return 0
        manifest = deploy(config)
        for name, record in manifest["workflows"].items():
            print(f"{name}: id={record['id']} active={record['active']}")
        if manifest["retired"]:
            print("Retired: " + ", ".join(manifest["retired"]))
        return 0
    except (DeploymentError, ValueError, KeyError, OSError) as exc:
        print(str(exc) if isinstance(exc, (DeploymentError, ValueError)) else "Deployment could not be completed; check local configuration.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
