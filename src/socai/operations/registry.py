from __future__ import annotations

import ipaddress
import json
import uuid
from datetime import datetime, timedelta, timezone

from socai.auth.access import AccessDenied
from socai.operations.policy import SLA_MINUTES
from socai.storage.store import encode, utcnow
from socai.triage.evidence import command_fields


class Registry:
    def list_assets(self):
        with self.store._connect() as db:
            rows = db.execute("SELECT * FROM asset_inventory ORDER BY name LIMIT 1000").fetchall()
            changes = [dict(r) for r in db.execute("SELECT * FROM approved_changes ORDER BY created_at DESC LIMIT 500")]
        return {"items": [dict(r) | {"hostnames": json.loads(r["hostnames"]), "ip_addresses": json.loads(r["ip_addresses"])} for r in rows], "changes": changes, "source_system": "local_asset_registry"}

    def upsert_asset(self, payload, actor):
        if not actor.can("admin"):
            raise AccessDenied("Administrator permission required for asset registry changes")
        keys = {"asset_id", "name", "hostnames", "ip_addresses", "criticality", "owner", "business_role", "external_reference"}
        if not isinstance(payload, dict) or not set(payload) <= keys:
            raise ValueError("Invalid asset fields")
        asset_id, name = payload.get("asset_id"), payload.get("name")
        if not isinstance(asset_id, str) or not 1 <= len(asset_id) <= 120 or not isinstance(name, str) or not 1 <= len(name) <= 200:
            raise ValueError("Asset ID and name are required")
        hosts, addresses = payload.get("hostnames", []), payload.get("ip_addresses", [])
        if not isinstance(hosts, list) or not isinstance(addresses, list) or len(hosts) > 50 or len(addresses) > 50 or any(not isinstance(h, str) or not 1 <= len(h) <= 253 for h in hosts):
            raise ValueError("Invalid hostnames or IP addresses")
        try:
            addresses = sorted({str(ipaddress.ip_address(ip)) for ip in addresses})
        except (ValueError, TypeError):
            raise ValueError("Invalid asset IP address") from None
        priority = payload.get("criticality", "p3")
        if priority not in SLA_MINUTES:
            raise ValueError("Invalid asset criticality")
        texts = [payload.get(key, "") for key in ("owner", "business_role", "external_reference")]
        if any(not isinstance(v, str) or len(v) > 1000 for v in texts):
            raise ValueError("Invalid asset metadata")
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO asset_inventory VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(asset_id) DO UPDATE SET name=excluded.name,hostnames=excluded.hostnames,ip_addresses=excluded.ip_addresses,criticality=excluded.criticality,owner=excluded.owner,business_role=excluded.business_role,external_reference=excluded.external_reference,updated_by=excluded.updated_by,updated_at=excluded.updated_at", (asset_id, name, encode(sorted({h.casefold() for h in hosts})), encode(addresses), priority, *texts, actor.subject, utcnow()))
            self._audit_db(db, actor, "asset.updated", "asset", asset_id, {"criticality": priority, "source_system": "local_asset_registry"})
        return {"asset_id": asset_id, "updated": True}

    def approve_change(self, payload, actor):
        if not actor.can("change_approve"):
            raise AccessDenied("Change-approval permission required")
        if not set(payload) <= {"asset_id", "account", "description", "external_reference", "valid_from", "valid_until", "approved_commands"}:
            raise ValueError("Invalid approved-change fields")
        try:
            start = datetime.fromisoformat(payload.get("valid_from", "").replace("Z", "+00:00"))
            end = datetime.fromisoformat(payload.get("valid_until", "").replace("Z", "+00:00"))
            if start.tzinfo is None or end.tzinfo is None or end <= start or end - start > timedelta(days=30):
                raise ValueError
        except (ValueError, TypeError, AttributeError):
            raise ValueError("Approved change needs timezone-aware dates and a window of at most 30 days") from None
        description, reference = payload.get("description"), payload.get("external_reference")
        account = payload.get("account")
        commands = payload.get("approved_commands", [])
        if not isinstance(commands, list) or len(commands) > 20 or any(not isinstance(value, str) or not 1 <= len(value.strip()) <= 4000 for value in commands):
            raise ValueError("approved_commands must contain at most 20 exact command lines")
        if not isinstance(description, str) or not 10 <= len(description) <= 4000 or not isinstance(reference, str) or not 3 <= len(reference) <= 1000 or (account is not None and (not isinstance(account, str) or len(account) > 200)):
            raise ValueError("A change needs description, external reference and a valid account scope")
        change_id = str(uuid.uuid4())
        with self.store._connect() as db:
            if not db.execute("SELECT 1 FROM asset_inventory WHERE asset_id=?", (payload.get("asset_id"),)).fetchone():
                raise ValueError("Asset must exist before an approved change is recorded")
            db.execute("INSERT INTO approved_changes(change_id,asset_id,account,description,external_reference,valid_from,valid_until,approved_by,active,created_at,approved_commands) VALUES(?,?,?,?,?,?,?,?,1,?,?)", (change_id, payload["asset_id"], account, self.safe(description), self.safe(reference), start.astimezone(timezone.utc).isoformat(), end.astimezone(timezone.utc).isoformat(), actor.subject, utcnow(), encode(self.safe([value.strip() for value in commands]))))
            self._audit_db(db, actor, "change.approved_record", "change", change_id, {"asset_id": payload["asset_id"], "external_reference": reference})
        return {"change_id": change_id, "asset_id": payload["asset_id"], "active": True}

    def revoke_change(self, change_id, actor):
        if not actor.can("change_approve"):
            raise AccessDenied("Change-approval permission required")
        with self.store._connect() as db:
            if not db.execute("SELECT 1 FROM approved_changes WHERE change_id=?", (change_id,)).fetchone():
                raise KeyError(change_id)
            db.execute("UPDATE approved_changes SET active=0 WHERE change_id=?", (change_id,))
            self._audit_db(db, actor, "change.revoked", "change", change_id, {})
        return {"change_id": change_id, "active": False}

    def asset_context(self, run_id):
        run = self.store.get_run(run_id)
        if not run:
            raise KeyError(run_id)
        normalized = run["normalized"]
        raw_agent = normalized["raw"].get("agent")
        agent_id = str(raw_agent.get("id", "")) if isinstance(raw_agent, dict) else ""
        hosts, ips = normalized["entities"]["hosts"], normalized["entities"]["ips"]
        try:
            event = datetime.fromisoformat(str(normalized.get("event_time", "")).replace("Z", "+00:00"))
            event_time = event.astimezone(timezone.utc).isoformat() if event.tzinfo else None
        except (ValueError, TypeError):
            event_time = None
        with self.store._connect() as db:
            rows = db.execute("SELECT * FROM asset_inventory WHERE asset_id=? OR EXISTS(SELECT 1 FROM json_each(hostnames) WHERE value IN (SELECT value FROM json_each(?))) OR EXISTS(SELECT 1 FROM json_each(ip_addresses) WHERE value IN (SELECT value FROM json_each(?))) LIMIT 50", (agent_id, encode([h.casefold() for h in hosts]), encode(ips))).fetchall()
            assets, changes = [], []
            for row in rows:
                assets.append(dict(row) | {"hostnames": json.loads(row["hostnames"]), "ip_addresses": json.loads(row["ip_addresses"])})
                if event_time:
                    candidates = db.execute("SELECT * FROM approved_changes WHERE asset_id=? AND active=1 AND valid_from<=? AND valid_until>=?", (row["asset_id"], event_time, event_time)).fetchall()
                    changes.extend(dict(c) for c in candidates if not c["account"] or c["account"] in normalized["entities"]["users"])
        # Distinguish business approval context from an HTTP Authorization
        # credential header, which the shared secret redactor must always hide.
        observed = {value.strip() for field, value in command_fields(normalized).items()
                    if not field.casefold().endswith("parentcommandline") and isinstance(value, str) and value.strip()}
        scoped = set()
        for change in changes:
            approved = json.loads(change.get("approved_commands") or "[]")
            change["approved_commands"] = approved
            matched = observed.intersection(approved)
            change["command_scope_match"] = bool(matched)
            scoped.update(matched)
        positive_scope_match = bool(observed) and observed <= scoped
        return {"assets": assets, "matching_change_context": changes, "event_time_used": event_time,
                "authorization_status": "context_available" if changes else "unknown",
                "positive_scope_match": positive_scope_match,
                "scope": "Asset/account/time matching is context only. positive_scope_match requires every observed command to exactly match an explicitly approved command; it is legitimacy context, not proof of safety or execution.", "source_system": "local_asset_registry"}
