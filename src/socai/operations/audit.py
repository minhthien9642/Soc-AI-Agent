from __future__ import annotations

import hashlib
import hmac
import json

from socai.auth.access import Principal
from socai.storage.store import encode, utcnow


class AuditTrail:
    @staticmethod
    def _actor(actor):
        return actor.public() if isinstance(actor, Principal) else {"subject": str(actor or "anonymous"), "role": "system" if actor else "anonymous"}

    def _audit_db(self, db, actor, action, resource_type, resource_id, details):
        previous = db.execute("SELECT entry_hash FROM audit_log ORDER BY audit_id DESC LIMIT 1").fetchone()
        previous_hash = previous[0] if previous else "0" * 64
        created = utcnow()
        payload = encode(self.safe({"actor": self._actor(actor), "action": action, "resource_type": resource_type, "resource_id": resource_id, "details": details, "created_at": created}))
        digest = hmac.new(self.signing_key, (previous_hash + payload).encode(), hashlib.sha256).hexdigest()
        db.execute("INSERT INTO audit_log(payload,previous_hash,entry_hash,created_at) VALUES(?,?,?,?)", (payload, previous_hash, digest, created))

    def audit(self, actor, action, resource_type, resource_id, details):
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._audit_db(db, actor, action, resource_type, resource_id, details)

    def list_audit(self, after=0, limit=100, offset=None):
        limit = max(1, min(limit, 500))
        with self.store._connect() as db:
            if offset is None:
                rows = db.execute("SELECT * FROM audit_log WHERE audit_id>? ORDER BY audit_id LIMIT ?", (max(0, after), limit)).fetchall()
                total = None
            else:
                # Trang mới nhất trước cho giao diện; chuỗi hash vẫn kiểm tra theo thứ tự tăng dần.
                total = db.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
                rows = db.execute("SELECT * FROM audit_log ORDER BY audit_id DESC LIMIT ? OFFSET ?", (limit, max(0, offset))).fetchall()
        items = [{"audit_id": row["audit_id"], **json.loads(row["payload"]), "previous_hash": row["previous_hash"], "entry_hash": row["entry_hash"]} for row in rows]
        result = {"items": items, "cursor": items[-1]["audit_id"] if items else after}
        if total is not None:
            result.update(total=total, offset=max(0, offset), limit=limit)
        return result

    def verify_audit(self):
        previous, count = "0" * 64, 0
        with self.store._connect() as db:
            for row in db.execute("SELECT * FROM audit_log ORDER BY audit_id"):
                expected = hmac.new(self.signing_key, (previous + row["payload"]).encode(), hashlib.sha256).hexdigest()
                if row["previous_hash"] != previous or not hmac.compare_digest(expected, row["entry_hash"]):
                    return {"valid": False, "checked": count, "failed_at": row["audit_id"]}
                previous, count = row["entry_hash"], count + 1
        return {"valid": True, "checked": count, "head": previous, "scope": "Local append-only HMAC chain; export the head to independent storage for protection against tail truncation"}
