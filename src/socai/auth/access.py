from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
import uuid
from dataclasses import dataclass

from socai.storage.store import utcnow

PERMISSIONS = {
    "viewer": {"read"},
    "analyst": {"read", "ingest", "review", "case_write", "run_control"},
    "responder": {"read", "ingest", "review", "case_write", "run_control", "change_approve", "audit_read"},
    "automation": {"read", "ingest", "playbook"},
    "admin": {"read", "ingest", "review", "case_write", "run_control", "change_approve", "audit_read", "playbook", "admin"},
}
USER_ROLES = {"viewer", "analyst", "responder", "admin"}
ITERATIONS = 600_000


class AccessDenied(PermissionError):
    pass


class LoginLocked(AccessDenied):
    pass


@dataclass(frozen=True)
class Principal:
    subject: str
    role: str
    display_name: str
    method: str = "api_key"

    def can(self, permission: str) -> bool:
        return permission in PERMISSIONS.get(self.role, set())

    def public(self) -> dict:
        return {"subject": self.subject, "role": self.role, "display_name": self.display_name, "permissions": sorted(PERMISSIONS.get(self.role, set()))}


def password_hash(password: str, salt: str | None = None) -> str:
    if not isinstance(password, str) or not 12 <= len(password) <= 256:
        raise ValueError("Password must contain 12..256 characters")
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ITERATIONS).hex()
    return f"pbkdf2_sha256${ITERATIONS}${salt}${digest}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, rounds, salt, expected = encoded.split("$")
        if algorithm != "pbkdf2_sha256" or not 600_000 <= int(rounds) <= 2_000_000 or not isinstance(password, str) or len(password) > 256:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(rounds)).hex()
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


class AccessControl:
    def __init__(self, store, settings):
        self.store, self.settings = store, settings
        self.audit = lambda *args, **kwargs: None
        self._dummy = password_hash(secrets.token_urlsafe(24))
        with store._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
                    display_name TEXT NOT NULL, role TEXT NOT NULL, password_hash TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY, subject TEXT NOT NULL,
                    expires_at REAL NOT NULL, created_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS user_api_keys (
                    key_id TEXT PRIMARY KEY, subject TEXT NOT NULL, name TEXT NOT NULL,
                    token_hash TEXT UNIQUE NOT NULL, expires_at REAL NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS auth_attempts (
                    username TEXT NOT NULL, source_hash TEXT NOT NULL, attempted_at REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS auth_attempts_time ON auth_attempts(attempted_at);
            """)

    def principal(self, subject: str, method="session") -> Principal | None:
        if subject == "bootstrap-admin":
            return Principal(subject, "admin", "Administrator", method)
        with self.store._connect() as db:
            row = db.execute("SELECT user_id,role,display_name FROM users WHERE user_id=? AND active=1", (subject,)).fetchone()
        return Principal(row["user_id"], row["role"], row["display_name"], method) if row else None

    def from_key(self, key: str, *, service=False) -> Principal | None:
        if not key:
            return None
        if secrets.compare_digest(key, self.settings.api_key):
            return Principal("bootstrap-admin", "admin", "Administrator")
        service_key = getattr(self.settings, "service_key", "")
        if service and service_key and secrets.compare_digest(key, service_key):
            return Principal("n8n-service", "automation", "n8n automation", "service_key")
        digest = hashlib.sha256(key.encode()).hexdigest()
        with self.store._connect() as db:
            row = db.execute("SELECT subject FROM user_api_keys WHERE token_hash=? AND revoked=0 AND expires_at>?", (digest, time.time())).fetchone()
        return self.principal(row["subject"], "api_key") if row else None

    def from_session(self, token: str) -> Principal | None:
        if not token:
            return None
        with self.store._connect() as db:
            row = db.execute("SELECT subject FROM sessions WHERE token_hash=? AND expires_at>?", (hashlib.sha256(token.encode()).hexdigest(), time.time())).fetchone()
        return self.principal(row["subject"]) if row else None

    def login(self, *, api_key="", username="", password="", source="local") -> tuple[str, Principal]:
        source_hash = hashlib.sha256(source.encode()).hexdigest()
        username = username.strip().lower()[:120]
        now = time.time()
        with self.store._connect() as db:
            ip_count = db.execute("SELECT COUNT(*) FROM auth_attempts WHERE source_hash=? AND attempted_at>?", (source_hash, now - 900)).fetchone()[0]
            user_count = db.execute("SELECT COUNT(*) FROM auth_attempts WHERE username=? AND attempted_at>?", (username, now - 900)).fetchone()[0] if username else 0
        if ip_count >= 20 or user_count >= 5:
            raise LoginLocked("Too many unsuccessful sign-in attempts; retry in 15 minutes")
        identity = None
        if api_key:
            identity = self.from_key(api_key)
        elif username and re.fullmatch(r"[a-z0-9_.@-]{3,120}", username):
            with self.store._connect() as db:
                row = db.execute("SELECT * FROM users WHERE username=? AND active=1", (username,)).fetchone()
            valid = verify_password(password, row["password_hash"] if row else self._dummy)
            if valid and row:
                identity = self.principal(row["user_id"])
        if identity is None or identity.role == "automation":
            with self.store._connect() as db:
                db.execute("INSERT INTO auth_attempts VALUES(?,?,?)", (username, source_hash, now))
            self.audit(None, "auth.login_failed", "identity", username or "api_key", {"source_hash": source_hash})
            raise AccessDenied("Invalid credentials")
        token = secrets.token_urlsafe(36)
        with self.store._connect() as db:
            db.execute("DELETE FROM auth_attempts WHERE username=? AND source_hash=?", (username, source_hash))
            db.execute("INSERT INTO sessions VALUES(?,?,?,?)", (hashlib.sha256(token.encode()).hexdigest(), identity.subject, now + self.settings.session_hours * 3600, utcnow()))
        self.audit(identity, "auth.login", "identity", identity.subject, {})
        return token, identity

    def logout(self, token: str) -> None:
        with self.store._connect() as db:
            db.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))

    def create_user(self, actor: Principal, payload: dict) -> dict:
        if not actor.can("admin"):
            raise AccessDenied("Administrator permission required")
        username = str(payload.get("username", "")).strip().lower()
        display_name = str(payload.get("display_name", "")).strip()
        role = payload.get("role", "analyst")
        if not re.fullmatch(r"[a-z0-9_.@-]{3,120}", username) or not 1 <= len(display_name) <= 120 or role not in USER_ROLES:
            raise ValueError("Invalid username, display name or role")
        encoded = password_hash(payload.get("password"))
        user_id, now = str(uuid.uuid4()), utcnow()
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
                raise ValueError("Username already exists")
            db.execute("INSERT INTO users VALUES(?,?,?,?,?,1,?,?)", (user_id, username, display_name, role, encoded, now, now))
        self.audit(actor, "user.created", "user", user_id, {"username": username, "role": role})
        return next(item for item in self.list_users() if item["user_id"] == user_id)

    def list_users(self) -> list[dict]:
        with self.store._connect() as db:
            return [dict(row) for row in db.execute("SELECT user_id,username,display_name,role,active,created_at,updated_at FROM users ORDER BY username")]

    def update_user(self, actor: Principal, user_id: str, payload: dict) -> dict:
        if not actor.can("admin"):
            raise AccessDenied("Administrator permission required")
        if not payload or not set(payload) <= {"role", "active", "password"}:
            raise ValueError("Allowed user changes: role, active, password")
        changes = {}
        if "role" in payload:
            if payload["role"] not in USER_ROLES:
                raise ValueError("Invalid role")
            changes["role"] = payload["role"]
        if "active" in payload:
            if not isinstance(payload["active"], bool):
                raise ValueError("active must be boolean")
            changes["active"] = int(payload["active"])
        if "password" in payload:
            changes["password_hash"] = password_hash(payload["password"])
        changes["updated_at"] = utcnow()
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM users WHERE user_id=?", (user_id,)).fetchone():
                raise KeyError(user_id)
            db.execute("UPDATE users SET " + ",".join(key + "=?" for key in changes) + " WHERE user_id=?", (*changes.values(), user_id))
            if "password_hash" in changes or changes.get("active") == 0:
                db.execute("DELETE FROM sessions WHERE subject=?", (user_id,))
                db.execute("UPDATE user_api_keys SET revoked=1 WHERE subject=?", (user_id,))
        self.audit(actor, "user.updated", "user", user_id, {"fields": sorted(payload)})
        return next(item for item in self.list_users() if item["user_id"] == user_id)

    def issue_key(self, actor: Principal, name: str) -> dict:
        if not name.strip() or len(name) > 120 or actor.role == "automation":
            raise ValueError("Invalid API key name")
        token, key_id, expiry = "soc_" + secrets.token_urlsafe(36), str(uuid.uuid4()), time.time() + 30 * 86400
        with self.store._connect() as db:
            db.execute("INSERT INTO user_api_keys VALUES(?,?,?,?,?,0,?)", (key_id, actor.subject, name.strip(), hashlib.sha256(token.encode()).hexdigest(), expiry, utcnow()))
        self.audit(actor, "api_key.created", "api_key", key_id, {"name": name.strip()})
        return {"key_id": key_id, "name": name.strip(), "token": token, "expires_at": expiry}

    def list_keys(self, actor: Principal) -> list[dict]:
        with self.store._connect() as db:
            return [dict(row) for row in db.execute("SELECT key_id,name,expires_at,revoked,created_at FROM user_api_keys WHERE subject=? ORDER BY created_at DESC", (actor.subject,))]

    def revoke_key(self, actor: Principal, key_id: str) -> None:
        with self.store._connect() as db:
            row = db.execute("SELECT subject FROM user_api_keys WHERE key_id=?", (key_id,)).fetchone()
            if not row:
                raise KeyError(key_id)
            if row["subject"] != actor.subject and not actor.can("admin"):
                raise AccessDenied("Cannot revoke another user's API key")
            db.execute("UPDATE user_api_keys SET revoked=1 WHERE key_id=?", (key_id,))
        self.audit(actor, "api_key.revoked", "api_key", key_id, {})
