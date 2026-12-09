"""SQLite transactions, password verification, and the authenticated audit chain."""
import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
INITIAL_MAC = "0" * 64
SESSION_TTL = 8 * 60 * 60
AUDIT_FIELDS = ("seq", "actor_id", "action", "document_id", "target", "detail",
                "occurred_at", "previous_mac")


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def password_hash(password, salt):
    return hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt),
                          n=2**15, r=8, p=1, maxmem=96 * 1024**2).hex()


def parse_audit_key(value):
    """Decode a 32-byte audit key from 64 hex characters or base64."""
    text = value.strip()
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        raw = None
    if raw is None:
        padded = text + "=" * (-len(text) % 4)
        for altchars in (None, b"-_"):
            try:
                raw = base64.b64decode(padded, altchars=altchars, validate=True)
                break
            except binascii.Error:
                continue
        if raw is None:
            raise RuntimeError("Set TRUSTVAULT_AUDIT_KEY to 32 random bytes in hex or base64.")
    if len(raw) != 32:
        raise RuntimeError("The audit key must be 32 bytes.")
    return raw


class Store:
    def __init__(self, directory, production=False):
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with self.connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript((ROOT / "schema.sql").read_text(encoding="utf-8"))
        configured = (os.environ.get("TRUSTVAULT_AUDIT_KEY") or "").strip()
        with self.transaction() as db:
            key_file = self.directory / "audit.key"
            if configured:
                self.audit_key = parse_audit_key(configured)
            elif production:
                raise RuntimeError("Set TRUSTVAULT_AUDIT_KEY to 32 random bytes in hex or base64.")
            elif key_file.is_file():
                self.audit_key = key_file.read_bytes()
            elif db.execute("SELECT 1 FROM audit LIMIT 1").fetchone() is None:
                self.audit_key = secrets.token_bytes(32)
                fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as key:
                    key.write(self.audit_key)
            else:
                raise RuntimeError("The existing audit key is missing.")
            if len(self.audit_key) != 32:
                raise RuntimeError("The audit key must be 32 bytes.")
            latest = db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            if latest and not hmac.compare_digest(self.mac(latest), latest["mac"]):
                raise RuntimeError("The audit head does not verify with the configured key.")

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.directory / "trustvault.sqlite3", timeout=10,
                             isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            yield db
        finally:
            db.close()

    @contextmanager
    def transaction(self, write=True):
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def mac(self, record):
        canonical = json.dumps([record[field] for field in AUDIT_FIELDS],
                               ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return hmac.new(self.audit_key, canonical, hashlib.sha256).hexdigest()

    def log(self, db, actor, action, document=None, target=None, detail=None):
        latest = db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        if latest and not hmac.compare_digest(self.mac(latest), latest["mac"]):
            raise RuntimeError("The audit head is invalid.")
        values = (latest["seq"] + 1 if latest else 1, actor, action, document, target,
                  detail, now_iso(), latest["mac"] if latest else INITIAL_MAC)
        db.execute("INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (*values, self.mac(dict(zip(AUDIT_FIELDS, values)))))

    def verify(self, db, expected=None):
        seq, previous = 0, INITIAL_MAC
        for row in db.execute("SELECT * FROM audit ORDER BY seq"):
            seq += 1
            if (row["seq"] != seq or row["previous_mac"] != previous
                    or not hmac.compare_digest(row["mac"], self.mac(row))):
                raise ValueError(f"Audit verification failed at entry {seq}.")
            previous = row["mac"]
        head = f"{seq}:{previous}"
        if expected is not None and not hmac.compare_digest(expected, head):
            raise ValueError("The current audit head differs from the saved checkpoint.")
        return head

    def new_session(self, db, user_id=None, old=None):
        now = int(time.time())
        db.execute("DELETE FROM sessions WHERE expires <= ? OR token_hash = ?", (now, old))
        token = secrets.token_urlsafe(32)
        db.execute("INSERT INTO sessions VALUES (?, ?, ?, ?)",
                   (digest(token), user_id, secrets.token_urlsafe(32), now + SESSION_TTL))
        return token

