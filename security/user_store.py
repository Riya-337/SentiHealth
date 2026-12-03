"""
user_store.py: the dashboard's user accounts in SQLite, one signed row per user.

Replaces data/users.json (one file rewritten whole on every change, so two writers could lose each other's
edit). Each row is a JSON record plus an HMAC over (username, record) made with a key that stays on this host.
A row that does not match its HMAC was changed outside the application: it is reported to the tamper log and
left out, so an edit made straight in the database (for example role -> admin) is not obeyed.

  load()        -> {username: record}, tampered rows left out
  save(users)   -> replaces the table's contents in one transaction (inserts, updates, deletions)
  import_json() -> one-time import of the old users.json (the file is renamed to users.json.migrated)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Callable


class UserStore:
    def __init__(self, db_path: str, key: bytes | Callable[[], bytes], on_tamper: Callable[[str], None] | None = None):
        self.db_path = db_path
        self._key = key
        self._on_tamper = on_tamper or (lambda msg: None)
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        with self._connect() as c:
            c.execute("CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, record TEXT NOT NULL, "
                      "mac TEXT NOT NULL, updated_at TEXT NOT NULL)")
            # Set on the first save. After that an EMPTY users table means the table was wiped (not a fresh install),
            # and a users.json is never imported again: otherwise someone with write access could delete the table and
            # drop in a crafted users.json, which would then be re-signed as genuine.
            c.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL, mac TEXT NOT NULL)")

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass
        return conn

    def _mac(self, username: str, record: str) -> str:
        key = self._key() if callable(self._key) else self._key
        return hmac.new(key, f"{username}\n{record}".encode("utf-8"), hashlib.sha256).hexdigest()

    def _initialized(self) -> bool:
        with self._connect() as c:
            row = c.execute("SELECT v, mac FROM meta WHERE k = 'initialized'").fetchone()
        return bool(row and hmac.compare_digest(row[1], self._mac("meta:initialized", row[0])))

    def load(self) -> dict:
        with self._connect() as c:
            rows = c.execute("SELECT username, record, mac FROM users").fetchall()
        if not rows and self._initialized():
            self._on_tamper(f"[USERS DB TAMPERING DETECTED] The users table in {self.db_path} is empty although accounts "
                            "were created before: it was emptied outside the application.")
        users: dict = {}
        for username, record, mac in rows:
            if not hmac.compare_digest(mac, self._mac(username, record)):
                self._on_tamper(f"[USERS DB TAMPERING DETECTED] Row for '{username}' in {self.db_path} was changed "
                                "outside the application and is ignored.")
                continue
            users[username] = json.loads(record)
        return users

    def save(self, users: dict) -> None:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._connect() as c:   # one transaction: all or nothing
            c.execute("BEGIN IMMEDIATE")
            existing = {r[0] for r in c.execute("SELECT username FROM users")}
            for gone in existing - set(users):
                c.execute("DELETE FROM users WHERE username = ?", (gone,))
            c.execute("INSERT OR REPLACE INTO meta (k, v, mac) VALUES ('initialized', ?, ?)",
                      (now, self._mac("meta:initialized", now)))
            for username, rec in users.items():
                record = json.dumps(rec, sort_keys=True)
                c.execute("INSERT INTO users (username, record, mac, updated_at) VALUES (?, ?, ?, ?) "
                          "ON CONFLICT(username) DO UPDATE SET record=excluded.record, mac=excluded.mac, updated_at=excluded.updated_at",
                          (username, record, self._mac(username, record), now))

    def is_empty(self) -> bool:
        with self._connect() as c:
            return c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0

    def import_json(self, json_path: str) -> int:
        """Import the old users.json if the table is empty. Returns the number of users imported."""
        if not os.path.exists(json_path) or not self.is_empty():
            return 0
        if self._initialized():
            self._on_tamper(f"[USERS DB TAMPERING DETECTED] {json_path} was not imported: the user table was already "
                            "in use and has been emptied, so an old file is not trusted.")
            return 0
        with open(json_path, "rb") as f:
            users = json.loads(f.read().decode("utf-8"))
        if not isinstance(users, dict):
            return 0
        self.save(users)
        os.replace(json_path, json_path + ".migrated")
        return len(users)
