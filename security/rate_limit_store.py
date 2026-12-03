"""
rate_limit_store.py: per-client request limits kept in SQLite, so they survive a restart and are shared by
every worker process (an in-memory counter is per worker and starts again at zero on each restart).

  allow(key, per_minute)  -> True and records the hit, or False when `key` already used its quota this minute
  clear()                 -> forget all hits (tests)
"""
from __future__ import annotations

import os
import sqlite3
import time
from typing import Callable

WINDOW_SEC = 60


class RateLimitStore:
    def __init__(self, db_path: str | Callable[[], str]):
        self._path = db_path
        self._ready: set[str] = set()
        self._last_purge = 0.0

    def _connect(self) -> sqlite3.Connection:
        path = self._path() if callable(self._path) else self._path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        conn = sqlite3.connect(path, timeout=10, isolation_level=None)   # autocommit; BEGIN is explicit below
        if path not in self._ready:
            conn.execute("CREATE TABLE IF NOT EXISTS rate_hits (key TEXT NOT NULL, ts REAL NOT NULL)")
            conn.execute("CREATE INDEX IF NOT EXISTS rate_hits_key ON rate_hits (key, ts)")
            self._ready.add(path)
        return conn

    def allow(self, key: str, per_minute: int, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")   # one writer at a time: two workers cannot both take the last slot
            conn.execute("DELETE FROM rate_hits WHERE key = ? AND ts < ?", (key, now - WINDOW_SEC))
            used = conn.execute("SELECT COUNT(*) FROM rate_hits WHERE key = ?", (key,)).fetchone()[0]
            if used >= per_minute:
                conn.execute("COMMIT")
                return False
            conn.execute("INSERT INTO rate_hits (key, ts) VALUES (?, ?)", (key, now))
            if now - self._last_purge > 300:   # drop other clients' expired rows now and then
                conn.execute("DELETE FROM rate_hits WHERE ts < ?", (now - WINDOW_SEC,))
                self._last_purge = now
            conn.execute("COMMIT")
            return True
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def clear(self) -> None:
        conn = self._connect()
        try:
            conn.execute("DELETE FROM rate_hits")
        finally:
            conn.close()


class FailedAttemptStore:
    """Running count of failed logins per user name and per address, kept in SQLite so that a restart (or
    a second worker) does not reset the count below the lockout threshold.

      add(keys, now)            record one failure for each key
      recent(key, window, now)  timestamps (seconds) of this key's failures inside the window
      forget(keys)              drop all failures of these keys (after a successful login)
      clear()                   forget everything (tests)
    """

    def __init__(self, db_path: str | Callable[[], str]):
        self._path = db_path
        self._ready: set[str] = set()

    def _connect(self) -> sqlite3.Connection:
        path = self._path() if callable(self._path) else self._path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        conn = sqlite3.connect(path, timeout=10, isolation_level=None)
        if path not in self._ready:
            conn.execute("CREATE TABLE IF NOT EXISTS failed_attempts (key TEXT NOT NULL, ts REAL NOT NULL)")
            conn.execute("CREATE INDEX IF NOT EXISTS failed_attempts_key ON failed_attempts (key, ts)")
            self._ready.add(path)
        return conn

    def add(self, keys, now: float | None = None) -> None:
        now = time.time() if now is None else now
        rows = [(k, now) for k in keys if k]
        if not rows:
            return
        conn = self._connect()
        try:
            conn.executemany("INSERT INTO failed_attempts (key, ts) VALUES (?, ?)", rows)
        finally:
            conn.close()

    def recent(self, key: str, window: float, now: float | None = None) -> list[float]:
        now = time.time() if now is None else now
        conn = self._connect()
        try:
            conn.execute("DELETE FROM failed_attempts WHERE ts < ?", (now - window,))
            return [r[0] for r in conn.execute("SELECT ts FROM failed_attempts WHERE key = ? ORDER BY ts", (key,))]
        finally:
            conn.close()

    def forget(self, keys) -> None:
        conn = self._connect()
        try:
            for k in keys:
                if k:
                    conn.execute("DELETE FROM failed_attempts WHERE key = ?", (k,))
        finally:
            conn.close()

    def clear(self) -> None:
        conn = self._connect()
        try:
            conn.execute("DELETE FROM failed_attempts")
        finally:
            conn.close()


class PendingLoginStore:
    """Second-factor step is only valid right after the password step: login() marks the user, verify-otp
    needs the mark (and removes it on success). Without it anyone who knew a user name and could guess or
    replay a code could skip the password factor.

      mark(username, ttl)   the password was just verified
      valid(username)       a mark exists and has not expired
      consume(username)     remove it (successful second factor)
    """

    def __init__(self, db_path: str | Callable[[], str]):
        self._path = db_path
        self._ready: set[str] = set()

    def _connect(self) -> sqlite3.Connection:
        path = self._path() if callable(self._path) else self._path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        conn = sqlite3.connect(path, timeout=10, isolation_level=None)
        if path not in self._ready:
            conn.execute("CREATE TABLE IF NOT EXISTS pending_logins (username TEXT PRIMARY KEY, expires REAL NOT NULL)")
            self._ready.add(path)
        return conn

    def mark(self, username: str, ttl: float = 300.0, now: float | None = None) -> None:
        now = time.time() if now is None else now
        conn = self._connect()
        try:
            conn.execute("DELETE FROM pending_logins WHERE expires < ?", (now,))
            conn.execute("INSERT OR REPLACE INTO pending_logins (username, expires) VALUES (?, ?)", (username, now + ttl))
        finally:
            conn.close()

    def valid(self, username: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        conn = self._connect()
        try:
            row = conn.execute("SELECT expires FROM pending_logins WHERE username = ?", (username,)).fetchone()
            return bool(row and row[0] >= now)
        finally:
            conn.close()

    def consume(self, username: str) -> None:
        conn = self._connect()
        try:
            conn.execute("DELETE FROM pending_logins WHERE username = ?", (username,))
        finally:
            conn.close()

    def clear(self) -> None:
        conn = self._connect()
        try:
            conn.execute("DELETE FROM pending_logins")
        finally:
            conn.close()
