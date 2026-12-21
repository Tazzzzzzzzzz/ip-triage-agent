"""SQLite cache for Spur results plus a daily lookup budget counter.

The free Spur tier is 5 lookups a day, so a lookup must never be spent twice on
the same IP while the cached answer is still fresh.
"""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_TTL_SECONDS = 7 * 24 * 3600  # residential proxy IPs churn, so a week max


class Cache:
    def __init__(self, path: str | Path = ".ip_triage_cache.sqlite", ttl_seconds: int = DEFAULT_TTL_SECONDS):
        self.ttl = ttl_seconds
        self.db = sqlite3.connect(str(path))
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS spur (ip TEXT PRIMARY KEY, fetched_at REAL, body TEXT)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS budget (day TEXT PRIMARY KEY, used INTEGER)"
        )
        self.db.commit()

    # ---- Spur results -------------------------------------------------
    def get(self, ip: str) -> dict | None:
        row = self.db.execute("SELECT fetched_at, body FROM spur WHERE ip = ?", (ip,)).fetchone()
        if not row:
            return None
        fetched_at, body = row
        if time.time() - fetched_at > self.ttl:
            return None
        return json.loads(body)

    def put(self, ip: str, body: dict) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO spur (ip, fetched_at, body) VALUES (?, ?, ?)",
            (ip, time.time(), json.dumps(body)),
        )
        self.db.commit()

    # ---- Daily budget -------------------------------------------------
    @staticmethod
    def _today() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")

    def used_today(self) -> int:
        row = self.db.execute("SELECT used FROM budget WHERE day = ?", (self._today(),)).fetchone()
        return row[0] if row else 0

    def spend(self) -> None:
        self.db.execute(
            "INSERT INTO budget (day, used) VALUES (?, 1) "
            "ON CONFLICT(day) DO UPDATE SET used = used + 1",
            (self._today(),),
        )
        self.db.commit()

    def close(self) -> None:
        self.db.close()
