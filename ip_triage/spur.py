"""Spur Context API client.

Uses the official API (https://docs.spur.us/context-api), never the web page:
    GET https://api.spur.us/v2/context/{ip}
    Header: Token: <SPUR_TOKEN>

Offline mode reads saved JSON responses from a folder instead, so the tool can
be demoed and tested without spending lookups.
"""

from __future__ import annotations

import ipaddress
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

from .cache import Cache

API_URL = "https://api.spur.us/v2/context/{ip}"


class SpurError(Exception):
    pass


class QuotaExhausted(SpurError):
    """Daily budget (local counter) or Spur's own quota (HTTP 429) is used up."""


class SpurClient:
    def __init__(
        self,
        cache: Cache,
        daily_budget: int = 5,
        token: str | None = None,
        offline_dir: str | Path | None = None,
        timeout: float = 15.0,
    ):
        self.cache = cache
        self.daily_budget = daily_budget
        self.token = token if token is not None else os.environ.get("SPUR_TOKEN", "")
        self.offline_dir = Path(offline_dir) if offline_dir else None
        self.timeout = timeout
        self.last_balance: str | None = None

    @property
    def remaining_today(self) -> int:
        return max(0, self.daily_budget - self.cache.used_today())

    def cached(self, ip: str) -> dict | None:
        return self.cache.get(ip)

    def lookup(self, ip: str) -> dict:
        """Return Spur context for ip. Cache first, then spend one lookup."""
        ipaddress.ip_address(ip)  # raises ValueError on junk input, before any URL is built
        hit = self.cache.get(ip)
        if hit is not None:
            return hit
        if self.remaining_today <= 0:
            raise QuotaExhausted(f"daily budget of {self.daily_budget} Spur lookups used")

        body = self._fetch_offline(ip) if self.offline_dir else self._fetch_live(ip)
        self.cache.spend()
        self.cache.put(ip, body)
        return body

    def _fetch_offline(self, ip: str) -> dict:
        path = self.offline_dir / f"{ip}.json"
        if not path.exists():
            # Mirrors what Spur returns for an IP it has nothing on.
            return {"ip": ip}
        return json.loads(path.read_text(encoding="utf-8"))

    def _fetch_live(self, ip: str) -> dict:
        if not self.token:
            raise SpurError("SPUR_TOKEN is not set. Use --offline for sample data.")
        req = urllib.request.Request(
            API_URL.format(ip=ip),
            headers={"Token": self.token, "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                self.last_balance = resp.headers.get("x-balance-remaining")
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                raise QuotaExhausted("Spur returned 429: no queries left this period") from exc
            if exc.code in (401, 403):
                raise SpurError(f"Spur rejected the token (HTTP {exc.code})") from exc
            raise SpurError(f"Spur HTTP {exc.code} for {ip}") from exc
        except urllib.error.URLError as exc:
            raise SpurError(f"could not reach Spur: {exc.reason}") from exc
