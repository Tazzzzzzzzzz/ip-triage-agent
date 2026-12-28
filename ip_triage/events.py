"""Load sign-in events from a CSV or JSON export.

The loader is deliberately forgiving about column names so the same tool works
with an Entra ID SigninLogs export (KQL), a Rapid7 InsightIDR / LEQL export, or a
hand-made CSV. Each row becomes a SignInEvent.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

# Column aliases, lower-cased. First match wins.
ALIASES = {
    "ip": ["ip", "ipaddress", "source_ip", "src_ip", "source_address", "client_ip"],
    "user": ["user", "userprincipalname", "username", "account", "user_name"],
    "timestamp": ["timestamp", "timegenerated", "time", "event_time", "createddatetime"],
    "result": ["result", "resulttype", "outcome", "status", "authentication_result"],
    "country": ["country", "location", "countryorregion", "geoip_country"],
    "asn": ["asn", "autonomoussystemnumber", "as_number"],
    "device": ["device", "deviceid", "user_agent", "useragent", "client_app"],
    "lat": ["lat", "latitude", "geoip_latitude"],
    "lon": ["lon", "lng", "longitude", "geoip_longitude"],
}

# Values that mean the sign-in succeeded. Entra uses ResultType "0".
SUCCESS_VALUES = {"0", "success", "succeeded", "true", "allowed", "pass"}


@dataclass
class SignInEvent:
    ip: str
    user: str = ""
    timestamp: str = ""
    success: bool = False
    country: str = ""
    asn: int | None = None
    device: str = ""
    lat: float | None = None
    lon: float | None = None
    raw: dict = field(default_factory=dict, repr=False)


def _pick(row: dict, key: str) -> str:
    lowered = {k.lower().strip(): v for k, v in row.items() if k}
    for alias in ALIASES[key]:
        value = lowered.get(alias)
        if value not in (None, ""):
            return str(value).strip()
    return ""


def normalise_ip(text: str) -> str:
    """Return one canonical form per address, so every lookup by IP agrees.

    Handles ports ("192.0.2.1:443", "[2001:db8::1]:443"), IPv4-mapped IPv6
    ("::ffff:192.0.2.1") and mixed-case IPv6. Anything else is returned unchanged.
    """
    host = re.sub(r"^\[(.+)\](:\d+)?$", r"\1", text)
    host = re.sub(r"^(\d+\.\d+\.\d+\.\d+):\d+$", r"\1", host)
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return text
    return str(getattr(addr, "ipv4_mapped", None) or addr)


def _coordinate(text: str, limit: int) -> float | None:
    """Exports write a missing location as empty, "NaN" or "null". All of them mean None.

    NaN would otherwise compare false with everything and switch the travel check off.
    """
    try:
        value = float(text)
    except ValueError:
        return None
    return value if abs(value) <= limit else None  # also false for NaN


def _to_event(row: dict) -> SignInEvent | None:
    ip = _pick(row, "ip")
    if not ip:
        return None
    asn_text = _pick(row, "asn").upper().removeprefix("AS")
    return SignInEvent(
        ip=normalise_ip(ip),
        user=_pick(row, "user").lower(),
        timestamp=_pick(row, "timestamp"),
        success=_pick(row, "result").lower() in SUCCESS_VALUES,
        country=_pick(row, "country").upper(),
        asn=int(asn_text) if asn_text.isdigit() else None,
        device=_pick(row, "device"),
        lat=_coordinate(_pick(row, "lat"), 90),
        lon=_coordinate(_pick(row, "lon"), 180),
        raw=row,
    )


def load_events(path: str | Path) -> list[SignInEvent]:
    # Only real newlines end a row. str.splitlines() also splits on characters such as
    # U+2028, which would let a crafted user agent forge extra sign-in rows.
    path = Path(path)
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() in {".json", ".jsonl", ".ndjson"}:
        stripped = text.strip()
        if stripped.startswith("["):
            rows = json.loads(stripped)
        else:
            rows = [json.loads(line) for line in stripped.split("\n") if line.strip()]
    else:
        rows = list(csv.DictReader(io.StringIO(text, newline="")))
    events = [_to_event(r) for r in rows if isinstance(r, dict)]
    return [e for e in events if e is not None]
