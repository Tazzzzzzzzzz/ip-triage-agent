"""Account-level hunt for threat actors behind residential proxies and VPNs.

Residential proxies are hard because the IP looks like a normal home user, often
in the victim's own country. So this module stops looking at IPs on their own
and looks at each account's history instead:

  * a successful sign-in from an IP triaged as a proxy, VPN or Tor
  * a proxy exit in the user's usual country (geo-matching evasion)
  * impossible travel between two successful sign-ins
  * first-seen device, country or network (ASN) for that account
  * the account was hit by a password spray and later signed in successfully

Each account gets a score, a severity and a recommended response.
"""

from __future__ import annotations

import math
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .events import SignInEvent
from .free_checks import IpProfile
from .policy import Verdict

ANONYMIZERS = {"RESIDENTIAL_PROXY", "DATACENTER_PROXY", "VPN", "TOR"}
PROXIES = {"RESIDENTIAL_PROXY", "DATACENTER_PROXY"}
MAX_SPEED_KMH = 900  # faster than a commercial flight
MIN_BASELINE = 2  # successful sign-ins needed before "first seen" means anything

SEVERITIES = ["low", "medium", "high"]


@dataclass
class AccountFinding:
    user: str
    score: int = 0
    severity: str = "low"
    response: str = ""
    indicators: list[str] = field(default_factory=list)
    suspicious_ips: list[str] = field(default_factory=list)
    ai_summary: str = ""

    def add(self, points: int, why: str, ip: str | None = None) -> None:
        if why in self.indicators:
            return  # count each indicator once
        self.score += points
        self.indicators.append(why)
        if ip and ip not in self.suspicious_ips:
            self.suspicious_ips.append(ip)

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def _parse_time(text: str) -> datetime | None:
    try:
        # Entra exports seven fractional digits, which Python 3.10 rejects.
        text = re.sub(r"(\.\d{6})\d+", r"\1", text.strip())
        t = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    # No offset means UTC. Mixing the two kinds would crash the sort.
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def _travel(prev: SignInEvent, cur: SignInEvent, t_prev: datetime, t_cur: datetime) -> str | None:
    hours = (t_cur - t_prev).total_seconds() / 3600
    if None not in (prev.lat, prev.lon, cur.lat, cur.lon):
        km = haversine_km(prev.lat, prev.lon, cur.lat, cur.lon)
        if km < 100:
            return None
        speed = km / max(hours, 1 / 60)  # floor at one minute
        if speed > MAX_SPEED_KMH:
            return f"impossible travel: {km:.0f} km in {hours * 60:.0f} min ({prev.ip} -> {cur.ip})"
        return None
    if prev.country and cur.country and prev.country != cur.country and hours < 1:
        return f"country changed {prev.country} -> {cur.country} within {hours * 60:.0f} min"
    return None


def hunt(
    events: list[SignInEvent],
    profiles: dict[str, IpProfile],
    verdicts: list[Verdict],
) -> list[AccountFinding]:
    by_ip = {v.ip: v for v in verdicts}
    spray_ips = {ip for ip, p in profiles.items() if len(p.users) >= 5}

    per_user: dict[str, list[tuple[datetime, SignInEvent]]] = defaultdict(list)
    for ev in events:
        t = _parse_time(ev.timestamp)
        if ev.user and t is not None:
            per_user[ev.user].append((t, ev))

    findings = []
    for user, rows in per_user.items():
        rows.sort(key=lambda r: r[0])
        f = AccountFinding(user=user)
        seen_devices: set[str] = set()
        seen_countries: set[str] = set()
        seen_asns: set[int] = set()
        baseline = 0
        sprayed_at: datetime | None = None
        last_ok: tuple[datetime, SignInEvent] | None = None

        for t, ev in rows:
            v = by_ip.get(ev.ip)
            verdict = v.verdict if v else "UNKNOWN"

            if ev.ip in spray_ips and not ev.success:
                sprayed_at = sprayed_at or t
                f.add(5, f"targeted by password spray from {ev.ip}", ev.ip)

            if not ev.success:
                continue

            if verdict in PROXIES:
                f.add(40, f"successful sign-in through a {verdict.lower().replace('_', ' ')} ({ev.ip})", ev.ip)
                if ev.country and ev.country in seen_countries:
                    f.add(10, f"proxy exit in the user's usual country ({ev.country}), likely geo-matched", ev.ip)
            elif verdict == "TOR":
                f.add(40, f"successful sign-in over Tor ({ev.ip})", ev.ip)
            elif verdict == "VPN":
                ops = ", ".join(v.vpn_operators) or "unknown"
                f.add(15, f"successful sign-in over commercial VPN {ops} ({ev.ip})", ev.ip)

            if sprayed_at and t >= sprayed_at:
                f.add(25, "successful sign-in after being targeted by a spray", ev.ip)

            if baseline >= MIN_BASELINE:
                anonymized = verdict in ANONYMIZERS
                if ev.device and ev.device not in seen_devices:
                    f.add(20 if anonymized else 10, f"first-seen device '{ev.device}'", ev.ip if anonymized else None)
                if ev.country and ev.country not in seen_countries:
                    f.add(10, f"first-seen country {ev.country}", ev.ip if anonymized else None)
                if ev.asn is not None and ev.asn not in seen_asns:
                    f.add(10 if anonymized else 5, f"first-seen network AS{ev.asn}", ev.ip if anonymized else None)

            if last_ok is not None:
                why = _travel(last_ok[1], ev, last_ok[0], t)
                if why:
                    if verdict in ANONYMIZERS and ev.device and ev.device in seen_devices:
                        # Same known device suddenly "abroad" through a VPN is usually just the VPN.
                        f.add(10, why + " (known device, likely VPN egress)", ev.ip)
                    else:
                        f.add(30, why, ev.ip)

            last_ok = (t, ev)
            baseline += 1
            if ev.device:
                seen_devices.add(ev.device)
            if ev.country:
                seen_countries.add(ev.country)
            if ev.asn is not None:
                seen_asns.add(ev.asn)

        if f.score == 0:
            continue
        f.severity = "high" if f.score >= 60 else "medium" if f.score >= 30 else "low"
        f.response = RESPONSES[f.severity]
        findings.append(f)

    findings.sort(key=lambda f: (-f.score, f.user))
    return findings


RESPONSES = {
    "high": "Revoke sessions and refresh tokens, reset the password, check for new MFA methods "
    "or inbox rules, and block the listed IPs.",
    "medium": "Confirm the sign-in with the user out of band and require MFA on the next sign-in.",
    "low": "Monitor. No action unless it repeats.",
}
