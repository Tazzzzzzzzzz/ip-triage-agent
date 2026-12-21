"""Free, local checks that run before any paid Spur lookup.

These decide two things:
  1. IPs we can settle without Spur (private ranges, known Tor exits).
  2. A priority score, so the few daily Spur lookups go to the riskiest IPs.
"""

from __future__ import annotations

import ipaddress
import json
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .events import SignInEvent

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# RFC 5737 / RFC 3849 documentation ranges. Used by the sample data, so they
# are treated as public when allow_test_nets=True.
TEST_NETS = [
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]


def load_hosting_asns(path: Path | None = None) -> dict[int, str]:
    path = path or DATA_DIR / "hosting_asns.json"
    if not path.exists():
        return {}
    return {int(k): v for k, v in json.loads(path.read_text()).items()}


def load_tor_exits(path: Path | None = None) -> set[str]:
    path = path or DATA_DIR / "tor_exits.txt"
    if not path.exists():
        return set()
    return {
        line.strip()
        for line in path.read_text().splitlines()
        if line.strip() and not line.startswith("#")
    }


@dataclass
class IpProfile:
    """Everything the free checks learned about one IP from the logs."""

    ip: str
    events: int = 0
    failures: int = 0
    successes: int = 0
    users: set[str] = field(default_factory=set)
    countries: set[str] = field(default_factory=set)
    devices: set[str] = field(default_factory=set)
    asn: int | None = None
    hosting_org: str | None = None
    is_tor: bool = False
    is_internal: bool = False
    score: int = 0
    reasons: list[str] = field(default_factory=list)

    def summary(self) -> dict:
        return {
            "events": self.events,
            "failures": self.failures,
            "successes": self.successes,
            "distinct_users": len(self.users),
            "countries": sorted(self.countries),
            "asn": self.asn,
            "hosting_org": self.hosting_org,
            "is_tor": self.is_tor,
            "priority_score": self.score,
            "priority_reasons": self.reasons,
        }


def _is_internal(ip: str, allow_test_nets: bool) -> bool:
    addr = ipaddress.ip_address(ip)
    if allow_test_nets and any(addr in n for n in TEST_NETS):
        return False
    return not addr.is_global


def build_profiles(
    events: list[SignInEvent],
    hosting_asns: dict[int, str],
    tor_exits: set[str],
    privileged_users: set[str] = frozenset(),
    expected_countries: set[str] = frozenset(),
    allow_test_nets: bool = False,
) -> dict[str, IpProfile]:
    profiles: dict[str, IpProfile] = {}
    for ev in events:
        try:
            ip = str(ipaddress.ip_address(ev.ip))
        except ValueError:
            continue  # junk in the IP column
        p = profiles.setdefault(ip, IpProfile(ip=ip))
        p.events += 1
        p.failures += 0 if ev.success else 1
        p.successes += 1 if ev.success else 0
        if ev.user:
            p.users.add(ev.user)
        if ev.country:
            p.countries.add(ev.country)
        if ev.device:
            p.devices.add(ev.device)
        if ev.asn is not None:
            p.asn = ev.asn

    for p in profiles.values():
        p.is_internal = _is_internal(p.ip, allow_test_nets)
        p.is_tor = p.ip in tor_exits
        if p.asn is not None and p.asn in hosting_asns:
            p.hosting_org = hosting_asns[p.asn]
        _score(p, privileged_users, expected_countries)
    return profiles


def _score(p: IpProfile, privileged: set[str], expected_countries: set[str]) -> None:
    """Rank IPs for Spur spend. Higher means look at it first."""
    reasons = p.reasons

    def add(points: int, why: str) -> None:
        p.score += points
        reasons.append(why)

    if p.is_internal:
        p.score = 0
        reasons.append("internal or reserved address, skipped")
        return
    if p.is_tor:
        add(100, "known Tor exit node")
    if p.hosting_org:
        add(25, f"hosting / VPN ASN ({p.hosting_org})")
    if len(p.users) >= 5:
        add(40, f"{len(p.users)} distinct users from one IP (spray pattern)")
    elif len(p.users) >= 2:
        add(10, f"{len(p.users)} distinct users from one IP")
    if p.failures >= 10:
        add(30, f"{p.failures} failed sign-ins")
    elif p.failures >= 3:
        add(15, f"{p.failures} failed sign-ins")
    if p.successes and p.failures >= 3:
        add(20, "success after repeated failures")
    hit_priv = p.users & privileged
    if hit_priv and p.failures:
        add(30, f"privileged account targeted: {', '.join(sorted(hit_priv))}")
    if expected_countries and p.countries - expected_countries:
        add(15, f"unexpected country: {', '.join(sorted(p.countries - expected_countries))}")
    # A clean-looking IP with a success still matters: residential proxies hide here.
    if p.successes and not p.hosting_org and not reasons:
        add(5, "successful sign-in from a consumer-looking IP")
