"""Deterministic verdict rules.

These run on every IP whether or not an LLM is available. The LLM may make an
action stricter but can never make it weaker than what these rules decide,
because Spur and log data can carry attacker-controlled text.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .free_checks import IpProfile

ACTIONS = ["ALLOW", "MONITOR", "STEP_UP_MFA", "BLOCK"]
VERDICTS = [
    "CLEAN",
    "DATACENTER",
    "VPN",
    "DATACENTER_PROXY",
    "RESIDENTIAL_PROXY",
    "TOR",
    "INTERNAL",
    "UNKNOWN",
]


def stricter(a: str, b: str) -> str:
    return a if ACTIONS.index(a) >= ACTIONS.index(b) else b


@dataclass
class Verdict:
    ip: str
    verdict: str
    action: str
    reasons: list[str] = field(default_factory=list)
    vpn_operators: list[str] = field(default_factory=list)
    proxy_networks: list[str] = field(default_factory=list)
    spur_checked: bool = False
    ai_rationale: str = ""
    ai_confidence: str = ""
    threat_actor_likelihood: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def attack_signals(p: IpProfile) -> list[str]:
    signals = []
    if len(p.users) >= 5:
        signals.append("password spray pattern")
    if p.successes and p.failures >= 3:
        signals.append("success after repeated failures")
    if any("privileged" in r for r in p.reasons):
        signals.append("privileged account targeted")
    if p.failures >= 10:
        signals.append("high failure volume")
    return signals


def decide(
    profile: IpProfile,
    spur: dict | None,
    allowed_vpn_operators: set[str] = frozenset(),
) -> Verdict:
    ip = profile.ip
    signals = attack_signals(profile)

    if profile.is_internal:
        return Verdict(ip, "INTERNAL", "ALLOW", ["internal or reserved address"])

    if spur is None:
        reasons = ["no Spur lookup (budget used or low priority)"] + profile.reasons
        if profile.is_tor:
            return Verdict(ip, "TOR", "BLOCK", ["known Tor exit node"] + signals)
        action = "STEP_UP_MFA" if signals or profile.score >= 40 else "MONITOR" if profile.score else "ALLOW"
        return Verdict(ip, "UNKNOWN", action, reasons + signals)

    tunnels = spur.get("tunnels") or []
    risks = {str(r).upper() for r in spur.get("risks") or []}
    client = spur.get("client") or {}
    proxies = [str(x) for x in client.get("proxies") or []]
    infra = str(spur.get("infrastructure") or "").upper()
    tunnel_types = {str(t.get("type", "")).upper() for t in tunnels}
    vpn_ops = sorted({str(t.get("operator")) for t in tunnels if t.get("operator")})

    reasons: list[str] = []
    if infra:
        reasons.append(f"infrastructure: {infra}")
    if risks:
        reasons.append(f"Spur risks: {', '.join(sorted(risks))}")

    # 1. Tor
    if profile.is_tor or "TOR" in tunnel_types:
        return Verdict(ip, "TOR", "BLOCK", reasons + ["Tor exit"] + signals, vpn_ops, proxies, True)

    # 2. Proxy networks (callback proxies are devices enrolled in a proxy botnet / SDK)
    is_proxy = "CALLBACK_PROXY" in risks or "PROXY" in tunnel_types or bool(proxies)
    if is_proxy:
        verdict = "DATACENTER_PROXY" if infra == "DATACENTER" else "RESIDENTIAL_PROXY"
        if proxies:
            reasons.append(f"proxy networks seen: {', '.join(proxies)}")
        action = "BLOCK" if signals or vpn_ops else "STEP_UP_MFA"
        if vpn_ops:
            reasons.append("anonymizing VPN and proxy on the same IP")
        return Verdict(ip, verdict, action, reasons + signals, vpn_ops, proxies, True)

    # 3. VPN
    if "VPN" in tunnel_types or vpn_ops:
        if vpn_ops and all(op.upper() in allowed_vpn_operators for op in vpn_ops):
            # An approved VPN explains the IP, not an attack coming through it.
            action = "STEP_UP_MFA" if signals else "ALLOW"
            return Verdict(ip, "VPN", action, reasons + ["approved corporate VPN"] + signals, vpn_ops, proxies, True)
        reasons.append(f"commercial VPN: {', '.join(vpn_ops) or 'unknown operator'}")
        action = "BLOCK" if signals else "STEP_UP_MFA"
        return Verdict(ip, "VPN", action, reasons + signals, vpn_ops, proxies, True)

    # 4. Plain datacenter
    if infra == "DATACENTER" or profile.hosting_org:
        action = "BLOCK" if len(signals) >= 2 else "STEP_UP_MFA" if signals else "MONITOR"
        return Verdict(ip, "DATACENTER", action, reasons + signals, vpn_ops, proxies, True)

    # 5. Looks like a normal user
    action = "STEP_UP_MFA" if signals else "ALLOW"
    return Verdict(ip, "CLEAN", action, reasons + signals, vpn_ops, proxies, True)
