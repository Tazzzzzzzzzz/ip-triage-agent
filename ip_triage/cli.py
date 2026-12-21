"""Command line entry point.

    python -m ip_triage samples/signins.csv              # offline, sample Spur data, no AI
    python -m ip_triage samples/signins.csv --ai         # add the AI analyst review
    python -m ip_triage export.csv --live --budget 3     # real Spur API, opt-in only

Offline is the default. The live Spur API is only used with --live, a
SPUR_TOKEN env var, and a small daily budget, so the free tier is never hammered.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import rules
from .cache import Cache
from .events import load_events
from .hunt import hunt
from .free_checks import build_profiles, load_hosting_asns, load_tor_exits
from .pipeline import triage
from .spur import SpurClient

ROOT = Path(__file__).resolve().parent.parent
SAMPLE_SPUR_DIR = ROOT / "samples" / "spur"
MAX_LIVE_BUDGET = 5  # Spur's free tier. Never go above it.


def _csv_set(value: str) -> set[str]:
    return {v.strip() for v in value.split(",") if v.strip()}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ip_triage", description=__doc__.splitlines()[0])
    ap.add_argument("events", help="CSV or JSON export of sign-in events")
    ap.add_argument("--live", action="store_true", help="use the real Spur API (needs SPUR_TOKEN)")
    ap.add_argument("--budget", type=int, default=3, help=f"max Spur lookups per day (live cap {MAX_LIVE_BUDGET})")
    ap.add_argument("--min-score", type=int, default=10, help="priority score needed before spending a lookup")
    ap.add_argument("--ai", action="store_true", help="have the AI analyst review each verdict (needs ANTHROPIC_API_KEY)")
    ap.add_argument("--privileged", default="", help="comma list of privileged accounts")
    ap.add_argument("--expected-countries", default="", help="comma list of ISO country codes, e.g. GB,IE")
    ap.add_argument("--allowed-vpn", default="", help="comma list of approved Spur VPN operator names")
    ap.add_argument("--cache", default=".ip_triage_cache.sqlite", help="cache file path")
    ap.add_argument("--out", default="out", help="folder for report and rule files")
    args = ap.parse_args(argv)

    if args.live and args.budget > MAX_LIVE_BUDGET:
        ap.error(f"--budget above {MAX_LIVE_BUDGET} is not allowed in live mode")

    events = load_events(args.events)
    profiles = build_profiles(
        events,
        hosting_asns=load_hosting_asns(),
        tor_exits=load_tor_exits(),
        privileged_users={u.lower() for u in _csv_set(args.privileged)},
        expected_countries={c.upper() for c in _csv_set(args.expected_countries)},
        allow_test_nets=not args.live,
    )

    # Offline runs get their own cache so sample data never mixes with real lookups.
    cache_path = args.cache if args.live else args.cache.replace(".sqlite", ".offline.sqlite")
    cache = Cache(cache_path)
    spur = SpurClient(
        cache,
        daily_budget=args.budget,
        offline_dir=None if args.live else SAMPLE_SPUR_DIR,
    )

    analyst = None
    if args.ai:
        from .analyst import Analyst, review_account

        analyst = Analyst()

    result = triage(
        profiles,
        spur,
        analyst=analyst,
        min_score=args.min_score,
        allowed_vpn_operators={v.upper() for v in _csv_set(args.allowed_vpn)},
    )
    remaining = spur.remaining_today
    cache.close()

    # Idea 2: join account behaviour with the IP verdicts.
    findings = hunt(events, profiles, result.verdicts)
    if analyst is not None:
        by_ip = {v.ip: v for v in result.verdicts}
        for f in findings:
            if f.severity in ("medium", "high"):
                try:
                    review_account(analyst, f, by_ip)
                except Exception as exc:
                    result.errors.append(f"{f.user}: AI account review failed: {exc}")

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(
        json.dumps([v.to_dict() for v in result.verdicts], indent=2), encoding="utf-8"
    )
    (out / "block_signins.kql").write_text(rules.kql(result.verdicts), encoding="utf-8")
    (out / "block_signins.leql").write_text(rules.leql(result.verdicts), encoding="utf-8")
    (out / "blocklist.txt").write_text(rules.blocklist(result.verdicts), encoding="utf-8")
    (out / "account_findings.json").write_text(
        json.dumps([f.to_dict() for f in findings], indent=2), encoding="utf-8"
    )
    (out / "account_hunt.kql").write_text(rules.account_hunt_kql(findings), encoding="utf-8")
    (out / "account_hunt.leql").write_text(rules.account_hunt_leql(findings), encoding="utf-8")

    mode = "LIVE" if args.live else "OFFLINE (sample data)"
    print(f"Mode: {mode} | IPs: {len(profiles)} | Spur lookups spent: {result.spur_spent} "
          f"| from cache: {result.spur_from_cache} | left today: {remaining}")
    print(f"{'IP':<40} {'VERDICT':<18} {'ACTION':<12} WHY")
    for v in result.verdicts:
        why = "; ".join(v.reasons[:3])
        print(f"{v.ip:<40} {v.verdict:<18} {v.action:<12} {why}")
    if findings:
        print(f"\n{'ACCOUNT':<28} {'SEVERITY':<9} {'SCORE':<6} TOP INDICATORS")
        for f in findings:
            print(f"{f.user:<28} {f.severity:<9} {f.score:<6} {'; '.join(f.indicators[:3])}")
    if result.skipped_for_budget:
        print(f"\nOut of budget, not looked up: {', '.join(result.skipped_for_budget)}")
    for err in result.errors:
        print(f"error: {err}", file=sys.stderr)
    print(f"\nWrote {out}/report.json, block_signins.kql, block_signins.leql, blocklist.txt,")
    print("  account_findings.json, account_hunt.kql, account_hunt.leql")
    return 0
