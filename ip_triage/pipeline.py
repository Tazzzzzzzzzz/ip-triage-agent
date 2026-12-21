"""The triage pipeline: free checks -> pick top IPs -> Spur -> rules -> AI review."""

from __future__ import annotations

from dataclasses import dataclass, field

from .free_checks import IpProfile
from .policy import Verdict, decide
from .spur import QuotaExhausted, SpurClient, SpurError


@dataclass
class TriageResult:
    verdicts: list[Verdict] = field(default_factory=list)
    spur_spent: int = 0
    spur_from_cache: int = 0
    skipped_for_budget: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def triage(
    profiles: dict[str, IpProfile],
    spur: SpurClient,
    analyst=None,
    min_score: int = 10,
    allowed_vpn_operators: set[str] = frozenset(),
) -> TriageResult:
    result = TriageResult()

    # Highest priority first, so the daily budget goes where it matters.
    ranked = sorted(profiles.values(), key=lambda p: (-p.score, p.ip))

    for p in ranked:
        spur_data = None
        if not p.is_internal:
            cached = spur.cached(p.ip)
            if cached is not None:
                spur_data = cached
                result.spur_from_cache += 1
            elif p.is_tor:
                pass  # already settled for free, don't spend a lookup
            elif p.score >= min_score:
                try:
                    spur_data = spur.lookup(p.ip)
                    result.spur_spent += 1
                except QuotaExhausted:
                    result.skipped_for_budget.append(p.ip)
                except SpurError as exc:
                    result.errors.append(f"{p.ip}: {exc}")

        verdict = decide(p, spur_data, allowed_vpn_operators)
        # Only send IPs worth an analyst's time to the model.
        if analyst is not None and verdict.verdict != "INTERNAL" and (p.score >= min_score or verdict.spur_checked):
            try:
                verdict = analyst.review(p, spur_data, verdict)
            except Exception as exc:  # keep the rule verdict if the AI call fails
                result.errors.append(f"{p.ip}: AI review failed: {exc}")
        result.verdicts.append(verdict)
    return result
