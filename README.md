# ip-triage-agent

AI-assisted triage of sign-in source IPs. It works out whether an IP is a VPN,
a residential proxy, a datacenter proxy, Tor or a normal user, then recommends
**ALLOW / MONITOR / STEP_UP_MFA / BLOCK** and writes KQL and Rapid7 LEQL you
can paste into a hunt.

IP context comes from the [Spur Context API](https://docs.spur.us/context-api).

## Respecting Spur

- **Offline by default.** Without `--live` the tool reads saved sample
  responses from `samples/spur/` and never calls Spur.
- **Official API only**, with your own key in `SPUR_TOKEN`. It never scrapes the
  spur.us web page.
- **Tiny budget.** Live mode defaults to 3 lookups a day and refuses more than 5.
- **Cache first.** Every answer is cached for 7 days, so one IP is never paid
  for twice. Tor exits and internal IPs are settled for free and never sent.

## How it works

```
sign-in export ─► free checks ─► rank by risk ─► Spur (top few only) ─► rules ─► AI review ─► report + KQL/LEQL
```

1. **Free checks** (`free_checks.py`): private ranges, a local Tor exit list,
   known hosting ASNs, and log behaviour such as password spray, failures then
   success, privileged targets and unexpected countries. Each IP gets a
   priority score.
2. **Spur** (`spur.py`): only the highest scoring IPs, up to the daily budget.
3. **Rules** (`policy.py`): a deterministic verdict. For example, a callback
   proxy on a home ISP is `RESIDENTIAL_PROXY`; a commercial VPN with no attack
   pattern is `STEP_UP_MFA`; any proxy or VPN plus a spray pattern is `BLOCK`.
4. **AI review** (`analyst.py`, optional `--ai`): writes the ticket notes
   and rates how likely it is that a threat actor is hiding behind the proxy.
   **The AI can make an action stricter but never weaker.** Enrichment data can
   contain attacker-written text, so a prompt injection cannot allowlist an IP.

## Quick start

```bash
# Offline demo, no keys needed
python -m ip_triage samples/signins.csv --privileged admin@example.com --expected-countries GB

# Add the AI review (pip install -r requirements.txt, set ANTHROPIC_API_KEY)
python -m ip_triage samples/signins.csv --ai

# Real data, real Spur key, opt-in
export SPUR_TOKEN=...
python -m ip_triage my_export.csv --live --budget 3 --allowed-vpn YOUR_CORP_VPN
```

Outputs land in `out/`: `report.json`, `block_signins.kql`,
`block_signins.leql` and `blocklist.txt`. Nothing is blocked automatically:
review the files before they go into a firewall or Conditional Access.

### Input format

CSV or JSON. Column names are matched loosely, so an Entra `SigninLogs` export
(`IPAddress`, `UserPrincipalName`, `ResultType`, `Location`,
`AutonomousSystemNumber`) or an InsightIDR export (`source_ip`, `user`,
`result`) both work. See `queries/` for export queries.

## Tests

```bash
python -m unittest discover -s tests -t .
```

The tests use the sample data and a fake LLM client, so they spend no Spur
lookups and no API credit.

## Roadmap

- Residential proxy threat actor hunting: join Spur proxy tags with impossible
  travel, new device and session behaviour per account.
- Refresh the Tor exit list and hosting ASN list automatically.
