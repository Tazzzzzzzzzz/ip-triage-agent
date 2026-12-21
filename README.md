# ip-triage-agent

AI-assisted triage of sign-in source IPs, plus an account-level hunt for threat
actors hiding behind residential proxies.

- **IP triage:** works out whether an IP is a VPN, a residential proxy, a
  datacenter proxy, Tor or a normal user, and recommends
  **ALLOW / MONITOR / STEP_UP_MFA / BLOCK**.
- **Account hunt:** joins those verdicts with each account's sign-in history to
  find likely takeovers, and recommends a response.

Both write KQL and Rapid7 LEQL you can paste into a hunt.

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
sign-in export ─► free checks ─► rank by risk ─► Spur (top few only) ─► rules ─► AI review ─► IP report
                                                                                        │
                                              account history ─► account hunt ─► AI incident summary ─► account report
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

5. **Account hunt** (`hunt.py`). Residential proxies are hard to catch by IP
   alone, because the exit looks like a home broadband user, often in the
   victim's own country. So the hunt walks each account's history in time order
   and scores:

   | Indicator | Points |
   | --- | --- |
   | Successful sign-in through a residential or datacenter proxy, or Tor | 40 |
   | Proxy exit in the user's usual country (geo-matched evasion) | 10 |
   | Successful sign-in after the account was hit by a password spray | 25 |
   | Impossible travel (over 900 km/h between two successful sign-ins) | 30 |
   | Same, but on a known device through a VPN (usually just the VPN) | 10 |
   | First-seen device, more if it arrives through an anonymizer | 10 / 20 |
   | Successful sign-in over a commercial VPN | 15 |
   | First-seen country or network (ASN) | 5 to 10 |

   60 or more is **high** (revoke sessions, reset the password, check for new
   MFA methods and inbox rules), 30 or more is **medium** (confirm with the user
   out of band), anything else is **low**. With `--ai`, the model writes an
   incident summary for medium and high accounts. Like the IP review, it can
   raise a severity but never lower it.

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

Outputs land in `out/`:

| File | What it is |
| --- | --- |
| `report.json` | Verdict, action and reasons for every IP |
| `block_signins.kql` / `.leql` | Sign-ins from BLOCK and STEP_UP_MFA IPs |
| `blocklist.txt` | One BLOCK IP per line |
| `account_findings.json` | Score, severity, indicators and response per account |
| `account_hunt.kql` | Follow-up hunt: flagged sign-ins, new MFA methods, inbox rules |
| `account_hunt.leql` | Flagged accounts from flagged IPs in InsightIDR |
 Nothing is blocked automatically:
review the files before they go into a firewall or Conditional Access.

### Input format

CSV or JSON. Column names are matched loosely, so an Entra `SigninLogs` export
(`IPAddress`, `UserPrincipalName`, `ResultType`, `Location`,
`AutonomousSystemNumber`, `DeviceId`, `Latitude`, `Longitude`) or an InsightIDR
export (`source_ip`, `user`, `result`) both work. Device and latitude/longitude
columns are optional. Without coordinates, impossible travel falls back to a
country change within an hour. See `queries/` for export queries.

## Tests

```bash
python -m unittest discover -s tests -t .
```

The tests use the sample data and a fake LLM client, so they spend no Spur
lookups and no API credit.

## Roadmap

- Refresh the Tor exit list and hosting ASN list automatically.
- Session-level signals: token reuse from a second IP, and user agent drift.
