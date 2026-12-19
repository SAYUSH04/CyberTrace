# Real threat-intelligence data

CyberTrace enriches every case with outside knowledge before the agent writes its report.
The agent may only cite what these sources returned; a lookup that fails is UNKNOWN, never "clean".

| Source | What it adds | Key | Since |
| --- | --- | --- | --- |
| MITRE ATT&CK (official STIX data) | Technique names, tactics, descriptions and MITRE's mitigations | none | Day 21 |
| AbuseIPDB | IP reputation (abuse score, reports, usage type) | `ABUSEIPDB_API_KEY` | Day 16 |
| VirusTotal | File hashes, IPs, domains | `VIRUSTOTAL_API_KEY` | Day 22 (planned) |
| AlienVault OTX, abuse.ch | Pulses, malware URLs and IOCs | keys | Day 23 (planned) |

## MITRE ATT&CK (Day 21)

Detection rules in `backend/app/attack/mapping.py` decide **which** technique matched, from the case's
events. **What** that technique is comes from MITRE's own data, kept in
`data/attack/enterprise-attack.compact.json` (ATT&CK Enterprise; version shown on each case):

- the official name and tactics (e.g. ATT&CK v18+ renamed the Defense Evasion tactic to Stealth),
- MITRE's description,
- MITRE's mitigations (M-numbers) and how each applies.

The agent receives the matched techniques and their mitigations as background for its recommendation
(it must still cite events, not technique IDs). The dashboard shows them under "What MITRE says".

Refresh to the newest ATT&CK release (MITRE publishes about twice a year):

```bash
cd ~/projects/CyberTrace/backend && source ../.venv/bin/activate
python scripts/update_attack.py         # downloads about 55 MB from MITRE's GitHub, writes the compact file
pytest tests/test_attack_and_intel.py   # fails if a rule now uses a revoked or renamed technique
```

![ATT&CK with MITRE mitigations](screenshots/attack-mitigations.png)
