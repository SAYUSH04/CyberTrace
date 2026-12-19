# Real threat-intelligence data

CyberTrace enriches every case with outside knowledge before the agent writes its report.
The agent may only cite what these sources returned; a lookup that fails is UNKNOWN, never "clean".

| Source | What it adds | Key | Since |
| --- | --- | --- | --- |
| MITRE ATT&CK (official STIX data) | Technique names, tactics, descriptions and MITRE's mitigations | none | Day 21 |
| AbuseIPDB | IP reputation (abuse score, reports, usage type) | `ABUSEIPDB_API_KEY` | Day 16 |
| VirusTotal | File hashes, IPs, domains: engines that flag it, threat label, file type | `VIRUSTOTAL_API_KEY` | Day 22 |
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

## VirusTotal (Day 22)

Every case's evidence is searched for file hashes (sha256 in records and messages), IPs and domains
(connection destinations). VirusTotal is asked about each real one; the answer shows how many of
its ~70 antivirus engines flag it, the suggested threat label and the file type. It is a hint, not
proof: 0 detections does not mean safe, and a failed lookup is shown as "lookup failed: unknown".

- Never sent out: documentation IPs (203.0.113.x, 198.51.100.x, 192.0.2.x) and documentation or
  internal domains (`.example`, `.test`, `.local`, `.internal`, `example.com`...). Scenario cases
  use stub answers from their `threat_intel.json` (`"hashes"`, `"domains"`).
- Free plan: 4 lookups a minute, 500 a day. CyberTrace never waits: past 4 in a minute the lookup is
  recorded as failed ("limit reached") and the case says so. Answers are cached for a day.

Set up (free key: https://www.virustotal.com/gui/join-us, then your profile, API key):

```bash
# in .env
VIRUSTOTAL_API_KEY=your-key
THREAT_INTEL_PROVIDER=abuseipdb,virustotal

# check it (looks up the harmless EICAR antivirus test file)
cd ~/projects/CyberTrace/backend && source ../.venv/bin/activate
python scripts/check_virustotal.py
```

![VirusTotal on a case](screenshots/virustotal.png)

## AlienVault OTX and abuse.ch (Day 23)

Two more free community sources, asked about the same IPs, hashes and domains:

| Provider name | Service | Answers with |
|---|---|---|
| `otx` | AlienVault OTX | how many threat reports ("pulses") mention it, their names, malware family, tags |
| `abusech` | ThreatFox (IPs, domains, hashes) | malware family, confidence %, threat type, first seen |
| `abusech` | MalwareBazaar (file hashes) | malware family (signature), file name and type, tags |

Same rules as VirusTotal: only real indicators are sent, "not found" means the service has no
record (not that it is safe), and a failed lookup is shown as unknown. Answers are cached for an hour.

Set up (free keys: https://otx.alienvault.com then Settings, API key; https://auth.abuse.ch then Optional, Auth-Key):

```bash
# in .env
OTX_API_KEY=your-otx-key
ABUSECH_API_KEY=your-abusech-key
THREAT_INTEL_PROVIDER=abuseipdb,virustotal,otx,abusech
```

## Is everything ready? `check_live.py`

One command checks every key and service, the ATT&CK data, the Docker lab, Wazuh and the live monitor:

```bash
cd ~/projects/CyberTrace/backend && source ../.venv/bin/activate
python scripts/check_live.py            # add --gemini to also make one real Gemini call
```

Each line says OK, MISSING (no key or not started, with where to get it) or FAILED (the key or
service has a problem, with the error). It uses one lookup of each free quota.
