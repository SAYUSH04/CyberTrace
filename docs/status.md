# Status tracker

Only mark something **Done** when it is implemented and tested.

## December MVP (one agent), Dec 11 to Dec 17

| Day | Goal | Status |
| --- | --- | --- |
| 2026-12-19 | Day 27: real actions on opted-in laptops: approved block_ip / disable_account (and their undo) run through Wazuh active response (Wazuh API from inside the container, `lab.py up --agents` makes the API user in lab/wazuh/api.env); two opt-ins (WAZUH_AR_HOSTS + the CyberTrace script agent/windows/cybertrace-ar.cmd/.ps1 on the laptop); the script refuses administrators, built-ins and anything else; it reports back as an Application event, Wazuh rules 100200/100201 (lab/wazuh/local_rules.xml) make it an alert, and that is the post-action check (case closes only when the laptop confirms); other laptops still get recommended commands; 346 tests passing |
| 2026-12-19 | Day 26: UI overhaul: navigation (Overview, Cases, Evaluation, Health); Overview page with KPI tiles, cases per hour (24 h), severity/status/source bars, top attacking IPs, hosts and ATT&CK techniques (GET /api/overview); attack timeline chart on each case (events by outcome plus case steps); printable incident report (#/cases/<id>/report, print or save as PDF); Health page (GET /api/readiness, same checks as check_live.py, moved to app/health.py); 342 tests passing |
| 2026-12-19 | Day 25: evaluation numbers for the review: Evaluation page and GET /api/evaluation over all cases (hallucination rate, unsupported claims, pass after retry, evidence coverage, reviewer agreement, actions effective, per source), response times next to a measured human baseline (HUMAN_*_SECONDS), scenario accuracy (severity, action, key evidence) in evaluate.py live, `evaluate.py report` writes one Markdown table for the report; 340 tests passing |
| 2026-12-19 | Day 24: Wazuh agents on the team's Windows laptops: `lab.py up --agents` opens Wazuh ports 1514/1515 with an enrollment password (lab/wazuh/authd.pass, not committed; lab containers stay closed); Windows events 4625/4624/4740/4720/4728/4732/4756 and Defender 1116/1117 become typed events; new users, new admins and malware always open a case; offline reports for them; approved actions on a real machine are RECOMMENDED (exact PowerShell/Linux commands shown, nothing run, case ESCALATED); docs/WAZUH_AGENTS.md; 338 tests passing |
| 2026-12-19 | Day 23: AlienVault OTX and abuse.ch (ThreatFox, MalwareBazaar) as providers "otx" and "abusech" for IPs, hashes and domains (report count, malware family, confidence, tags); keys missing or failing = unknown, never clean; scripts/check_live.py readiness check (OK / MISSING / FAILED for Gemini, every intel key, ATT&CK data, lab, Wazuh, monitor); dashboard shows the new answers; 330 tests passing |
| 2026-12-19 | Day 22: VirusTotal for file hashes, IPs and domains found in the evidence (THREAT_INTEL_PROVIDER as a list, e.g. abuseipdb,virustotal); engines flagging, threat label, file type; documentation IPs/domains never sent; 4/min limit without waiting (recorded as a failed lookup), one-day cache; 404 = no record; stub hash answers for scenarios (scenario I); prompt rule 4 covers detection counts; scripts/check_virustotal.py; dashboard shows the VirusTotal answer; 327 tests passing |
| 2026-12-19 | Day 21: official MITRE ATT&CK data: scripts/update_attack.py compacts MITRE's STIX feed (v20.1: 706 techniques, 1,477 mitigation links) into data/attack/; techniques on cases get MITRE's name, tactics (Defense Evasion is now Stealth), description and mitigations; the agent gets them as background; tests fail if a rule uses a retired technique; dashboard "What MITRE says"; docs/THREAT_INTEL.md; 324 tests passing |
| 2026-12-17 | Day 20: 7 new scenarios (L ransomware critical/isolate, M approved scan false positive/no_action, N privilege escalation/disable backdoor account, O insider upload/escalate, P DNS tunnel/more evidence, Q on-call admin info/reject, R SQL injection/block effective then undone); 6 new ATT&CK rules (T1486, T1490, T1068, T1136.001, T1046, T1071.004) and SQL injection under T1190; scripts/fill_dashboard.py (all scenarios decided as expected + real lab attacks: block then undo, kill miner, waiting cases, Wazuh escalation); case list shows response and outcome with status/severity/text filters; old DB rows load (PR 18); planted test 123/123 over 17 scenarios; 319 tests passing |
| 2026-12-17 | Day 19: undo of approved actions (block_ip, disable_account, isolate_host, quarantine_file; simulated and real in the lab, reviewer login + reason, audit, refused for kill_process/reset_password and twice); /api/metrics with time to detect / analyse / decide / contain, decisions and undo counts; dashboard metrics tiles (live) and an Undo panel on closed cases; 274 tests passing |
| 2026-12-17 | Day 18: live mode: background monitor (lab + Wazuh, MONITOR_ENABLED) opens cases by itself; analysis in a worker thread (`?wait=false`); Server-Sent Events at /api/stream; dashboard updates live with pop-ups, Live indicator and a Live monitor box; an attack that grows updates its undecided case (old report to history, re-analysed, cool-down MONITOR_REANALYSE_SECONDS) or opens a follow-up case after a decision; docs/LIVE.md; 269 tests passing |
| 1 | Repo, schemas, scenario A data, Gemini check script | Done (Gemini call not yet run with a real key) |
| 2 | FastAPI + SQLite: POST /api/alerts creates a case | Done |
| 3 | Single agent with structured output + event-ID check | Done with the fake LLM; real Gemini run not yet tested |
| 4 | Pipeline to NEEDS_REVIEW, decision endpoint, simulated action, audit log | Done with the fake LLM |
| 5 | Dashboard: case list, case detail, approve/reject | Done |
| 6 | Scenarios A, F (reject) and broken lookup pass | Done: A, E, F, G pass with canned answers; not yet run with real Gemini |
| 7 | README, demo script, rehearsal | Done: fresh-clone check, SETUP.md, DEMO.md, demo_setup.py. Team rehearsal still to do |
| 8 | Close the gaps found in the review against the knowledge file | Done: Gemini timeout, scenarios C, D, H, request more evidence / escalate, CI. Real Gemini run still to do |
| 9 | Fix the first live Gemini run | Done: schema sent as JSON Schema (400 fix), retries + fallback model for 503/429, `--pause` in live runs. Waiting for the team's re-run |

## Single-agent hardening (Dec 16 onward; five agents parked)

| Day | Goal | Status |
| --- | --- | --- |
| 10 | Claim-level evidence checks (fewer hallucinations) | Done: names in claims must come from cited records, no conclusions in observations, failed lookups never clean or bad, failures listed as unknown, action target backed by a claim |
| 11 | Safer approval flow: policy pre-check, report versions and history | Done: policy checked when the report is ready, decisions bound to the report version, earlier reports kept, full report in the audit log |
| 12 | Measure hallucinations: planted-error catch rate, live repeat runs | Done: `scripts/evaluate.py planted` (56 of 56 planted mistakes caught, 28 of 56 before Day 10, 0 false alarms) and `evaluate.py live --repeat N`. Team's live run still to do |
| 13 | Prompt fixes from live results, dashboard grounding view | Planned (waiting for the team's live run) |

## Five agents (Phase 3, Dec 24 onward)

| Step | Goal | Status |
| --- | --- | --- |
| 1 | Triage, Investigation, Correlation, Verifier and Reporting agents behind `AGENT_MODE=five`; single agent stays the default | Done with offline answers: all 17 scenarios and the lab/Wazuh tests pass in five-agent mode. **Not yet run with real Gemini** |
| 2 | Compare both versions: `evaluate.py live --agents five`, `evaluate.py compare` | Done, waiting for the team's live runs |
| 3 | Dashboard: what each agent did, rejected claims, the Verifier's verdict on each claim | Done |
| 4 | Live comparison, then prompt fixes if needed, then decide which version is the default | To do (needs a Gemini key) |

## Beyond the demo (Dec 16 onward)

| Day | Goal | Status |
| --- | --- | --- |
| 14 | Docker attack lab: real SSH brute force, real auth.log, real block/lock, real post-check | Done: docs/LAB.md, `scripts/lab.py`, dashboard "Check the lab for attacks", CI runs the lab end to end |
| 15 | More response actions with policy, post-checks and scenarios | Done: kill_process, quarantine_file, reset_password (policy rules, simulated and real lab versions, post-checks); scenarios I, J, K; lab endpoint sensor and fake-miner attack |
| 16 | Real threat intel (AbuseIPDB) and MITRE ATT&CK mapping | Done: THREAT_INTEL_PROVIDER=abuseipdb (cached, failures are errors, doc-range IPs stay on the stub), scripts/check_abuseipdb.py; 18 ATT&CK techniques mapped by code rules with their event IDs, shown on each case |
| 17 | Wazuh SIEM connection | Done: real Wazuh 4.14 manager in the lab (syslog from the lab server, no agent), its alerts open cases and serve as evidence, approvals act on the lab server; docs/WAZUH.md |

## Change log

| Date | Change |
| --- | --- |
| 2026-12-16 | Day 17: Wazuh SIEM: optional `wazuh` service in the lab (Wazuh 4.14 manager, auth log forwarded over syslog); Wazuh alerts read from alerts.json as events (E3xxxx, with rule, level, MITRE IDs) and as case alerts (level 10+, one case per IP burst); /api/wazuh/status and /api/wazuh/sync; dashboard "Pull Wazuh alerts"; lab.py up --wazuh, wazuh-sync, demo --kind wazuh; CI wazuh job; 258 tests passing |
| 2026-12-16 | Day 16: real AbuseIPDB client behind lookup_ips (key from .env, one-hour cache, 401/429/timeouts become "lookup failed", documentation-range IPs keep the stub), scripts/check_abuseipdb.py; MITRE ATT&CK mapping by 18 code rules (each technique lists the events that matched), stored on the case, in the audit log and on the dashboard; 251 tests passing |
| 2026-12-16 | Day 15: new actions kill_process, quarantine_file, reset_password with policy (critical processes, system folders, protected accounts), simulated and post-action checks; real lab versions (pkill, /var/quarantine/<sha256>, random password + forced change) with real checks; lab endpoint sensor (new programs and files) and rules LAB-EXEC-TMP / LAB-FILE-TMP; fake-miner attack (`lab.py plant`, `demo --kind malware|dropper`); scenarios I (cryptominer), J (malicious download), K (phished password); events gain file_path; planted test now 78 of 78 over 10 scenarios; 228 tests passing |
| 2026-12-16 | Day 14: Docker attack lab (lab/): target with sshd + rsyslog + iptables, attacker, employee on an internal network; auth.log parser and brute-force detection rule; POST /api/lab/detect, GET /api/lab/status, POST /api/lab/reset; approved block_ip / disable_account / isolate_host run for real in the lab with the commands kept in the case; post-action check reads firewall state, dropped-packet counters, a retry from the attacker and the new log lines; offline lab analyst for LLM_PROVIDER=fake; dashboard Attack lab box; scripts/lab.py; CI lab job; 172 tests passing |
| 2026-12-16 | Day 12: scripts/evaluate.py: planted-error test (10 kinds of planted hallucination across 7 scenarios; catch rate, pre-Day-10 catch rate, false alarms) and live repeat runs (first-try and after-retry pass rate, unsupported claim rate, evidence coverage, expectations met, most-broken rules); first answer kept in the audit log when the retry happens; results in evaluation/results/; 151 tests passing |
| 2026-12-16 | Day 11: policy pre-check when the report is ready (approve blocked and shown in the dashboard if policy would refuse); every decision must name the report_version it was made on (stale decisions refused); earlier reports kept in report_history after "request more evidence"; full report saved in the audit log; 147 tests passing |
| 2026-12-16 | Day 10: evidence check now works claim by claim (IPs/users/hosts named in a claim must be in its cited records; invented IPs fail anywhere; "compromised"/"malicious" etc. not allowed in observations; failed lookups can't be described as clean or bad; failed lookups and down log sources must be in unknowns; target actions need a claim citing the target; uncited alert events are a warning); prompt rules aligned; dashboard marks claims that failed; 144 tests passing |
| 2026-12-13 | Day 9: first live Gemini run (team, in Codespaces) showed 400 "Unknown name additional_properties" and 503 UNAVAILABLE; schema now sent with response_json_schema; 503/429/500/504 retried (2 s, 4 s, 8 s) then GEMINI_FALLBACK_MODEL; check_gemini.py uses the app's client; run_scenarios --live pauses 10 s between scenarios and shows the model; 133 tests passing |
| 2026-12-13 | Day 8: Gemini timeout (GEMINI_TIMEOUT_SECONDS, no double wait); reviewer can escalate or request more evidence (re-analysis with the question); evidence check also rejects invented users/hosts/IPs and warns about prompt injection and high confidence despite contradictions; unavailable log sources recorded and given to the agent; scenarios C (incomplete evidence), D (contradictory evidence), H (prompt injection); GitHub Actions CI; 127 tests passing |
| 2026-12-13 | Day 7: fresh-clone check passed; docs/SETUP.md (Windows + Mac, common errors), docs/DEMO.md (5-minute script, recovery, likely questions), scripts/demo_setup.py; placeholder Gemini key now counts as missing; 100 tests passing |
| 2026-12-13 | Day 6: scenarios E (lookup fails), F (reviewer rejects), G (action fails); scenario runner script and end-to-end test; fixed: approved escalation closed the case, unexpected agent errors left cases stuck in ANALYSING, post-action events were not kept with the case; 99 tests passing |
| 2026-12-10 | Day 5: React + Vite + TypeScript dashboard with case list, case detail (report, evidence check, claims, timeline, intel, events, audit) and approve/reject panel; screenshots in docs/screenshots |
| 2026-12-10 | Day 4: analysis pipeline (intel, agent, evidence check with one feedback retry), reviewer login, decision endpoint bound to exact action and target, policy check, simulated actions, post-action check, ESCALATED state, 79 tests passing |
| 2026-12-10 | Day 3: LLM interface (Gemini + fake), threat-intel stub with found / not found / error, single agent with one retry on invalid JSON, evidence checker (IDs, timeline times, action target), run_agent.py, 53 tests passing |
| 2026-12-10 | Day 2: FastAPI app, SQLite tables (cases, case_events, audit_log), alert normalisation, scenario log search with ok/empty/error results, 8 endpoints, 35 tests passing |
| 2026-12-10 | Day 1: skeleton, schemas (alert, event, agent result, case, decision), scenario A, 21 tests passing |
