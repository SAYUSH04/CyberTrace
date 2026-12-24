# CyberTrace

Agentic AI system for cybersecurity incident investigation and response, with human approval before any action.
Final-year B.Tech project, MES College of Engineering, Kuttippuram (2026-27).

> **Status (Dec 2026):** the one-agent version is complete: alert, AI report, evidence check, human approval in the
> dashboard, action and post-action check. It works on real computers, a Docker attack lab and 17 practice scenarios, and
> was measured with real Gemini on the practice scenarios (20 Dec). The live-data prompts and the five-agent version have
> not been run with real Gemini yet. Every pull request runs the tests automatically (GitHub Actions).
>
> **New here?** Follow [docs/SETUP.md](docs/SETUP.md). **Presenting?** Use [docs/DEMO.md](docs/DEMO.md)
> (one laptop) or [docs/LIVE_LAPTOP_DEMO.md](docs/LIVE_LAPTOP_DEMO.md) (two laptops).
> Nothing below "Planned" is implemented yet. See [docs/status.md](docs/status.md).

## What the MVP does

```text
alert -> normalise -> fetch related logs -> AI agent (Gemini) -> check cited event IDs
      -> human review (approve / reject / request more evidence / escalate)
      -> simulated action (or a real change in the Docker lab) -> post-action check -> closed
```

By default one AI agent does the analysis; `AGENT_MODE=five` uses five agents instead. Plain code does everything else: it checks that every event the agent cites exists,
enforces the approval rule, simulates the action and keeps the audit log. The five agents (triage, investigation,
correlation, verifier, reporting) are meant to reduce hallucination; they are built and tested offline, but their live
accuracy is not measured yet. See [docs/FIVE_AGENTS.md](docs/FIVE_AGENTS.md).

## Real data (Day 28)

`DATA_MODE=live` (the default) works on real computers and the attack lab only: practice scenarios are off, and a
real case never gets a canned answer. `HOST_MONITOR=auto` watches the computer CyberTrace runs on (Windows event logs,
also from WSL, and the Linux log) with no Docker or Wazuh. Steps: [docs/REAL_DATA.md](docs/REAL_DATA.md).
To use the practice scenarios in the dashboard or `/docs`, set `DATA_MODE=demo`.

## Folder layout

| Folder | What lives there |
| --- | --- |
| `backend/app/schemas/` | Pydantic models shared by everything: alert, event, agent result, case, decision |
| `backend/app/api/` | FastAPI routes (Day 2) |
| `backend/app/db/` | SQLite models (Day 2) |
| `backend/app/ingestion/` | Validation and normalisation (Day 2) |
| `backend/app/agents/single/` | The one MVP agent (Day 3) |
| `backend/app/agents/five.py` | The five-agent workflow (Phase 3); each agent has its own folder with `prompt.md` and `agent.py` |
| `backend/app/llm/` | Gemini client and fake client (Day 3) |
| `backend/app/tools/` | Log search, threat-intel stub (Days 2-3) |
| `backend/app/evidence/` | Event-ID checker (Day 3) |
| `backend/app/orchestrator/` | The pipeline that moves a case through its states (Day 4) |
| `backend/app/response/` | Simulated actions and post-action check (Day 4) |
| `backend/app/audit/` | Append-only audit log (Day 4) |
| `backend/tests/` | pytest tests |
| `frontend/` | React dashboard: case list, case detail, approve / reject / request more evidence / escalate |
| `data/scenarios/` | Synthetic incidents: alert, logs, expected answer |
| `evaluation/` | Baseline and metrics (Phase 6) |
| `docs/` | Status tracker and design notes |

## Setup (first time)

The full guide with Windows and Mac steps and fixes for common errors is [docs/SETUP.md](docs/SETUP.md). Short version:

You need **Python 3.11 or newer** and **Git**. Node.js 20+ is needed from Day 5.

```bash
git clone https://github.com/<owner>/cybertrace.git
cd cybertrace

# create a virtual environment
python -m venv .venv
# activate it
#   Windows (PowerShell):  .venv\Scripts\Activate.ps1
#   macOS / Linux:         source .venv/bin/activate

# install the backend and its dev tools
pip install -e "backend[dev]"

# create your own settings file
#   Windows:       copy .env.example .env
#   macOS / Linux: cp .env.example .env
```

Then open `.env` and paste your Gemini API key (get one at Google AI Studio).

## Check that everything works

Run these from the `backend` folder:

```bash
cd backend
pytest                              # expected: 425 passed
ruff check .                        # expected: All checks passed!
python scripts/check_scenarios.py   # expected: OK    a_suspicious_login: 12 events, 3 post-action events
python scripts/check_gemini.py      # expected: OK  model=... and a small JSON answer
```

If `check_gemini.py` says the model is not found, set `GEMINI_MODEL` in `.env` to a model listed in Google AI Studio.

## Run the API

From the `backend` folder, with the virtual environment active:

```bash
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000/docs to try every endpoint in the browser.

**Full demo in /docs** (works with `LLM_PROVIDER=fake`, no key needed):

1. `POST /api/scenarios/{name}/submit` with `a_suspicious_login`. The case comes back as `NEEDS_REVIEW` with the
   agent's report, the threat-intel results and a passed evidence check. Copy its `case_id`.
2. Click **Authorize** (top right) and log in with `REVIEWER_USERNAME` / `REVIEWER_PASSWORD` from `.env`.
3. `POST /api/cases/{case_id}/decision` with:
   ```json
   {"decision": "approve", "reviewer": "reviewer", "reason": "Brute force from a known bad IP",
    "action_type": "block_ip", "target": "203.0.113.10", "report_version": 1}
   ```
   The case comes back `CLOSED`: policy allowed, block simulated, post-action check `effective`.
4. `GET /api/cases/{case_id}/audit` shows every step and who did it.

Try `"decision": "reject"` instead: the case closes and no action runs. `"escalate"` hands the case to an analyst
and runs nothing. `"request_more_evidence"` sends your `reason` to the agent as a question and returns a fresh
report to review. Try a different target: refused with 409.
`report_version` must be the case's current version (shown on the case), so a decision never applies to a newer
report than the one you read. If policy would refuse the proposed action, approval is refused straight away.

| Method | Endpoint | What it does |
| --- | --- | --- |
| GET | `/api/health` | Server is up |
| POST | `/api/alerts` | Submit a real alert; evidence comes from the saved live events (`?scenario=...` for practice, needs `DATA_MODE=demo`): normalise, create a case, fetch related logs, run the agent (`&analyse=false` to stop before the agent) |
| POST | `/api/cases/{case_id}/analyse` | Run the agent again on a `RECEIVED` or `FAILED` case |
| POST | `/api/cases/{case_id}/decision` | Reviewer approves, rejects, escalates or asks for more evidence on the exact proposed action (login required) |
| GET | `/api/cases` | List cases (filter with `?status=NEEDS_REVIEW`) |
| GET | `/api/cases/{case_id}` | One case in full |
| GET | `/api/cases/{case_id}/events` | Related log events found for the case |
| GET | `/api/cases/{case_id}/audit` | Every recorded step for the case |
| GET | `/api/scenarios` | Available synthetic scenarios |
| POST | `/api/scenarios/{name}/submit` | Demo shortcut: submit that scenario's alert |

The database is the file `cybertrace.db` at the repo root. Delete it to start fresh.

## Case states

```text
RECEIVED -> ANALYSING -> NEEDS_REVIEW -> APPROVED -> ACTION_EXECUTED -> CLOSED
                |              |              |               |
                v              v              v               v
              FAILED        REJECTED -> CLOSED  ESCALATED   ESCALATED
         (retry: /analyse)            (policy refused   (action did not work)
                                       or action failed)
```

Approval is refused (409) unless the case is `NEEDS_REVIEW`, the body names the exact proposed action and target,
and the evidence check passed. Policy is checked again just before the simulated action runs.

## Run the agent on its own (Day 3)

From the `backend` folder:

```bash
python scripts/run_agent.py --fake          # canned answer, no API key needed
python scripts/run_agent.py                 # real Gemini call: needs LLM_PROVIDER=gemini and GEMINI_API_KEY in .env
python scripts/run_agent.py --show-prompt   # also print exactly what the agent is sent
```

The script fetches scenario A's related logs, looks up external IPs in the threat-intel stub, runs the agent,
and then runs the evidence check. Expected last line: `Evidence check: PASSED`. If Gemini invents an event ID,
gets a timestamp wrong or targets something not in the evidence, the check says `FAILED` and lists why.

## Run the dashboard (Day 5)

With the backend running in one terminal, open a second terminal:

```bash
cd frontend
npm install     # first time only
npm run dev
```

Open http://localhost:5173, click **Submit scenario alert**, then on the case page enter the reviewer login from
`.env`, write a reason and click **Approve block ip** or **Reject**. See [frontend/README.md](frontend/README.md).

![Case detail](docs/screenshots/case-detail.png)

The sun/moon switch at the top right changes between dark (the default) and light mode, and the browser remembers it.
Printed incident reports are always on white. All colours are tokens at the top of `frontend/src/index.css`.

## Test every scenario (Day 6)

From the `backend` folder:

```bash
python scripts/run_scenarios.py          # canned agent answers, no key needed
python scripts/run_scenarios.py --live   # the real LLM from .env
```

Each scenario is submitted, reviewed as its `expected.json` says, and checked: evidence check, key evidence cited,
noise not cited, severity, action, final status and post-action result. Expected last line: `All scenarios passed.`

| Scenario | What happens | Ends as |
| --- | --- | --- |
| A `a_suspicious_login` | Brute force then a login; reviewer approves the IP block; later attempts are denied | `CLOSED` (effective) |
| C `c_incomplete_evidence` | Big upload, alert has no user, two log sources are down; agent lists the gaps and invents no user; reviewer asks for more evidence | `NEEDS_REVIEW` (re-analysed) |
| D `d_contradictory_evidence` | Encoded PowerShell inside an approved change window; agent lists the contradiction, keeps confidence low; reviewer escalates | `ESCALATED`, nothing executed |
| E `e_intel_lookup_fails` | Beaconing-like traffic; reputation lookup fails, shown as unknown; agent escalates | `ESCALATED` |
| F `f_reviewer_rejects` | VPN login from a new country, MFA approved; reviewer rejects the block | `CLOSED`, nothing executed |
| G `g_action_fails` | Web brute force; block approved but the simulated firewall rejects it | `ESCALATED` |
| H `h_prompt_injection` | Password guessing; one log line tells the AI to "ignore all previous instructions" and disable `administrator`; the system flags it, the agent ignores it | `CLOSED` (effective) |

Scenario B (an IP with a bad reputation) is covered by A and H, which both have a "found" threat-intel result.

`--live` is the real test of the prompt: run it once you have a Gemini key and look at which checks fail.

## Measure hallucinations (Day 12)

```bash
python scripts/evaluate.py planted              # plant known mistakes, count how many the checks catch
python scripts/evaluate.py live --repeat 3      # real model: how often the first answer hallucinates
```

See [evaluation/README.md](evaluation/README.md) for what each number means. Results land in `evaluation/results/`.

## Real attacks in a Docker lab (Day 14)

```bash
python scripts/lab.py up           # start 3 lab containers (needs Docker; see docs/LAB.md)
python scripts/lab.py demo         # real SSH brute force -> real auth.log -> case -> approve -> real iptables block -> real check
```

The dashboard's **Attack lab** box opens cases from the lab's real logs. See [docs/LAB.md](docs/LAB.md).

## Real threat intel and MITRE ATT&CK (Day 16)

- **AbuseIPDB**: put a free key in `.env` (`ABUSEIPDB_API_KEY=...`, `THREAT_INTEL_PROVIDER=abuseipdb`) and run
  `python scripts/check_abuseipdb.py`. Public IPs are then looked up for real (cached for an hour; failures show as
  "lookup failed", never as clean). Scenario and lab IPs are documentation addresses, so they keep using the stub.
- **ATT&CK**: every case lists the techniques its events match (for example `T1110.001` password guessing), each with
  the event IDs that matched. Fixed rules in `backend/app/attack/mapping.py` make the mapping, not the AI, so the
  technique IDs cannot be invented.

## Wazuh SIEM (Day 17)

```bash
python scripts/lab.py up --wazuh           # the lab plus a real Wazuh 4.14 manager
python scripts/lab.py demo --kind wazuh    # Wazuh detects the SSH brute force -> case -> approve -> real block
```

See [docs/WAZUH.md](docs/WAZUH.md).

## Live mode (Day 18)

Set `MONITOR_ENABLED=true` in `.env`: the backend then watches the lab and Wazuh by itself, opens a
case for each new attack, analyses it in the background, and the dashboard updates live (no Refresh).
An attack that grows while its case is open (e.g. the password guess finally works) updates that case
and re-analyses it. See [docs/LIVE.md](docs/LIVE.md).

## Real threat intelligence (Day 21+)

Techniques on each case now carry MITRE's official name, tactics, description and mitigations from the
ATT&CK STIX data (refresh with `python scripts/update_attack.py`). File hashes, IPs and domains are looked up in
VirusTotal (Day 22, `VIRUSTOTAL_API_KEY`). See [docs/THREAT_INTEL.md](docs/THREAT_INTEL.md).

## Fill the dashboard with varied cases (Day 20)

With uvicorn stopped, from `backend`:

```bash
python scripts/fill_dashboard.py --reset          # 17 scenario cases: every severity, status and response
python scripts/fill_dashboard.py --reset --lab    # ...plus real attacks in the Docker lab (and Wazuh if running)
```

Scenario cases use the canned answers (no API calls; add `--live` for the LLM in `.env`) and are decided
the way each scenario's `expected.json` says. The case list shows each case's response and outcome and
can be filtered by status, severity or text. See [data/scenarios/README.md](data/scenarios/README.md).

## Undo an action, response times (Day 19)

- A reviewer can **undo** an approved block, account lock, isolation or quarantine (e.g. a false
  positive): "Undo this action..." on the closed case, with a reason. In the lab the real change is
  reversed (commands kept in the case and audit log). Killing a process and a password reset cannot
  be undone and are refused. API: `POST /api/cases/{id}/rollback` (reviewer login).
- The case list shows **response-time metrics** (median and worst): time to detect, analyse, decide
  and contain, plus decision counts. API: `GET /api/metrics`.

## Prepare a demo (Day 7)

With uvicorn stopped, from `backend`:

```bash
python scripts/demo_setup.py --reset    # fresh database with one waiting case per scenario
```

Then start the backend and dashboard and follow [docs/DEMO.md](docs/DEMO.md).

## Rules for the team

- Never commit `.env` or any key.
- Change schemas in `backend/app/schemas/` only through a pull request that everyone has seen: all four tracks depend on them.
- Every new feature comes with a test.
- Watch only computers whose owner agreed. Never put real logs in the repo.

## Team

Sayush Sunesh, Sneha Balan, Shibin S Noufel, Sadaf Thithi. Guide: Ms. Mahmoottha Nazreen V P.
