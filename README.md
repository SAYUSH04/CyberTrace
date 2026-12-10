# CyberTrace

Agentic AI system for cybersecurity incident investigation and response, with human approval before any action.
Final-year B.Tech project, MES College of Engineering, Kuttippuram (2026-27).

> **Status (Dec 2026):** building the one-agent MVP. Days 1-3 done: schemas, scenario A data, an API that stores alerts
> and fetches related logs, and the single AI agent with its evidence checker (runs from a script; wired into the API on Day 4).
> Nothing below "Planned" is implemented yet. See [docs/status.md](docs/status.md).

## What the MVP does

```text
alert -> normalise -> fetch related logs -> AI agent (Gemini) -> check cited event IDs
      -> human review (approve / reject) -> simulated action -> post-action check -> closed
```

One AI agent does the analysis. Plain code does everything else: it checks that every event the agent cites exists,
enforces the approval rule, simulates the action and keeps the audit log. In Phase 3 the single agent is split into
five (triage, investigation, correlation, verifier, reporting) to reduce hallucination.

## Folder layout

| Folder | What lives there |
| --- | --- |
| `backend/app/schemas/` | Pydantic models shared by everything: alert, event, agent result, case, decision |
| `backend/app/api/` | FastAPI routes (Day 2) |
| `backend/app/db/` | SQLite models (Day 2) |
| `backend/app/ingestion/` | Validation and normalisation (Day 2) |
| `backend/app/agents/single/` | The one MVP agent (Day 3) |
| `backend/app/llm/` | Gemini client and fake client (Day 3) |
| `backend/app/tools/` | Log search, threat-intel stub (Days 2-3) |
| `backend/app/evidence/` | Event-ID checker (Day 3) |
| `backend/app/orchestrator/` | The pipeline that moves a case through its states (Day 4) |
| `backend/app/response/` | Simulated actions and post-action check (Day 4) |
| `backend/app/audit/` | Append-only audit log (Day 4) |
| `backend/tests/` | pytest tests |
| `frontend/` | React dashboard (Day 5) |
| `data/scenarios/` | Synthetic incidents: alert, logs, expected answer |
| `evaluation/` | Baseline and metrics (Phase 6) |
| `docs/` | Status tracker and design notes |

## Setup (first time)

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
pytest                              # expected: all tests pass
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

Open http://127.0.0.1:8000/docs to try every endpoint in the browser. Quick test: expand
`POST /api/scenarios/{name}/submit`, click **Try it out**, enter `a_suspicious_login`, click **Execute**.
You should get a case with status `RECEIVED` and 10 related event IDs.

| Method | Endpoint | What it does |
| --- | --- | --- |
| GET | `/api/health` | Server is up |
| POST | `/api/alerts?scenario=a_suspicious_login` | Submit an alert: normalise, create a case, fetch related logs |
| GET | `/api/cases` | List cases (filter with `?status=NEEDS_REVIEW`) |
| GET | `/api/cases/{case_id}` | One case in full |
| GET | `/api/cases/{case_id}/events` | Related log events found for the case |
| GET | `/api/cases/{case_id}/audit` | Every recorded step for the case |
| GET | `/api/scenarios` | Available synthetic scenarios |
| POST | `/api/scenarios/{name}/submit` | Demo shortcut: submit that scenario's alert |

The database is the file `cybertrace.db` at the repo root. Delete it to start fresh.

## Run the agent (Day 3)

From the `backend` folder:

```bash
python scripts/run_agent.py --fake          # canned answer, no API key needed
python scripts/run_agent.py                 # real Gemini call: needs LLM_PROVIDER=gemini and GEMINI_API_KEY in .env
python scripts/run_agent.py --show-prompt   # also print exactly what the agent is sent
```

The script fetches scenario A's related logs, looks up external IPs in the threat-intel stub, runs the agent,
and then runs the evidence check. Expected last line: `Evidence check: PASSED`. If Gemini invents an event ID,
gets a timestamp wrong or targets something not in the evidence, the check says `FAILED` and lists why.

## Rules for the team

- Never commit `.env` or any key.
- Change schemas in `backend/app/schemas/` only through a pull request that everyone has seen: all four tracks depend on them.
- Every new feature comes with a test.
- Use synthetic data only; actions are simulated.

## Team

Sayush Sunesh, Sneha Balan, Shibin S Noufel, Sadaf Thithi. Guide: Ms. Mahmoottha Nazreen V P.
