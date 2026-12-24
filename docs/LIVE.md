# Live mode (Day 18)

Until Day 17 a case was opened only when someone pressed a button ("Check the lab for attacks",
"Pull Wazuh alerts") and the dashboard showed changes only after "Refresh". Live mode makes
CyberTrace behave like a real SOC tool:

- **Monitor**: a background thread reads the lab's auth.log, the lab sensor, Wazuh's alerts and (with
  `HOST_MONITOR`, see [REAL_DATA.md](REAL_DATA.md)) this computer's own security logs
  every few seconds and opens a case for every new attack by itself.
- **Background analysis**: the agent runs in a worker thread, so new alerts never wait for each
  other's LLM calls to finish in the web request.
- **Live dashboard**: the backend pushes every case change over Server-Sent Events
  (`GET /api/stream`); the case list and the open case update themselves, and a pop-up says
  when a case is opened or ready for review. The header shows **Live** while connected.
- **Attacks that grow**: the monitor may see an attack half-way (5 failed guesses). When the same
  attack grows (more events, a successful login, a higher Wazuh level):
  - the case is still waiting for a decision → the case is updated, the old report moves to
    "earlier versions", and the agent analyses it again. A decision on the old report version is
    refused, so nobody approves an action based on out-of-date facts;
  - the case was already decided → a follow-up case is opened (alert ID ends in `+N`).
  More events of the same kind re-analyse a case at most every `MONITOR_REANALYSE_SECONDS`
  (default 30) to save LLM calls, and after the second report only once the attack has grown by half;
  a new rule or a higher severity re-analyses at once. At most `MONITOR_MAX_ANALYSES_PER_HOUR`
  (default 20) automatic analyses run in an hour; the rest wait, most severe first.

## Turn it on

In `.env`:

```bash
MONITOR_ENABLED=true
MONITOR_INTERVAL_SECONDS=5
```

Then, from `backend/` with the venv active:

```bash
python scripts/lab.py up --wazuh              # the lab (and Wazuh), see docs/LAB.md
uvicorn app.main:app --port 8000              # the monitor starts with the backend
cd ../frontend && npm run dev                 # open http://localhost:5173
```

In a second terminal run an attack and watch the dashboard, without touching it:

```bash
cd ~/projects/CyberTrace/backend && source ../.venv/bin/activate
python scripts/lab.py attack --succeed
```

Within a few seconds a case appears (choose the **Attack lab** tab: the dashboard shows real computers first), turns from RECEIVED to NEEDS REVIEW, and a pop-up appears.

The monitor can also be started and stopped from the dashboard's **Live monitor** box (needs the
reviewer login: approve or reject one case in the tab first), and **Check now** runs one round.

## API

| Endpoint | What it does |
| --- | --- |
| `GET /api/stream` | Server-Sent Events: `case` (case_id, status), `new_case` (case_id, source), `monitor` (running) |
| `GET /api/monitor` | running, rounds, cases opened, per-source events/alerts/errors, analysis queue |
| `POST /api/monitor/start`, `/stop` | reviewer login required |
| `POST /api/monitor/check-now` | one round now, even when the monitor is off |
| `?wait=false` on `POST /api/alerts`, `/api/scenarios/{name}/submit`, `/api/lab/detect`, `/api/wazuh/sync` | return the new case at once (RECEIVED) and analyse it in the background |

A webhook from another tool (a real SIEM) can post to `POST /api/alerts?wait=false` and get an
answer straight away; the dashboard shows the result when the agent is done.

## Limits (prototype)

- One backend process: the event bus and the worker are in memory. More processes would need Redis
  or a message queue.
- The monitor rereads whole log files each round (fine for the lab; a production version would
  remember file offsets).
- If one source is down (e.g. Wazuh not started) the others keep working; the box shows
  "not running" for it.

![Live monitor](screenshots/live-monitor.png)
