# 5-minute demo script

What the audience should leave with: **the AI investigates and proposes, plain code checks its evidence, and a
human decides; nothing happens without approval, and the system checks whether the action worked.**

## Before the demo (10 minutes earlier)

1. Pull the latest code: `git checkout main` then `git pull`.
2. Decide the mode in `.env`:
   - `LLM_PROVIDER=fake` is safe: canned answers, no internet needed, same result every time.
   - `LLM_PROVIDER=gemini` is live: run `python scripts/run_scenarios.py --live` first. If anything fails, switch to `fake`.
3. With uvicorn **stopped**, prepare the cases (in `backend`, venv active):
   ```bash
   python scripts/demo_setup.py --reset
   ```
   Expected: 4 lines starting `NEEDS_REVIEW`, then "Ready".
4. Start the backend (`uvicorn app.main:app`) and the dashboard (`npm run dev`), open http://localhost:5173.
5. Have the `.env` reviewer login ready. Close other browser tabs and zoom the browser to about 110%.

## The demo

| Time | Do | Say |
| --- | --- | --- |
| 0:00 | Show the case list | "A SIEM has sent four alerts. Each became a case. The AI agent has already investigated them, and every one is waiting for a human." |
| 0:30 | Open the **Multiple failed logins** case. Scroll through the summary and confidence. | "One agent read the alert, the related logs and threat intel. It says what happened, how sure it is and why, and that compromise is **not confirmed**." |
| 1:15 | Point at the **Claims** table. Click `E106`: the page jumps to that log row. | "Every claim is an observation or an inference and cites its evidence. Click an ID and you see the actual log." |
| 1:45 | Point at **Evidence check: passed** and **Still unknown** (the failed lookup T2). | "Plain code, not AI, checked that every cited event exists and the timestamps match. A failed lookup is listed as unknown, never as clean." |
| 2:15 | In **Your decision**, log in, write a reason, click **Approve block ip**. | "The AI can only propose. Approval needs a login and applies to this exact IP. If anything else is sent, the backend refuses it." |
| 2:45 | Show the **Outcome** box and the audit log. | "Policy was re-checked, the block was simulated, and the system then looked at later logs: two attempts were denied, so it worked. Every step and who did it is in the audit log." |
| 3:30 | Open **VPN login from new country**. Point at claim C4's "Contradicted by". **Reject** with a reason. | "Here the agent found evidence against its own idea: MFA was approved on the user's phone. The reviewer knows the user is travelling, rejects, and nothing runs." |
| 4:15 | Open **Web login brute force**, approve. Status becomes ESCALATED. | "And when an approved action fails, the case is not closed as if it worked: it goes to an analyst." |
| 4:45 | Back to the case list. | "This is the single-agent prototype. Next, the agent splits into five specialised agents with a dedicated verifier, to reduce hallucination further." |

## If something goes wrong

| Problem | Recovery |
| --- | --- |
| Dashboard "Cannot reach the backend" | Restart uvicorn in terminal 1 |
| A case is `FAILED` (live mode) | Say "this is the failure handling", read the red message, then switch to `fake` and run `demo_setup.py --reset` |
| Approve button greyed out | The evidence check failed for that case: show it as a feature, then reject |
| Wrong password | It's in `.env` |

## Likely questions

- **Why not just ask the AI if it's an attack?** An answer without evidence can't be checked. Here every claim cites
  logs, and code verifies the citations before anyone can approve.
- **What stops the AI from doing something harmful?** It never acts. It returns a proposal; the backend enforces
  login, exact-action approval and a policy check, and actions are simulated.
- **What if the AI invents an event?** The evidence check catches it, the agent gets one retry with the problem
  pointed out, and if it still fails, approval is blocked.
- **Why five agents later?** Separating evidence gathering, correlation and verification makes each step testable,
  and a dedicated verifier reviews the others' claims. `scripts/run_scenarios.py` gives the baseline to compare against.
- **Is this real data?** No. All logs are synthetic, and IPs come from documentation ranges.
