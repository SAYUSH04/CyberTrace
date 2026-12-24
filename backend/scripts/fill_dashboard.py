"""Day 20: fill the dashboard with many different cases in one command.

From the backend folder, venv active, with the backend (uvicorn) STOPPED:

    python scripts/fill_dashboard.py --reset          # 17 scenario cases, every severity and outcome
    python scripts/fill_dashboard.py --reset --lab    # ...plus real attacks in the Docker lab (and Wazuh if up)
    python scripts/fill_dashboard.py --live           # use the LLM from .env instead of the canned answers

Each scenario's alert is investigated and then decided the way its expected.json says
(approve, reject, escalate, ask for more evidence), so the dashboard shows:
    severities  info, low, medium, high, critical
    statuses    CLOSED, ESCALATED, NEEDS_REVIEW (waiting, or re-analysed after "more evidence")
    responses   block_ip, disable_account, isolate_host, kill_process, quarantine_file,
                reset_password, escalate_to_analyst, no_action; one approved action fails,
                one is undone; post-action checks effective / inconclusive / not applicable
Then start uvicorn and the dashboard as usual.
"""

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app.config import settings  # noqa: E402
from app.lab.actions import reset_lab  # noqa: E402
from app.lab.docker import LabUnavailable, run  # noqa: E402
from app.main import create_app  # noqa: E402
from app.orchestrator.llm_provider import default_llm_for_case  # noqa: E402
from app.scenario_runner import run_scenario  # noqa: E402
from app.scenarios import list_scenarios  # noqa: E402

settings.data_mode = "demo"  # this script is about the practice scenarios

AUTH = (settings.reviewer_username, settings.reviewer_password)
# Scenarios left waiting for a reviewer, so the dashboard also has work to do.
LEAVE_WAITING = {"a_suspicious_login", "k_phished_password"}


def show(case: dict, note: str = "") -> None:
    a = case.get("agent_result") or {}
    p = a.get("proposed_action") or {}
    sev = a.get("severity") or case["alert"]["severity"]
    print(f"  {case['status']:<13} {sev:<9} {case['case_id']}  {case['alert']['rule_name'][:48]:<48} "
          f"{p.get('action_type', '-')} {p.get('target') or ''} {note}")


def decide(client: TestClient, case: dict, decision: str, reason: str) -> dict:
    p = case["agent_result"]["proposed_action"]
    body = {"decision": decision, "action_type": p["action_type"], "target": p["target"], "reviewer": AUTH[0],
            "reason": reason, "report_version": case["report_version"]}
    r = client.post(f"/api/cases/{case['case_id']}/decision", json=body, auth=AUTH)
    if r.status_code != 200:
        print(f"    decision refused: HTTP {r.status_code} {r.text[:150]}")
        return case
    return r.json()


def undo(client: TestClient, case: dict, reason: str) -> dict:
    r = client.post(f"/api/cases/{case['case_id']}/rollback", json={"reviewer": AUTH[0], "reason": reason}, auth=AUTH)
    if r.status_code != 200:
        print(f"    undo refused: HTTP {r.status_code} {r.text[:150]}")
        return case
    return r.json()


def scenarios(client: TestClient, pause: float) -> bool:
    print("\nScenario cases (simulated systems):")
    ok = True
    for i, name in enumerate(list_scenarios()):
        if i and pause:
            time.sleep(pause)
        if name in LEAVE_WAITING:
            r = client.post(f"/api/scenarios/{name}/submit")
            ok &= r.status_code == 201
            show(r.json(), "(left for you to review)")
            continue
        report = run_scenario(client, name)
        if not report.case_id:
            ok = False
            print(f"  ERROR {name}: case not created")
            continue
        case = client.get(f"/api/cases/{report.case_id}").json()
        show(case)
        if name == "r_sql_injection" and case["status"] == "CLOSED":  # one undo among the scenarios
            show(undo(client, case, "Customer's security partner: an agreed test from this address"), "(undone)")
    return ok


def lab_attack(script: str, *args: str) -> str:
    return run(settings.lab_attacker_container, [script, *args], timeout=180).output.strip()


def detect(client: TestClient) -> list[dict]:
    """Read the lab logs now; return the cases opened (or updated) by this check."""
    r = client.post("/api/lab/detect")
    r.raise_for_status()
    return [client.get(f"/api/cases/{cid}").json() for cid in r.json()["new_case_ids"]]


def pick(cases: list[dict], rule: str) -> tuple[dict | None, list[dict]]:
    hit = next((c for c in cases if c["alert"]["raw"].get("rule_id") == rule and c["status"] == "NEEDS_REVIEW"), None)
    return hit, [c for c in cases if c is not hit]


def lab(client: TestClient) -> bool:
    print("\nReal attacks in the Docker lab:")
    try:
        print("  reset:", ", ".join(reset_lab()))
    except LabUnavailable as exc:
        print(f"  The lab is not running ({exc}). Start it with: python scripts/lab.py up   (see docs/LAB.md)")
        return False
    run(settings.lab_employee_container, ["/lab/login.sh", "alice", "sunshine1"])

    print("  1. password guessing (all wrong) -> block the IP for real, then undo it (false positive drill)")
    lab_attack("/lab/brute.sh")
    case, _ = pick(detect(client), "LAB-SSH-BRUTE")
    if case:
        case = decide(client, case, "approve", "Lab: password guessing from the attacker box")
        show(case, f"(check: {(case.get('post_action_check') or {}).get('outcome')})")
        show(undo(client, case, "Lab drill: the 'attacker' was our own red-team box"), "(undone)")

    print("  2. the guess works, then a dropped file that never ran -> both left waiting for you")
    lab_attack("/lab/brute.sh", "--succeed")
    time.sleep(1)
    lab_attack("/lab/malware.sh", "--drop-only")
    time.sleep(3)  # let the sensor see it
    for c in detect(client):
        show(c, "(left for you to review)")

    print("  3. fake cryptominer running -> kill the process for real")
    lab_attack("/lab/malware.sh")
    time.sleep(3)
    case, others = pick(detect(client), "LAB-EXEC-TMP")
    if case:
        case = decide(client, case, "approve", "Lab: miner running from a hidden temp folder")
        show(case, f"(check: {(case.get('post_action_check') or {}).get('outcome')})")
    for c in others:
        show(c, "(left for you to review)")

    try:
        if run(settings.wazuh_container, ["true"]).ok:
            print("  4. Wazuh SIEM alerts -> escalate the first, reject the next as a duplicate")
            time.sleep(5)  # Wazuh needs a few seconds to raise its alerts
            r = client.post("/api/wazuh/sync")
            ids = r.json().get("new_case_ids", []) if r.status_code == 200 else []
            for i, cid in enumerate(ids):
                case = client.get(f"/api/cases/{cid}").json()
                if case["status"] == "NEEDS_REVIEW" and i == 0:
                    case = decide(client, case, "escalate", "Wazuh saw the same attack: hand to the analyst on duty")
                elif case["status"] == "NEEDS_REVIEW" and i == 1:
                    case = decide(client, case, "reject", "Duplicate of the lab case for the same attack")
                show(case)
    except LabUnavailable:
        print("  (Wazuh is not running: skipped. python scripts/lab.py up --wazuh)")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reset", action="store_true", help="delete the database first (stop uvicorn before)")
    parser.add_argument("--lab", action="store_true", help="also run real attacks in the Docker lab")
    parser.add_argument("--no-scenarios", action="store_true", help="only the lab part")
    parser.add_argument("--live", action="store_true", help="use the LLM from .env (slower; costs API calls)")
    args = parser.parse_args()

    if not settings.database_url.startswith("sqlite:///"):
        print("This helper only handles the SQLite database.")
        return 1
    db_file = Path(settings.database_url.removeprefix("sqlite:///"))
    if args.reset and db_file.exists():
        try:
            db_file.unlink()
        except PermissionError:
            print(f"Cannot delete {db_file}: stop the uvicorn server first, then run this again.")
            return 1
        print(f"Deleted {db_file}")
    if not args.live:
        settings.llm_provider = "fake"  # canned answers: fast, free and the same every time
    print(f"Answers from: {'the LLM in .env (' + settings.llm_provider + ')' if args.live else 'canned answers (no API calls)'}")

    ok = True
    with TestClient(create_app(llm_for_case=default_llm_for_case, monitor=False)) as client:
        if not args.no_scenarios:
            ok &= scenarios(client, pause=10.0 if args.live else 0.0)
        if args.lab:
            ok &= lab(client)
        m = client.get("/api/metrics").json()
    print(f"\n{m['cases']} cases: " + ", ".join(f"{n} {s}" for s, n in sorted(m["by_status"].items())))
    print("Now start the backend (uvicorn app.main:app --reload) and the dashboard (cd ../frontend && npm run dev).")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
