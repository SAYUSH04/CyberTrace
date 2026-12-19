"""Day 14: drive the Docker attack lab from the terminal.

From the backend folder (venv active, Docker running):

    python scripts/lab.py up                 # build and start the 3 lab containers (first time: a few minutes)
    python scripts/lab.py normal             # the employee logs in as alice normally (a baseline)
    python scripts/lab.py attack             # the attacker guesses alice's password (all guesses wrong)
    python scripts/lab.py attack --succeed   # ...and the last guess is right
    python scripts/lab.py detect             # read auth.log, open a case per attack (same as the dashboard button)
    python scripts/lab.py status             # blocked IPs and locked accounts on the lab server
    python scripts/lab.py reset              # undo all blocks/locks and clear auth.log
    python scripts/lab.py plant              # after attack --succeed: log in with the stolen password, run a fake miner
    python scripts/lab.py plant --drop-only  # ...only copy the file, do not run it
    python scripts/lab.py demo [--kind K]    # all of the above end to end, approving the proposal. K is one of:
        guess    password guessing, no success          -> block_ip
        stolen   guessing, then a successful login      -> disable_account
        malware  stolen password, then a running miner  -> kill_process
        dropper  stolen password, then a file only      -> quarantine_file
        wazuh    password guessing, detected by the Wazuh SIEM (needs `up --wazuh`) -> block_ip
    python scripts/lab.py up --wazuh         # also start the Wazuh SIEM manager (Day 17; about 2 GB more RAM)
    python scripts/lab.py wazuh-sync         # open cases from Wazuh's alerts (same as the dashboard button)
    python scripts/lab.py down               # stop and remove the containers

Everything stays inside the lab's internal Docker network.
"""

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app.config import REPO_ROOT, settings  # noqa: E402
from app.lab.actions import lab_state, reset_lab  # noqa: E402
from app.lab.docker import LabUnavailable, run  # noqa: E402
from app.main import create_app  # noqa: E402

COMPOSE = ["docker", "compose", "-f", str(REPO_ROOT / "lab" / "docker-compose.yml")]


AGENTS_COMPOSE = REPO_ROOT / "lab" / "docker-compose.agents.yml"
PASSWORD_FILE = REPO_ROOT / "lab" / "wazuh" / "authd.pass"


def agent_password() -> str:
    """Day 24: the password laptops use to enroll their Wazuh agent; made once, kept out of git."""
    if not PASSWORD_FILE.exists():
        import secrets
        PASSWORD_FILE.write_text(secrets.token_urlsafe(18) + "\n", encoding="utf-8")
    return PASSWORD_FILE.read_text(encoding="utf-8").strip()


API_ENV = REPO_ROOT / "lab" / "wazuh" / "api.env"


def api_env() -> None:
    """Day 27: the Wazuh API user CyberTrace uses for approved actions on opted-in laptops; made once."""
    if not API_ENV.exists():
        import secrets
        password = f"Ct.{secrets.token_urlsafe(12)}-9a"  # Wazuh wants upper, lower, digit and a symbol
        API_ENV.write_text(f"API_USERNAME=cybertrace\nAPI_PASSWORD={password}\n", encoding="utf-8")


def compose(*args: str) -> int:
    return subprocess.call([*COMPOSE, *args])


def wait_for_ssh(seconds: int = 60) -> bool:
    for _ in range(seconds):
        if "PORT_OPEN" in run(settings.lab_attacker_container, ["/lab/probe.sh"]).output:
            return True
        time.sleep(1)
    return False


def normal() -> None:
    out = run(settings.lab_employee_container, ["/lab/login.sh", "alice", "sunshine1"]).output.strip()
    print(f"employee ({settings.lab_employee_ip}) logs in as alice: {out}")


def attack(succeed: bool) -> None:
    print(f"attacker ({settings.lab_attacker_ip}) is guessing passwords over SSH...")
    out = run(settings.lab_attacker_container, ["/lab/brute.sh", *(["--succeed"] if succeed else [])],
              timeout=180).output
    print("  " + out.strip().replace("\n", "\n  "))


def plant(drop_only: bool) -> None:
    out = run(settings.lab_attacker_container, ["/lab/malware.sh", *(["--drop-only"] if drop_only else [])],
              timeout=60).output.strip()
    print(f"attacker plants a fake miner{' (file only)' if drop_only else ''}: {out}")


KINDS = {  # demo kind -> (attack succeeds, plant, rule of the case to approve)
    "guess": (False, None, "LAB-SSH-BRUTE"),
    "stolen": (True, None, "LAB-SSH-BRUTE"),
    "malware": (True, "run", "LAB-EXEC-TMP"),
    "dropper": (True, "drop", "LAB-FILE-TMP"),
    "wazuh": (False, None, "WAZUH"),
}


def detect(client: TestClient) -> list[dict]:
    r = client.post("/api/lab/detect")
    r.raise_for_status()
    result = r.json()
    print(f"auth.log: {result['log_events']} events, {result['alerts_found']} alert(s), "
          f"new cases: {result['new_case_ids'] or 'none'}")
    cases = [client.get(f"/api/cases/{cid}").json() for cid in result["new_case_ids"]]
    for c in cases:
        a = c.get("agent_result") or {}
        p = a.get("proposed_action") or {}
        print(f"  {c['case_id']} {c['status']}: {c['alert']['rule_name']}")
        if a:
            print(f"    proposes {p['action_type']} on {p.get('target')}; evidence check "
                  f"{'passed' if c['evidence_check']['valid'] else 'FAILED'}")
        if c.get("error"):
            print(f"    error: {c['error']}")
    return cases


def wazuh_sync(client: TestClient) -> list[dict]:
    r = client.post("/api/wazuh/sync")
    if r.status_code != 200:
        print(f"Wazuh sync failed: HTTP {r.status_code} {r.text}")
        return []
    result = r.json()
    print(f"Wazuh: {result['wazuh_alerts']} alerts, {result['case_alerts']} worth a case, "
          f"new cases: {result['new_case_ids'] or 'none'}")
    cases = [client.get(f"/api/cases/{cid}").json() for cid in result["new_case_ids"]]
    for c in cases:
        p = (c.get("agent_result") or {}).get("proposed_action") or {}
        print(f"  {c['case_id']} {c['status']}: {c['alert']['rule_name']} -> proposes {p.get('action_type')} on {p.get('target')}")
    return cases


def wait_for_wazuh_alert(client: TestClient, seconds: int = 60) -> bool:
    for _ in range(seconds // 2):
        status = client.get("/api/wazuh/status").json()
        if status.get("high_level_alerts"):
            return True
        time.sleep(2)
    return False


def demo(client: TestClient, kind: str) -> int:
    succeed, planted, rule = KINDS[kind]
    print("resetting the lab:", ", ".join(reset_lab()))
    normal()
    attack(succeed)
    if planted:
        time.sleep(1)
        plant(planted == "drop")
        time.sleep(2)  # let the sensor see it
    if kind == "wazuh":
        if not wait_for_wazuh_alert(client):
            print("Wazuh raised no high-level alert. Is it running? python scripts/lab.py up --wazuh")
            return 1
        cases = wazuh_sync(client)
    else:
        cases = [c for c in detect(client) if c["alert"]["raw"].get("rule_id") == rule]
    if len(cases) != 1 or cases[0]["status"] != "NEEDS_REVIEW":
        print(f"Expected exactly one {rule} case waiting for review.")
        return 1
    case = cases[0]
    print(f"approving {case['case_id']}...")
    proposal = case["agent_result"]["proposed_action"]
    body = {"decision": "approve", "action_type": proposal["action_type"], "target": proposal["target"],
            "reviewer": settings.reviewer_username, "reason": "lab demo", "report_version": case["report_version"]}
    r = client.post(f"/api/cases/{case['case_id']}/decision", json=body,
                    auth=(settings.reviewer_username, settings.reviewer_password))
    if r.status_code != 200:
        print(f"Decision refused: HTTP {r.status_code} {r.text}")
        return 1
    case = r.json()
    action, check = case["action_result"], case["post_action_check"]
    print(f"approved -> {action['status']} (real lab change: {not action['simulated']}): {action['detail']}")
    print(f"post-action check: {check['outcome']}: {check['explanation']}")
    for e in check["evidence_events"]:
        print(f"    {e['event_id']} {e['message']}")
    print(f"case {case['case_id']} is now {case['status']}; lab state: {json.dumps(lab_state())}")
    return 0 if check["outcome"] == "effective" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["up", "down", "normal", "attack", "plant", "detect", "wazuh-sync", "status",
                                            "reset", "demo"])
    parser.add_argument("--wazuh", action="store_true", help="up/down: include the Wazuh SIEM manager")
    parser.add_argument("--agents", action="store_true", help="up: also let Wazuh agents on real laptops connect "
                        "(ports 1514/1515, enrollment password; Day 24, see docs/WAZUH_AGENTS.md)")
    parser.add_argument("--succeed", action="store_true", help="attack: the attacker finds the password "
                        "(demo: same as --kind stolen)")
    parser.add_argument("--drop-only", action="store_true", help="plant: copy the file but do not run it")
    parser.add_argument("--kind", choices=list(KINDS), default=None, help="demo: which attack (default guess)")
    args = parser.parse_args()

    profile = ["--profile", "wazuh"] if args.wazuh or args.agents else []
    if args.agents:
        profile = ["-f", str(AGENTS_COMPOSE), *profile]
        print(f"Wazuh agent enrollment password: {agent_password()}  (also in lab/wazuh/authd.pass)")
        api_env()
    if args.command == "up":
        if compose(*profile, "up", "-d", "--build"):
            return 1
        if args.wazuh or args.agents:
            print("waiting for Wazuh to start (up to 3 minutes)...")
            for _ in range(90):
                if "wazuh-analysisd is running" in run(settings.wazuh_container, ["/var/ossec/bin/wazuh-control", "status"]).output:
                    print("Wazuh is running.")
                    break
                time.sleep(2)
            else:
                print("Wazuh did not report ready; see: docker logs ct-lab-wazuh")
        print("waiting for the SSH server..." if wait_for_ssh() else "SSH server did not start; see: docker logs ct-lab-target")
        return 0
    if args.command == "down":
        return compose(*(["-f", str(AGENTS_COMPOSE)] if args.agents else []), "--profile", "wazuh", "down")
    try:
        if args.command == "normal":
            normal()
        elif args.command == "attack":
            attack(args.succeed)
        elif args.command == "plant":
            plant(args.drop_only)
        elif args.command == "status":
            print(json.dumps(lab_state(), indent=2))
        elif args.command == "reset":
            print("\n".join(reset_lab()))
        else:
            with TestClient(create_app()) as client:
                if args.command == "detect":
                    detect(client)
                    return 0
                if args.command == "wazuh-sync":
                    wazuh_sync(client)
                    return 0
                return demo(client, args.kind or ("stolen" if args.succeed else "guess"))
    except LabUnavailable as exc:
        print(f"Lab not available: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
