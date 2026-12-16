"""An offline stand-in for the LLM on lab cases (LLM_PROVIDER=fake).

Scenario cases have a canned fake_agent_output.json, but lab logs are new every
time, so this builds a careful, rule-based report from the evidence in the
prompt instead. It follows the same rules as the real agent (cite every claim,
no conclusions in observations, name only what the cited records contain), so
the evidence check treats it exactly like a Gemini answer.
"""

import json
import re

from ..schemas import Severity

EVIDENCE_RE = re.compile(r"<evidence>\s*(.*?)\s*</evidence>", re.S)


def _hm(ts: str) -> str:
    return ts[11:19]


def lab_report(prompt: str) -> str:
    evidence = json.loads(EVIDENCE_RE.search(prompt).group(1))
    alert, events, intel = evidence["alert"], evidence["log_events"], evidence["threat_intel"]
    ip, host = alert.get("source_ip"), alert.get("host")
    matched = set(alert.get("raw", {}).get("matched_events", []))
    failures = [e for e in events if e["event_id"] in matched and e["event_type"] == "failed_login"]
    success = next((e for e in events if e["event_id"] in matched and e["event_type"] == "successful_login"), None)
    user = success["principal"] if success else alert.get("user")
    baseline = [e for e in events if e["event_type"] == "successful_login" and e.get("principal") == user
                and e.get("source_ip") != ip and e["timestamp"] < (failures[0]["timestamp"] if failures else "~")]
    intel_for_ip = next((t for t in intel if t["indicator"] == ip), None)
    f_ids = [e["event_id"] for e in failures]
    first, last = failures[0], failures[-1]

    claims = [{"claim_id": "C1", "claim_type": "observation", "evidence_event_ids": f_ids, "contradicting_event_ids": [],
               "statement": f"{len(failures)} failed SSH password attempts came from {ip} between "
                            f"{_hm(first['timestamp'])} and {_hm(last['timestamp'])} UTC."}]
    timeline = [{"timestamp": first["timestamp"], "event_id": first["event_id"], "description": f"First failed SSH login from {ip}"},
                {"timestamp": last["timestamp"], "event_id": last["event_id"], "description": f"Last failed SSH login from {ip}"}]
    unknowns = ["Who controls the source IP and whether the attempts were authorised (for example a penetration test)"]
    if baseline:
        b = baseline[-1]
        claims.append({"claim_id": "C2", "claim_type": "observation", "evidence_event_ids": [b["event_id"]],
                       "contradicting_event_ids": [],
                       "statement": f"Earlier, {user} logged in from {b['source_ip']}."})
        timeline.insert(0, {"timestamp": b["timestamp"], "event_id": b["event_id"],
                            "description": f"Earlier login for {user} from {b['source_ip']}"})
    if intel_for_ip and intel_for_ip["status"] == "error":
        unknowns.append(f"Reputation of {ip}: the lookup {intel_for_ip['intel_id']} failed, so it is unknown, not clean")
    elif intel_for_ip and intel_for_ip["status"] == "not_found":
        unknowns.append(f"Reputation of {ip}: the lookup {intel_for_ip['intel_id']} has no record of it, "
                        "which does not mean it is safe")

    if success:
        s = success
        claims.append({"claim_id": "C3", "claim_type": "observation", "evidence_event_ids": [s["event_id"]],
                       "contradicting_event_ids": [],
                       "statement": f"An SSH password login for {user} from {ip} succeeded at {_hm(s['timestamp'])} UTC."})
        claims.append({"claim_id": "C4", "claim_type": "inference", "evidence_event_ids": [*f_ids, s["event_id"]],
                       "contradicting_event_ids": [],
                       "statement": f"The password for {user} was probably guessed, so whoever made these attempts "
                                    f"can log in as {user} from any address."})
        claims.append({"claim_id": "C5", "claim_type": "recommendation", "evidence_event_ids": [s["event_id"]],
                       "contradicting_event_ids": [],
                       "statement": f"Lock {user} until the password is changed, then also consider blocking {ip}."})
        timeline.append({"timestamp": s["timestamp"], "event_id": s["event_id"],
                         "description": f"Successful SSH login for {user} from {ip}"})
        unknowns.append(f"What the SSH session for {user} did after the login: sshd does not log commands")
        action = {"action_type": "disable_account", "target": user,
                  "reason": f"The password for {user} appears to be known to the source of the attack ({ip}).",
                  "expected_benefit": f"Nobody can log in as {user} with the guessed password, from any IP.",
                  "possible_impact": f"The real {user} cannot log in until an administrator unlocks the account.",
                  "reversible": True}
        severity, confidence = Severity.HIGH, "medium"
        reason = ("Several failed attempts and then a success from the same IP, which is not where the user "
                  "logged in before. Not high, because the login could still be the real user.")
        summary = (f"{ip} made {len(failures)} failed SSH password attempts on {host} and then logged in as {user}. "
                   f"This fits password guessing that worked, but it is not confirmed that {user} did not make the login.")
    else:
        claims.append({"claim_id": "C3", "claim_type": "inference", "evidence_event_ids": f_ids,
                       "contradicting_event_ids": [],
                       "statement": "The source is probably guessing passwords; no attempt from it has succeeded."})
        claims.append({"claim_id": "C4", "claim_type": "recommendation", "evidence_event_ids": [last["event_id"]],
                       "contradicting_event_ids": [],
                       "statement": f"Block {ip} so that it cannot keep trying."})
        action = {"action_type": "block_ip", "target": ip,
                  "reason": f"{ip} is the source of all the failed SSH attempts.",
                  "expected_benefit": f"Stops further password guessing from {ip}.",
                  "possible_impact": f"Anyone legitimately using {ip} also loses access to {host}.",
                  "reversible": True}
        severity, confidence = Severity.MEDIUM, "high"
        reason = "Many failures from one IP in a short time and no success; the pattern is clear in the logs."
        summary = (f"{ip} made {len(failures)} failed SSH password attempts on {host} in a short time. "
                   "None succeeded.")

    users = sorted({e["principal"] for e in failures if e.get("principal")} | ({user} if user else set()))
    return json.dumps({
        "alert_category": "SSH password guessing", "severity": severity.value, "confidence": confidence,
        "confidence_reason": reason, "summary": summary,
        "affected_entities": {"users": users, "hosts": [host] if host else [], "ips": [ip] if ip else [],
                              "domains": [], "processes": ["sshd"]},
        "timeline": timeline, "claims": claims, "unknowns": unknowns, "proposed_action": action})
