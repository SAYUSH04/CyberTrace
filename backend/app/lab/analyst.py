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
    if alert.get("raw", {}).get("rule_id") in ("LAB-EXEC-TMP", "LAB-FILE-TMP"):
        return _program_report(alert, events)
    if alert.get("raw", {}).get("kind") in ("user_created", "admin_group_member_added", "malware_detected"):
        return _windows_report(alert, events)
    windows = alert.get("raw", {}).get("host_os") == "windows"
    proto = "Windows logon" if windows else "SSH"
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
               "statement": f"{len(failures)} failed {proto} password attempts came from {ip} between "
                            f"{_hm(first['timestamp'])} and {_hm(last['timestamp'])} UTC."}]
    timeline = [{"timestamp": first["timestamp"], "event_id": first["event_id"], "description": f"First failed {proto} login from {ip}"},
                {"timestamp": last["timestamp"], "event_id": last["event_id"], "description": f"Last failed {proto} login from {ip}"}]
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
                       "statement": f"A {proto} password login for {user} from {ip} succeeded at {_hm(s['timestamp'])} UTC."})
        claims.append({"claim_id": "C4", "claim_type": "inference", "evidence_event_ids": [*f_ids, s["event_id"]],
                       "contradicting_event_ids": [],
                       "statement": f"The password for {user} was probably guessed, so whoever made these attempts "
                                    f"can log in as {user} from any address."})
        claims.append({"claim_id": "C5", "claim_type": "recommendation", "evidence_event_ids": [s["event_id"]],
                       "contradicting_event_ids": [],
                       "statement": f"Lock {user} until the password is changed, then also consider blocking {ip}."})
        timeline.append({"timestamp": s["timestamp"], "event_id": s["event_id"],
                         "description": f"Successful {proto} login for {user} from {ip}"})
        unknowns.append(f"What the {proto} session for {user} did after the login: the logon events do not show it")
        action = {"action_type": "disable_account", "target": user,
                  "reason": f"The password for {user} appears to be known to the source of the attack ({ip}).",
                  "expected_benefit": f"Nobody can log in as {user} with the guessed password, from any IP.",
                  "possible_impact": f"The real {user} cannot log in until an administrator unlocks the account.",
                  "reversible": True}
        severity, confidence = Severity.HIGH, "medium"
        reason = ("Several failed attempts and then a success from the same IP, which is not where the user "
                  "logged in before. Not high, because the login could still be the real user.")
        summary = (f"{ip} made {len(failures)} failed {proto} password attempts on {host} and then logged in as {user}. "
                   f"This fits password guessing that worked, but it is not confirmed that {user} did not make the login.")
    else:
        claims.append({"claim_id": "C3", "claim_type": "inference", "evidence_event_ids": f_ids,
                       "contradicting_event_ids": [],
                       "statement": "The source is probably guessing passwords; no attempt from it has succeeded."})
        claims.append({"claim_id": "C4", "claim_type": "recommendation", "evidence_event_ids": [last["event_id"]],
                       "contradicting_event_ids": [],
                       "statement": f"Block {ip} so that it cannot keep trying."})
        action = {"action_type": "block_ip", "target": ip,
                  "reason": f"{ip} is the source of all the failed {proto} attempts.",
                  "expected_benefit": f"Stops further password guessing from {ip}.",
                  "possible_impact": f"Anyone legitimately using {ip} also loses access to {host}.",
                  "reversible": True}
        severity, confidence = Severity.MEDIUM, "high"
        reason = "Many failures from one IP in a short time and no success; the pattern is clear in the logs."
        summary = (f"{ip} made {len(failures)} failed {proto} password attempts on {host} in a short time. "
                   "None succeeded.")

    users = sorted({e["principal"] for e in failures if e.get("principal")} | ({user} if user else set()))
    return json.dumps({
        "alert_category": f"{proto} password guessing", "severity": severity.value, "confidence": confidence,
        "confidence_reason": reason, "summary": summary,
        "affected_entities": {"users": users, "hosts": [host] if host else [], "ips": [ip] if ip else [],
                              "domains": [], "processes": [] if windows else ["sshd"]},
        "timeline": timeline, "claims": claims, "unknowns": unknowns, "proposed_action": action})


def _program_report(alert: dict, events: list[dict]) -> str:
    """Day 15: a program (or an executable file) in a hidden or temporary folder."""
    path, user, host = alert["raw"]["path"], alert.get("user"), alert.get("host")
    started = next((e for e in events if e["event_type"] == "process_start" and e.get("file_path") == path), None)
    created = next((e for e in events if e["event_type"] == "file_created" and e.get("file_path") == path), None)
    login = None
    anchor = (started or created)["timestamp"]
    for e in events:  # the user's most recent SSH login before it
        if e["event_type"] == "successful_login" and e.get("principal") == user and e["timestamp"] <= anchor:
            login = e
    name = started["process"] if started else path.rsplit("/", 1)[-1]
    claims, timeline = [], []
    if created:
        claims.append({"claim_id": f"C{len(claims) + 1}", "claim_type": "observation",
                       "evidence_event_ids": [created["event_id"]], "contradicting_event_ids": [],
                       "statement": f"An executable file {path} owned by {user} appeared on {host}."})
        timeline.append({"timestamp": created["timestamp"], "event_id": created["event_id"],
                         "description": f"Executable {path} created"})
    if started:
        claims.append({"claim_id": f"C{len(claims) + 1}", "claim_type": "observation",
                       "evidence_event_ids": [started["event_id"]], "contradicting_event_ids": [],
                       "statement": f"A program named {name} started from {path} as {user}."})
        timeline.append({"timestamp": started["timestamp"], "event_id": started["event_id"],
                         "description": f"{name} started from {path}"})
    if login:
        claims.append({"claim_id": f"C{len(claims) + 1}", "claim_type": "observation",
                       "evidence_event_ids": [login["event_id"]], "contradicting_event_ids": [],
                       "statement": f"Before that, {user} logged in over SSH from {login['source_ip']}."})
        timeline.insert(0, {"timestamp": login["timestamp"], "event_id": login["event_id"],
                            "description": f"SSH login for {user} from {login['source_ip']}"})
    own = [e["event_id"] for e in (created, started) if e]
    claims.append({"claim_id": f"C{len(claims) + 1}", "claim_type": "inference", "evidence_event_ids": own,
                   "contradicting_event_ids": [],
                   "statement": f"A program kept in a hidden temporary folder under a system-like name ({name}) "
                                "is probably unwanted software rather than something the user installed."})
    unknowns = ["What the program does: the sensor records that it runs, not its behaviour",
                f"Whether {user} put the file there themselves"]
    if started:
        claims.append({"claim_id": f"C{len(claims) + 1}", "claim_type": "recommendation",
                       "evidence_event_ids": [started["event_id"]], "contradicting_event_ids": [],
                       "statement": f"Stop the running {name} now; quarantine {path} afterwards so it cannot start again."})
        unknowns.append(f"The file {path} stays on disk after the process is killed until it is quarantined")
        action = {"action_type": "kill_process", "target": name,
                  "reason": f"{name} is running from {path}, a hidden temporary folder.",
                  "expected_benefit": f"Stops whatever {name} is doing right now.",
                  "possible_impact": f"If {name} is a legitimate tool of {user}, their work in it is lost.",
                  "reversible": False}
        severity, confidence = "high", "medium"
        summary = (f"{name} started on {host} as {user} from {path}, a hidden temporary folder"
                   f"{', shortly after an SSH login from ' + login['source_ip'] if login else ''}. "
                   "Programs in such folders are a common sign of unwanted software, but what it does is unknown.")
    else:
        claims.append({"claim_id": f"C{len(claims) + 1}", "claim_type": "recommendation",
                       "evidence_event_ids": [created["event_id"]], "contradicting_event_ids": [],
                       "statement": f"Quarantine {path} before it is run."})
        action = {"action_type": "quarantine_file", "target": path,
                  "reason": f"{path} is an executable in a hidden temporary folder and has not run yet.",
                  "expected_benefit": "The file can no longer be run, and it is kept (by its hash) for analysis.",
                  "possible_impact": f"If {user} needs this file, it has to be restored from quarantine.",
                  "reversible": True}
        severity, confidence = "medium", "medium"
        summary = f"A new executable {path} owned by {user} appeared on {host}. It has not been run."
    return json.dumps({
        "alert_category": "Suspicious program", "severity": severity, "confidence": confidence,
        "confidence_reason": "The location and name are typical of unwanted software, but nothing shows what the "
                             "program does. A hash reputation lookup or the program's network activity would change it.",
        "summary": summary,
        "affected_entities": {"users": [user] if user else [], "hosts": [host] if host else [],
                              "ips": [login["source_ip"]] if login else [], "domains": [],
                              "processes": [name] if started else []},
        "timeline": sorted(timeline, key=lambda t: t["timestamp"]), "claims": claims, "unknowns": unknowns,
        "proposed_action": action})


def _windows_report(alert: dict, events: list[dict]) -> str:
    """Day 24: a Windows event from a Wazuh agent on a team laptop: new account, new admin, or malware."""
    kind, host = alert["raw"]["kind"], alert.get("host")
    matched = set(alert["raw"].get("matched_events", []))
    mine = [e for e in events if e["event_id"] in matched] or [e for e in events if e.get("asset_id") == host]
    top = next(e for e in reversed(mine) if e["event_type"] == kind)
    created = next((e for e in mine if e["event_type"] == "user_created"), None)
    user, at = top.get("principal"), _hm(top["timestamp"])
    claims, timeline = [], []

    def claim(kind_: str, ids: list[str], text: str) -> None:
        claims.append({"claim_id": f"C{len(claims) + 1}", "claim_type": kind_, "evidence_event_ids": ids,
                       "contradicting_event_ids": [], "statement": text})

    if kind == "malware_detected":
        path = top.get("file_path") or "an unknown file"
        claim("observation", [top["event_id"]], f"Microsoft Defender on {host} reported a detection for {path} at {at} UTC.")
        cleaned = next((e for e in mine if e["event_type"] == "malware_action_taken"), None)
        if cleaned:
            claim("observation", [cleaned["event_id"]], "Defender then reported that it acted on the detection.")
        claim("inference", [top["event_id"]], f"{path} is probably unwanted software that reached {host}"
              + (f" while {user} was signed in." if user else "."))
        claim("recommendation", [top["event_id"]], f"Quarantine {path} and run a scan on {host}.")
        action = {"action_type": "quarantine_file", "target": path,
                  "reason": f"Defender flagged {path} on {host}.",
                  "expected_benefit": "The file can no longer be opened, and its hash is kept for analysis.",
                  "possible_impact": "If the detection is wrong, the file must be restored from quarantine.",
                  "reversible": True}
        category, severity, confidence = "Malware detected on a laptop", "high", "medium"
        summary = f"Microsoft Defender on {host} detected {path}. Whether it ran before the detection is unknown."
        unknowns = ["Whether the file ran before Defender caught it", "How the file reached the laptop"]
    else:
        if created:
            claim("observation", [created["event_id"]], f"A new local account {created.get('principal')} was created "
                  f"on {host} at {_hm(created['timestamp'])} UTC.")
            timeline.append({"timestamp": created["timestamp"], "event_id": created["event_id"],
                             "description": f"Account {created.get('principal')} created"})
        if kind == "admin_group_member_added":
            claim("observation", [top["event_id"]], f"{user} was added to an administrators group on {host} at {at} UTC.")
            timeline.append({"timestamp": top["timestamp"], "event_id": top["event_id"],
                             "description": f"{user} added to an administrators group"})
        ids = [e["event_id"] for e in (created, top) if e]
        claim("inference", ids, f"Someone gave {user} a way to sign in to {host}"
              + (" with full administrator rights." if kind == "admin_group_member_added" else "."))
        claim("recommendation", [top["event_id"]], f"Disable {user} until the owner of {host} confirms it is expected.")
        action = {"action_type": "disable_account", "target": user,
                  "reason": f"{user} is a new{' administrator' if kind == 'admin_group_member_added' else ''} "
                            f"account on {host} that nobody has confirmed.",
                  "expected_benefit": f"Nobody can sign in as {user} until it is checked.",
                  "possible_impact": f"If {user} was created on purpose, its owner cannot use it until re-enabled.",
                  "reversible": True}
        category = "New administrator account" if kind == "admin_group_member_added" else "New local account"
        severity = "high" if kind == "admin_group_member_added" else "medium"
        confidence = "medium"
        summary = (f"A new account {user} appeared on {host}"
                   + (" and was made an administrator." if kind == "admin_group_member_added" else ".")
                   + " This can be normal IT work or an attacker keeping access; the events do not say which.")
        unknowns = [f"Whether the owner of {host} or IT created {user} on purpose"]
    if not timeline:
        timeline.append({"timestamp": top["timestamp"], "event_id": top["event_id"], "description": claims[0]["statement"]})
    return json.dumps({
        "alert_category": category, "severity": severity, "confidence": confidence,
        "confidence_reason": "The Windows event is clear, but it does not show who intended it.",
        "summary": summary,
        "affected_entities": {"users": [user] if user else [], "hosts": [host] if host else [], "ips": [],
                              "domains": [], "processes": []},
        "timeline": sorted(timeline, key=lambda t: t["timestamp"]), "claims": claims, "unknowns": unknowns,
        "proposed_action": action})
