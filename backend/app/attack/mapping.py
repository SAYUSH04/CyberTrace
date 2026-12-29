"""Map a case's evidence to MITRE ATT&CK techniques with fixed, readable rules.

Why code and not the LLM: a model asked for ATT&CK IDs happily invents plausible
ones. Here every technique comes from a rule below, and each one lists the exact
event IDs that triggered it, so a reviewer can check it like any other claim.
The result is a hint ("these events look like T1110.001"), not a verdict.

Technique names follow ATT&CK v16 (https://attack.mitre.org).
"""

import re
from collections import Counter, defaultdict
from collections.abc import Callable
from datetime import timedelta

from ..schemas import AlertIn, NormalisedEvent
from ..schemas.attack import AttackTechnique
from ..tools.threat_intel import is_external_ip
from .catalog import attack_version, technique

# Fallback names (used only if data/attack/enterprise-attack.compact.json is missing); the
# tests check every ID here against MITRE's data, so a rule cannot use a retired technique.
TECHNIQUES = {
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1078": ("Valid Accounts", "Stealth, Persistence, Privilege Escalation, Initial Access"),
    "T1021.004": ("Remote Services: SSH", "Lateral Movement"),
    "T1133": ("External Remote Services", "Persistence, Initial Access"),
    "T1566.002": ("Phishing: Spearphishing Link", "Initial Access"),
    "T1204.002": ("User Execution: Malicious File", "Execution"),
    "T1036.007": ("Masquerading: Double File Extension", "Stealth"),
    "T1036.005": ("Masquerading: Match Legitimate Resource Name or Location", "Stealth"),
    "T1564.001": ("Hide Artifacts: Hidden Files and Directories", "Stealth"),
    "T1496": ("Resource Hijacking", "Impact"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "Execution"),
    "T1027": ("Obfuscated Files or Information", "Stealth"),
    "T1087.001": ("Account Discovery: Local Account", "Discovery"),
    "T1567": ("Exfiltration Over Web Service", "Exfiltration"),
    "T1071.001": ("Application Layer Protocol: Web Protocols", "Command and Control"),
    "T1039": ("Data from Network Shared Drive", "Collection"),
    # Day 20
    "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1490": ("Inhibit System Recovery", "Impact"),
    "T1068": ("Exploitation for Privilege Escalation", "Privilege Escalation"),
    "T1136.001": ("Create Account: Local Account", "Persistence"),
    "T1098.007": ("Account Manipulation: Additional Local or Domain Groups", "Persistence, Privilege Escalation"),
    "T1685.005": ("Disable or Modify Tools: Clear Windows Event Logs", "Defense Impairment"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1071.004": ("Application Layer Protocol: DNS", "Command and Control"),
}

Rule = Callable[[AlertIn, list[NormalisedEvent]], tuple[list[str], str] | None]
RULES: list[tuple[str, Rule]] = []


def rule(technique_id: str):
    def register(fn: Rule) -> Rule:
        RULES.append((technique_id, fn))
        return fn
    return register


def _text(e: NormalisedEvent) -> str:
    return " ".join(str(v) for v in (e.message, e.process, e.file_path, e.destination) if v)


def _failed_logins(events):
    return [e for e in events if e.outcome.value == "failure" and (
        e.event_type == "failed_login" or (e.event_type == "http_request" and "/login" in (e.message or "")))]


@rule("T1110.001")
def _guessing(alert, events):
    failed = _failed_logins(events)
    for key in ("principal", "source_ip"):
        groups = defaultdict(list)
        for e in failed:
            if getattr(e, key):
                groups[getattr(e, key)].append(e)
        for value, group in groups.items():
            if len(group) >= 5 and group[-1].timestamp - group[0].timestamp <= timedelta(minutes=10):
                return [e.event_id for e in group], f"{len(group)} failed logins for one {'user' if key == 'principal' else 'IP'} ({value}) within 10 minutes"
    return None


@rule("T1110.003")
def _spraying(alert, events):
    by_ip = defaultdict(list)
    for e in _failed_logins(events):
        if e.source_ip:
            by_ip[e.source_ip].append(e)
    for ip, group in by_ip.items():
        users = Counter(e.principal for e in group if e.principal)
        if len(users) >= 3 and max(users.values()) < 5:  # many accounts, few tries each
            return [e.event_id for e in group], f"failed logins for {len(users)} different accounts from {ip}"
    return None


@rule("T1078")
def _valid_accounts(alert, events):
    failed_ips = Counter(e.source_ip for e in _failed_logins(events) if e.source_ip)
    phished = {e.principal for e in events if e.event_type in ("form_submitted", "email_link_clicked")}
    for e in events:
        if e.event_type != "successful_login" or e.outcome.value != "success":
            continue
        if e.source_ip and failed_ips[e.source_ip] >= 3:
            return [e.event_id], f"a login succeeded from {e.source_ip} after {failed_ips[e.source_ip]} failures from it"
        if e.principal in phished and any(p.timestamp < e.timestamp for p in events
                                          if p.principal == e.principal and p.event_type == "form_submitted"):
            return [e.event_id], f"{e.principal} logged in with a password that was typed into a web form earlier"
    return None


@rule("T1021.004")
def _ssh(alert, events):
    """Lateral movement = an intruder going from one machine inside the network to another. So the login must
    come from an internal address AND follow password guessing from it. An ordinary login is not a technique,
    and an outside IP that gets in is T1078 (initial access)."""
    failures = Counter()
    ids = []
    for e in events:  # sorted by time
        if not e.source_ip:
            continue
        if e.event_type == "failed_login" and e.outcome.value == "failure":
            failures[e.source_ip] += 1
        elif (e.event_type == "successful_login" and e.outcome.value == "success" and e.process == "sshd"
              and failures[e.source_ip] >= 5 and not is_external_ip(e.source_ip)):
            ids.append(e.event_id)
    return (ids, "SSH logins from an internal machine that had been guessing passwords") if ids else None


@rule("T1133")
def _external_remote(alert, events):
    ids = [e.event_id for e in events if e.event_type == "successful_login" and e.outcome.value == "success"
           and ("vpn" in (e.source + " " + (e.asset_id or "") + " " + (e.message or "")).lower())]
    return (ids, "logins through the VPN") if ids else None


@rule("T1566.002")
def _phishing_link(alert, events):
    ids = [e.event_id for e in events if e.event_type == "email_link_clicked"]
    mails = [e for e in events if e.event_type == "email_received"]
    downloads = [e for e in events if e.event_type == "http_download"]
    for m in mails:
        for d in downloads:
            if d.principal == m.principal and timedelta(0) <= d.timestamp - m.timestamp <= timedelta(minutes=30):
                ids += [m.event_id, d.event_id]
    return (sorted(set(ids)), "a link from an email was followed") if ids else None


@rule("T1204.002")
def _user_execution(alert, events):
    ids = [e.event_id for e in events if e.event_type == "process_start" and "download" in _text(e).lower()]
    return (ids, "a program started from the Downloads folder") if ids else None


DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|zip)\.(exe|scr|js|bat|cmd|com|vbs|lnk)\b", re.IGNORECASE)


@rule("T1036.007")
def _double_extension(alert, events):
    ids = [e.event_id for e in events if DOUBLE_EXT.search(_text(e))]
    return (ids, "a file name with two extensions, like .pdf.exe") if ids else None


SYSTEM_LIKE = re.compile(r"^(kworker|kthread|systemd|svchost|lsass|csrss|explorer|crond?|sshd)", re.IGNORECASE)
TEMP = ("/tmp/", "/var/tmp/", "/dev/shm/")


def _hidden(path: str | None) -> bool:
    return bool(path) and any(p.startswith(".") for p in path.replace("\\", "/").split("/")[1:-1])


@rule("T1036.005")
def _masquerading(alert, events):
    ids = [e.event_id for e in events if e.event_type == "process_start" and e.process and SYSTEM_LIKE.match(e.process)
           and (e.file_path or "").startswith(TEMP)]
    return (ids, "a system-like program name running from a temporary folder") if ids else None


@rule("T1564.001")
def _hidden_files(alert, events):
    ids = [e.event_id for e in events if e.event_type in ("file_created", "process_start") and _hidden(e.file_path)
           and (e.raw.get("executable") or e.event_type == "process_start" or "executable" in (e.message or "").lower())]
    return (ids, "an executable in a hidden folder (a folder name starting with a dot)") if ids else None


MINING = re.compile(r"(stratum|--donate-level|xmrig|minerd|:3333\b|:14444\b)", re.IGNORECASE)


@rule("T1496")
def _resource_hijacking(alert, events):
    ids = [e.event_id for e in events if e.event_type == "high_cpu" or MINING.search(_text(e))]
    return (ids, "high CPU use or mining-pool signs (port 3333, xmrig, stratum)") if ids else None


SQLI = re.compile(r"union\s+select|'\s*or\s*'?1'?\s*=\s*'?1|sqlmap|;\s*drop\s+table", re.IGNORECASE)


@rule("T1190")
def _public_app(alert, events):
    for up in events:
        if up.event_type == "http_request" and "upload" in (up.message or "").lower() and up.outcome.value == "success":
            host = (up.destination or "").split(":")[0] or up.asset_id
            for f in events:
                if (f.event_type == "file_created" and f.asset_id == host and f.file_path
                        and timedelta(0) <= f.timestamp - up.timestamp <= timedelta(minutes=1)):
                    return [up.event_id, f.event_id], "an upload to the web server was followed within a minute by a new file on it"
    sqli = [e.event_id for e in events if e.event_type == "http_request" and SQLI.search(e.message or "")]
    return (sqli, "SQL injection payloads in web requests") if sqli else None


@rule("T1059.001")
def _powershell(alert, events):
    ids = [e.event_id for e in events if "powershell" in (e.process or "").lower()]
    return (ids, "powershell.exe ran") if ids else None


@rule("T1027")
def _obfuscated(alert, events):
    ids = [e.event_id for e in events if re.search(r"-(EncodedCommand|enc|e)\s+[A-Za-z0-9+/=]{16,}", e.message or "")]
    return (ids, "an encoded PowerShell command") if ids else None


@rule("T1087.001")
def _local_accounts(alert, events):
    ids = [e.event_id for e in events if re.search(r"Get-LocalUser|\bnet user\b|/etc/passwd", e.message or "", re.IGNORECASE)]
    return (ids, "local accounts were listed") if ids else None


SIZE = re.compile(r"(\d+(?:\.\d+)?)\s*(GB|MB)\s+sent", re.IGNORECASE)


@rule("T1567")
def _exfil_web(alert, events):
    ids = []
    for e in events:
        m = SIZE.search(e.message or "")
        if m and "upload" in (e.message or "").lower():
            mb = float(m.group(1)) * (1024 if m.group(2).upper() == "GB" else 1)
            if mb >= 500:
                ids.append(e.event_id)
    return (ids, "large uploads (500 MB or more) to a web service") if ids else None


@rule("T1071.001")
def _web_c2(alert, events):
    out = defaultdict(list)
    for e in events:
        if e.event_type == "outbound_connection" and e.destination and "upload" not in (e.message or "").lower():
            out[e.destination].append(e)
    for dest, group in out.items():
        if len(group) >= 3:
            return [e.event_id for e in group], f"{len(group)} repeated connections to {dest} (possible beaconing)"
    return None


@rule("T1039")
def _shared_drive(alert, events):
    ids = [e.event_id for e in events if e.event_type == "file_access" and "share" in (e.message or "").lower()]
    return (ids, "files were read from a network share") if ids else None


# ---------- Day 20 ----------

@rule("T1486")
def _encrypted(alert, events):
    ids = [e.event_id for e in events if e.event_type == "file_renamed"
           and ((e.raw or {}).get("count", 0) >= 100 or re.search(r"\.(locked|encrypted|crypt)\b", e.message or ""))]
    return (ids, "many files renamed to an encrypted-looking extension") if ids else None


@rule("T1490")
def _inhibit_recovery(alert, events):
    ids = [e.event_id for e in events if re.search(r"vssadmin.*delete\s+shadows|wbadmin\s+delete|recoveryenabled\s+no",
                                                   e.message or "", re.IGNORECASE)]
    return (ids, "backups or shadow copies were deleted") if ids else None


@rule("T1068")
def _priv_esc(alert, events):
    ids = [e.event_id for e in events if e.event_type == "process_start" and (e.raw or {}).get("child_uid") == 0
           and (e.principal or "").lower() not in ("root", "system")]
    return (ids, "a program run by a normal user started a root process") if ids else None


@rule("T1136.001")
def _local_account(alert, events):
    ids = [e.event_id for e in events if e.event_type in ("account_created", "user_created")]
    return (ids, "a local account was created") if ids else None


@rule("T1098.007")
def _admin_group(alert, events):
    ids = [e.event_id for e in events if e.event_type == "admin_group_member_added"]
    return (ids, "an account was added to an administrators group") if ids else None


@rule("T1685.005")
def _log_cleared(alert, events):
    ids = [e.event_id for e in events if e.event_type == "log_cleared"]
    return (ids, "the Windows security log was cleared") if ids else None


@rule("T1046")
def _service_discovery(alert, events):
    ids = [e.event_id for e in events if re.search(r"probed\s+[\d,]+\s+ports", e.message or "", re.IGNORECASE)]
    return (ids, "many ports were probed (a port scan)") if ids else None


@rule("T1071.004")
def _dns_c2(alert, events):
    ids = [e.event_id for e in events if e.event_type == "dns_query" and (e.raw or {}).get("queries", 0) >= 1000]
    return (ids, "thousands of DNS queries from one host (possible tunnelling)") if ids else None


def map_techniques(alert: AlertIn, events: list[NormalisedEvent]) -> list[AttackTechnique]:
    events = sorted(events, key=lambda e: e.timestamp)
    found = []
    for technique_id, fn in RULES:
        hit = fn(alert, events)
        if hit:
            ids, why = hit
            name, tactic = TECHNIQUES[technique_id]
            official = technique(technique_id)  # Day 21: MITRE's own name, tactics, description, mitigations
            if official:
                name, tactic = official["full_name"], ", ".join(official["tactics"])
            found.append(AttackTechnique(
                technique_id=technique_id, name=name, tactic=tactic, event_ids=ids, why=why,
                url=f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/",
                description=official["description"] if official else "",
                mitigations=official["mitigations"] if official else [],
                attack_version=attack_version() if official else None))
    return found
