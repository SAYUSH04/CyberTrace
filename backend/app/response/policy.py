"""Backend policy: which approved actions may actually run.

Checked again immediately before execution (section 9.3), so even an
approved action is refused if it breaks a rule. Rules live in code, not
in the prompt, so the LLM cannot talk its way past them.
"""

import ipaddress
import re

from ..config import settings
from ..schemas import ActionType, PolicyDecision, ProposedAction
from ..tools.threat_intel import is_external_ip

# Never act on these, whatever the agent or reviewer says.
PROTECTED_ACCOUNTS = {"administrator", "admin", "root", "svc_backup"}
# Day 28: Windows' own accounts, which show up in real logs. Machine accounts (PC-NAME$) are refused as well.
PROTECTED_ACCOUNTS |= {"system", "local service", "network service", "localsystem", "defaultaccount", "guest",
                       "wdagutilityaccount", "anonymous logon"}
PROTECTED_HOSTS = {"dc-01", "fileserver-01"}
# Day 15: killing these would break the machine or our own visibility.
PROTECTED_PROCESSES = {"init", "systemd", "sshd", "rsyslogd", "journald", "dockerd", "containerd",
                       "lsass.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "smss.exe",
                       "msmpeng.exe", "sysmon.exe", "sysmon64.exe"}
PROCESS_NAME_RE = re.compile(r"^[\w.+-]{1,64}$")
# Day 15: system folders are never quarantined (a mistake there breaks the OS).
PROTECTED_PATHS = ("/bin/", "/sbin/", "/usr/", "/lib", "/etc/", "/boot/", "/proc/", "/sys/", "/dev/", "/var/lib/",
                   "c:\\windows\\", "c:\\program files")
WINDOWS_PATH_RE = re.compile(r"^[a-zA-Z]:\\")


def blockable_internal_ips() -> set[str]:
    """Internal IPs the team listed in BLOCKABLE_INTERNAL_IPS (a demo attacker laptop). Never loopback."""
    out = set()
    for value in settings.blockable_internal_ips.split(","):
        try:
            ip = ipaddress.ip_address(value.strip())
        except ValueError:
            continue
        if not (ip.is_loopback or ip.is_unspecified or ip.is_multicast):
            out.add(str(ip))
    return out


def _check_path(path: str) -> PolicyDecision:
    if not (path.startswith("/") or WINDOWS_PATH_RE.match(path)):
        return PolicyDecision(allowed=False, reason=f"{path!r} is not a full file path")
    if ".." in path.replace("\\", "/").split("/"):
        return PolicyDecision(allowed=False, reason=f"{path!r} contains '..'")
    if path.lower().startswith(PROTECTED_PATHS):
        return PolicyDecision(allowed=False, reason=f"{path} is in a system folder; quarantining it could break the machine")
    return PolicyDecision(allowed=True, reason=f"Quarantining {path} is permitted")


def check_policy(action: ProposedAction) -> PolicyDecision:
    t = action.target
    match action.action_type:
        case ActionType.BLOCK_IP:
            try:
                ipaddress.ip_address(t or "")
            except ValueError:
                return PolicyDecision(allowed=False, reason=f"{t!r} is not a valid IP address")
            if not is_external_ip(t) and str(ipaddress.ip_address(t)) in blockable_internal_ips():
                return PolicyDecision(allowed=True, reason=f"Blocking internal IP {t} is permitted: the team listed it "
                                                           "in BLOCKABLE_INTERNAL_IPS (a demo laptop)")
            if not is_external_ip(t):
                return PolicyDecision(allowed=False, reason=f"{t} is an internal address; blocking it could cut off our own systems")
            return PolicyDecision(allowed=True, reason=f"Blocking external IP {t} is permitted")
        case ActionType.DISABLE_ACCOUNT | ActionType.RESET_PASSWORD:
            verb = "Disabling account" if action.action_type == ActionType.DISABLE_ACCOUNT else "Resetting the password of"
            name = (t or "").rsplit("\\", 1)[-1].lower()  # "PC\\Administrator" is Administrator
            if name in PROTECTED_ACCOUNTS or name.endswith("$"):
                return PolicyDecision(allowed=False, reason=f"{t} is a protected account")
            if name.startswith("s-1-"):
                return PolicyDecision(allowed=False, reason=f"{t} is a Windows security ID, not an account name; "
                                                            "find out whose account it is first")
            return PolicyDecision(allowed=True, reason=f"{verb} {t} is permitted")
        case ActionType.ISOLATE_HOST:
            if (t or "").lower() in PROTECTED_HOSTS:
                return PolicyDecision(allowed=False, reason=f"{t} is a protected server")
            return PolicyDecision(allowed=True, reason=f"Isolating host {t} is permitted")
        case ActionType.KILL_PROCESS:
            if not PROCESS_NAME_RE.match(t or ""):
                return PolicyDecision(allowed=False, reason=f"{t!r} is not a plain process name")
            if t.lower() in PROTECTED_PROCESSES:
                return PolicyDecision(allowed=False, reason=f"{t} is a critical system or security process")
            return PolicyDecision(allowed=True, reason=f"Killing process {t} is permitted")
        case ActionType.QUARANTINE_FILE:
            return _check_path(t or "")
        case ActionType.ESCALATE_TO_ANALYST | ActionType.NO_ACTION:
            return PolicyDecision(allowed=True, reason="No change to any system")
    return PolicyDecision(allowed=False, reason=f"Unknown action {action.action_type}")
