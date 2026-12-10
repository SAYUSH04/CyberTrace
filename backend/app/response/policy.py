"""Backend policy: which approved actions may actually run.

Checked again immediately before execution (section 9.3), so even an
approved action is refused if it breaks a rule. Rules live in code, not
in the prompt, so the LLM cannot talk its way past them.
"""

import ipaddress

from ..schemas import ActionType, PolicyDecision, ProposedAction
from ..tools.threat_intel import is_external_ip

# Never act on these, whatever the agent or reviewer says.
PROTECTED_ACCOUNTS = {"administrator", "admin", "root", "svc_backup"}
PROTECTED_HOSTS = {"dc-01", "fileserver-01"}


def check_policy(action: ProposedAction) -> PolicyDecision:
    t = action.target
    match action.action_type:
        case ActionType.BLOCK_IP:
            try:
                ipaddress.ip_address(t or "")
            except ValueError:
                return PolicyDecision(allowed=False, reason=f"{t!r} is not a valid IP address")
            if not is_external_ip(t):
                return PolicyDecision(allowed=False, reason=f"{t} is an internal address; blocking it could cut off our own systems")
            return PolicyDecision(allowed=True, reason=f"Blocking external IP {t} is permitted")
        case ActionType.DISABLE_ACCOUNT:
            if (t or "").lower() in PROTECTED_ACCOUNTS:
                return PolicyDecision(allowed=False, reason=f"{t} is a protected account")
            return PolicyDecision(allowed=True, reason=f"Disabling account {t} is permitted")
        case ActionType.ISOLATE_HOST:
            if (t or "").lower() in PROTECTED_HOSTS:
                return PolicyDecision(allowed=False, reason=f"{t} is a protected server")
            return PolicyDecision(allowed=True, reason=f"Isolating host {t} is permitted")
        case ActionType.ESCALATE_TO_ANALYST | ActionType.NO_ACTION:
            return PolicyDecision(allowed=True, reason="No change to any system")
    return PolicyDecision(allowed=False, reason=f"Unknown action {action.action_type}")
