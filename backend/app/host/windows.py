"""Read security events from this computer's Windows event logs.

Works on Windows and from WSL, where powershell.exe reaches the Windows side. The script only reads.

    Security log                   logons, failed logons, new users, group changes, lockouts, log cleared
    Windows Defender/Operational   malware detected / action taken
    System                         new services

The Security log needs one permission: membership of "Event Log Readers" (docs/REAL_DATA.md). Without it the
log is reported as unavailable, never as empty.
"""

import base64
import json
import os
import shutil
import subprocess
from datetime import UTC, datetime

from ..integrations.wazuh import ADMIN_GROUPS, WINDOWS_EVENTS
from ..schemas import NormalisedEvent, Outcome
from ..tools.net import clean_ip

EVENTS = {**WINDOWS_EVENTS, "1102": ("log_cleared", Outcome.SUCCESS), "7045": ("service_installed", Outcome.SUCCESS)}
WSL_POWERSHELL = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
MAX_EVENTS = 2000  # per query and check; the oldest come first, so the next check continues where this one stopped
SYSTEM_ACCOUNTS = ("DWM-", "UMFD-")
LOGON_TYPES = {"2": "at the keyboard", "3": "over the network", "7": "unlock", "10": "remote desktop",
               "11": "at the keyboard, cached", "4": "scheduled task", "5": "service", "8": "over the network, cleartext"}

_LOGON_FILTER = " or ".join(f"Data[@Name='LogonType']='{t}'" for t in ("2", "3", "7", "10", "11"))
# name -> (event log, event IDs, extra filter)
QUERIES = {
    "accounts": ("Security", ["1102", "4625", "4720", "4726", "4728", "4732", "4740", "4756"], ""),
    "logons": ("Security", ["4624"], f" and EventData[{_LOGON_FILTER}]"),
    "defender": ("Microsoft-Windows-Windows Defender/Operational", ["1116", "1117"], ""),
    "services": ("System", ["7045"], ""),
}

SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
function Out-Line($o) { [Console]::Out.WriteLine(($o | ConvertTo-Json -Compress -Depth 4)) }
$queries = ConvertFrom-Json @'
__QUERIES__
'@
foreach ($q in $queries) {
  $n = 0
  try {
    $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($q.log, 'LogName', $q.xpath)
    $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
    while ($n -lt __MAX__ -and ($e = $reader.ReadEvent()) -ne $null) {
      $n++
      $x = [xml]$e.ToXml()
      $data = @{}
      if ($x.Event.EventData) {
        foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $data[$d.Name] = [string]$d.'#text' } }
      }
      if ($x.Event.UserData) {
        foreach ($d in $x.Event.UserData.FirstChild.ChildNodes) { $data[$d.LocalName] = [string]$d.InnerText }
      }
      if ($data['MemberSid']) {
        try { $data['MemberAccount'] = (New-Object System.Security.Principal.SecurityIdentifier($data['MemberSid'])).Translate([System.Security.Principal.NTAccount]).Value } catch { }
      }
      Out-Line @{ query = $q.name; id = [string]$e.Id; record = [string]$e.RecordId; time = $e.TimeCreated.ToUniversalTime().ToString('o'); computer = $e.MachineName; data = $data }
    }
    Out-Line @{ query = $q.name; ok = $true; count = $n }
  } catch {
    $inner = $_.Exception
    while ($inner.InnerException) { $inner = $inner.InnerException }
    Out-Line @{ query = $q.name; ok = $false; error = $inner.GetType().Name + ': ' + $inner.Message }
  }
}
"""


def powershell() -> str | None:
    return shutil.which("powershell.exe") or (WSL_POWERSHELL if os.path.exists(WSL_POWERSHELL) else None)


def build_script(since: dict[str, datetime]) -> str:
    queries = []
    for name, (log, ids, extra) in QUERIES.items():
        when = since[name].astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        wanted = " or ".join(f"EventID={i}" for i in ids)
        queries.append({"name": name, "log": log,
                        "xpath": f"*[System[({wanted}) and TimeCreated[@SystemTime>='{when}']]{extra}]"})
    return SCRIPT.replace("__QUERIES__", json.dumps(queries)).replace("__MAX__", str(MAX_EVENTS))


def run_powershell(script: str, timeout: float = 60) -> str:
    """Tests replace this."""
    exe = powershell()
    if exe is None:
        raise RuntimeError("powershell.exe was not found: this is not Windows, or WSL cannot start Windows programs")
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    try:
        done = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                              capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"reading the Windows event logs took more than {timeout:.0f} s") from exc
    if done.returncode != 0 and not done.stdout:
        raise RuntimeError("PowerShell failed: " + done.stderr.decode("utf-8", "replace").strip()[:300])
    return done.stdout.decode("utf-8", "replace")


def _short(account: str) -> str:
    return account.rsplit("\\", 1)[-1]


def to_event(record: dict) -> NormalisedEvent | None:
    """One Windows event in the common format, or None for Windows' own background logons."""
    data, event_id = record["data"], record["id"]
    event_type, outcome = EVENTS[event_id]
    user, message = data.get("TargetUserName") or None, ""
    if event_id in ("4624", "4625") and (
            not user or user == "-" or user.upper() in ("SYSTEM", "ANONYMOUS LOGON", "LOCAL SERVICE", "NETWORK SERVICE")
            or user.endswith("$") or user.upper().startswith(SYSTEM_ACCOUNTS)):
        if event_id == "4624":
            return None
        user = None  # a failed logon with no usable name still matters
    ip = clean_ip(data.get("IpAddress"))
    process = data.get("ProcessName") or None
    file_path = None
    host = str(record["computer"]).split(".")[0]
    how = LOGON_TYPES.get(data.get("LogonType", ""), f"type {data.get('LogonType', '?')}")
    if event_id == "4625":
        message = f"Failed Windows logon for {user or 'an unknown account'} ({how})" + (f" from {ip}" if ip else "")
    elif event_id == "4624":
        message = f"Windows logon for {user} ({how})" + (f" from {ip}" if ip else "")
    elif event_id in ("4728", "4732", "4756"):
        group = data.get("TargetUserName") or "?"
        user = _short(data.get("MemberAccount") or "") or data.get("MemberSid") or None
        if group.lower() in ADMIN_GROUPS or data.get("TargetSid") == "S-1-5-32-544":  # any language of Windows
            event_type = "admin_group_member_added"
        message = f"{user} was added to the group {group} by {data.get('SubjectUserName') or 'an unknown account'}"
    elif event_id in ("4720", "4726"):
        done = "created" if event_id == "4720" else "deleted"
        message = f"The user account {user} was {done} by {data.get('SubjectUserName') or 'an unknown account'}"
    elif event_id == "4740":
        message = f"The account {user} was locked out"
    elif event_id == "1102":
        user = data.get("SubjectUserName") or None
        message = f"The Windows security log was cleared by {user or 'an unknown account'}"
    elif event_id == "7045":
        user = None
        file_path = data.get("ImagePath") or None
        message = f"A new service was installed: {data.get('ServiceName')} ({file_path})"
    elif event_id in ("1116", "1117"):
        user = _short(data.get("Detection User") or "") or None
        path = (data.get("Path") or "").split(";")[0].strip()
        for prefix in ("containerfile:_", "webfile:_", "file:_"):
            path = path.removeprefix(prefix)
        file_path = path.split("->")[0].split("|")[0] or None
        process = data.get("Process Name") or None
        what = "detected" if event_id == "1116" else f"acted on ({data.get('Action Name') or 'unknown action'})"
        message = f"Microsoft Defender {what} {data.get('Threat Name') or 'an unknown threat'} in {file_path or 'an unknown file'}"
    keep = ("LogonType", "SubjectUserName", "Status", "SubStatus", "WorkstationName", "MemberSid", "TargetSid",
            "Severity Name", "Category Name", "Action Name", "ServiceName", "AccountName")
    raw = {"os": "windows", "windows_event_id": event_id, "record": record["record"],
           **{k: data[k] for k in keep if data.get(k) and data[k] != "-"}}
    return NormalisedEvent(
        event_id="E0", timestamp=datetime.fromisoformat(record["time"]).astimezone(UTC), source="windows_event_log",
        event_type=event_type, outcome=outcome, principal=user, asset_id=host, source_ip=ip, process=process,
        file_path=file_path, message=message, raw=raw, ingestion_time=datetime.now(UTC))


def read(since: dict[str, datetime]) -> tuple[list[tuple[str, NormalisedEvent]], dict[str, str], dict[str, datetime]]:
    """-> ((uid, event) pairs, logs that could not be read and why, where each query should continue)."""
    events, unavailable, seen = [], {}, dict(since)
    finished = set()
    for line in run_powershell(build_script(since)).splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        name = record.get("query")
        if name not in QUERIES:
            continue
        if "ok" in record:
            finished.add(name)
            if not record["ok"]:
                log = QUERIES[name][0]
                reason = str(record.get("error"))[:200]
                if "Unauthorized" in reason:
                    reason = 'no permission; add your account to "Event Log Readers" (docs/REAL_DATA.md)'
                unavailable[f"Windows {log.split('/')[0].removeprefix('Microsoft-Windows-')} log"] = reason
            continue
        at = datetime.fromisoformat(record["time"]).astimezone(UTC)
        seen[name] = max(seen[name], at)
        event = to_event(record)
        if event:
            events.append((f"{name}:{record['computer']}:{record['record']}:{record['time']}", event))
    for name in set(QUERIES) - finished:
        unavailable.setdefault(f"Windows {QUERIES[name][0].split('/')[0].removeprefix('Microsoft-Windows-')} log",
                               "PowerShell stopped before it was read")
    return events, unavailable, seen
