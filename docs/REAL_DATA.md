# Working on real data (Day 28)

CyberTrace can watch real computers as things happen on them. Three kinds of cases are kept apart everywhere:

| On the dashboard | What it is |
| --- | --- |
| **Real computers** | This computer, laptops with a Wazuh agent, or alerts sent by another tool |
| **Attack lab** | Real attacks inside our own Docker lab |
| **Practice** | The made-up scenarios in `data/scenarios/` |

## 1. Turn it on

In `.env`:

```bash
DATA_MODE=live          # practice scenarios are off
HOST_MONITOR=auto       # watch this computer (from WSL: Windows and Ubuntu)
MONITOR_ENABLED=true    # open cases without a button press
LLM_PROVIDER=gemini     # real cases never get canned answers
THREAT_INTEL_PROVIDER=abuseipdb,virustotal,otx,abusech   # the ones you have keys for
```

**What leaves the computer:** the events of a case (account names, computer names, IP addresses, file paths) are sent to
Gemini, and public IPs, file hashes and domains to the threat-intel services. Google may use free-tier prompts to improve its products,
so only watch computers whose owner agreed. Arguments of `sudo` commands are removed because they can contain passwords.

## 2. Allow it to read the Windows security log (once)

Windows protects the log with failed logons. In **PowerShell as Administrator**, on the Windows side:

```powershell
Add-LocalGroupMember -SID S-1-5-32-573 -Member "$env:USERDOMAIN\$env:USERNAME"
```

This adds you to "Event Log Readers", which can read logs and change nothing. Then **sign out of Windows and in
again**, and start Ubuntu again. (To undo it: `Remove-LocalGroupMember` with the same words.)

If that PowerShell asked for a *different* administrator's password, `$env:USERNAME` is that administrator: type your own
account name instead.

## 3. Check what it can read

```bash
cd ~/projects/CyberTrace && source .venv/bin/activate
python backend/scripts/check_host.py
```

It lists the events of the last 24 hours, any log it could not read with the fix, and the cases it would open.
Nothing is saved or sent.

## 4. Make a safe real event

Start the backend and the dashboard as usual. Then, in PowerShell as Administrator:

```powershell
net user ct_test "Ct-Test-9931!x" /add
net localgroup administrators ct_test /add
```

Within about 20 seconds the events appear under **Live events**, and a case "Account given administrator rights" opens. Clean up:
`net user ct_test /delete`. For password guessing, run `runas /user:ct_test cmd` and type a wrong password six times.

## What opens a case

| Rule | When | Severity |
| --- | --- | --- |
| Password guessing | 5 failed logons in 5 minutes from one address or on one account | medium; high if a logon from that address then works; low if it is you at the keyboard |
| New user account / administrator rights | always | medium / high |
| Malware detected by Microsoft Defender | always | high |
| Windows security log cleared | always | high |

Actions on this computer are **recommended**, never run: the case shows the commands. (Laptops with a Wazuh agent can
opt in to real actions: [WAZUH_AGENTS.md](WAZUH_AGENTS.md), section 5.)

## What the agent gets

- The 60 most relevant events (`MAX_EVENTS_PER_CASE`) and exact totals of the rest, counted by code.
- **History**: earlier logins of the user, earlier activity of the IP, and what a human decided in similar cases.
  It is background; a claim cannot cite it.
- Logs that could not be read, so it reports them as unknown instead of "nothing happened".

Four kinds of mistakes in its answer are corrected by code without another Gemini call (wrong time in the timeline,
a name that is not in the evidence, a conclusion labelled as an observation, a failed lookup it forgot to mention). They are listed
on the case and still count as a failed first answer on the Evaluation page.

## Limits

- A program that is stopped misses nothing that is still in the Windows log: the first check reads back 24 hours
  (`HOST_LOOKBACK_HOURS`). Wazuh alerts written on a day when the backend was never running are not read later.
- At most 20 automatic analyses an hour (`MONITOR_MAX_ANALYSES_PER_HOUR`); the rest wait, most severe first.
- The detection rules are few and simple. For wider coverage use Wazuh.
- `GEMINI_THINKING_LEVEL=medium` has not been compared with `minimal` yet: run `evaluate.py live --repeat 1` with each.
