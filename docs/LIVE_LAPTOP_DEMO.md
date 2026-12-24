# Live review demo: one laptop attacks another

In this demo a teammate's laptop really guesses passwords on your laptop over the Wi-Fi. Wazuh sees the failed
logins, CyberTrace opens a case and proposes blocking the teammate's IP, you approve it, your laptop's firewall
really blocks that IP, and then you undo it. Nothing is simulated.

```text
 Laptop B (teammate, "attacker")                 Laptop A (yours, "victim" + CyberTrace)
 ------------------------------                  -----------------------------------------------
 net use \\LaptopA\IPC$ wrong passwords  --->   Windows logs event 4625 (failed logon, with B's IP)
                                                 Wazuh agent (Windows) --> Wazuh manager (Docker in WSL)
                                                 CyberTrace backend reads Wazuh, opens a case, Gemini analyses
                                                 You approve "block_ip <B's IP>" on the dashboard
 can no longer reach Laptop A            <---   Wazuh active response: firewall rules "CyberTrace block <B's IP>"
                                                 Undo removes the rules again
```

So you need **two laptops on the same Wi-Fi**:

| | Laptop A (yours) | Laptop B (a teammate's) |
| --- | --- | --- |
| Runs | WSL Ubuntu with the CyberTrace repo, Docker (Wazuh), backend, dashboard, **and** a Windows Wazuh agent | nothing special, just Windows |
| Role | the victim and the security console | the "attacker" |

> **Why Windows logins and not SSH?** Your SSH server would live inside WSL. WSL sits behind a hidden network
> address translation, so Laptop A would see the attempts coming from Windows itself, not from Laptop B's IP,
> and the Windows Wazuh agent does not read WSL's logs either. Wrong passwords on a Windows network login (SMB,
> the file-sharing login) are logged by Windows with Laptop B's real IP, which is exactly what we need.

Throughout this guide replace these example values with your own:

| Example | What it is | Where you find it |
| --- | --- | --- |
| `192.168.1.20` | Laptop A's Wi-Fi IP | step 1.1 |
| `192.168.1.35` | Laptop B's Wi-Fi IP | step 1.2 |
| `laptop-a` | the Wazuh agent name you give Laptop A | you choose it in step 3 |

Do steps 1 to 6 once, the day before the review. Step 7 is the live demo itself (about 5 minutes).

---

## Step 1. Check the two laptops can see each other

### 1.1 Laptop A: find its IP and allow Windows file-sharing logins

Open **PowerShell as Administrator** (Start, type PowerShell, right-click, "Run as administrator"):

```powershell
ipconfig                                                    # "Wireless LAN adapter Wi-Fi", IPv4 Address, e.g. 192.168.1.20
Get-NetConnectionProfile                                    # NetworkCategory should be Private
Set-NetConnectionProfile -InterfaceAlias "Wi-Fi" -NetworkCategory Private   # only if it says Public
Enable-NetFirewallRule -Name FPS-SMB-In-TCP                 # allow the Windows network login (port 445)
auditpol /get /subcategory:"Logon"                          # must say "Success and Failure"
auditpol /set /subcategory:"Logon" /success:enable /failure:enable   # only if it does not
```

### 1.2 Laptop B: find its IP and test the connection

Normal PowerShell (no Administrator needed):

```powershell
ipconfig                                         # note Laptop B's IPv4 Address, e.g. 192.168.1.35
Test-NetConnection 192.168.1.20 -Port 445        # Laptop A's IP
```

**It worked if** the last line says `TcpTestSucceeded : True`.

| Problem | Fix |
| --- | --- |
| `TcpTestSucceeded : False` | On Laptop A, re-run the two firewall/profile lines in 1.1. Then check that both laptops are on the **same** Wi-Fi name. |
| Still `False` on college Wi-Fi | Many college and office networks stop laptops talking to each other ("client isolation"). Turn on a **mobile hotspot** on a phone and connect both laptops to it. Your IPs change, so run `ipconfig` again on both. |
| Antivirus with its own firewall (Norton, McAfee, Quick Heal...) | It may block port 445. Allow "File and Printer Sharing" in it, or pause its firewall for the demo. |

> Use the same network at the review that you rehearse on. A phone hotspot is the safest choice: you control it.

---

## Step 2. Laptop A, WSL: start Wazuh

Open the **Ubuntu (WSL)** terminal:

```bash
cd ~/projects/CyberTrace && git pull                  # get this guide's code change
cd backend && source ../.venv/bin/activate
pip install -e ".[dev]"                               # quick, only if something changed
python scripts/lab.py up --agents                     # lab + Wazuh; prints the agent enrollment password
```

Copy the printed **enrollment password** (it is also in `lab/wazuh/authd.pass`).

**It worked if** it prints `Wazuh is running.` and `docker ps` shows a container `ct-lab-wazuh` with ports
`0.0.0.0:1514-1515`.

| Problem | Fix |
| --- | --- |
| `Cannot connect to the Docker daemon` | Start Docker: open Docker Desktop on Windows, or in WSL run `sudo service docker start`. |
| `Wazuh did not report ready` | Wait a minute, then `docker logs ct-lab-wazuh --tail 50`. On a slow laptop Wazuh needs 2 to 3 minutes. |
| Port already in use | An old lab is still running: `python scripts/lab.py down`, then `up --agents` again. |

---

## Step 3. Laptop A, Windows: install the Wazuh agent

Because Wazuh runs on this same laptop, the agent talks to it at `127.0.0.1` (Windows passes that on to WSL).
**PowerShell as Administrator**, with your enrollment password from step 2:

```powershell
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.1-1.msi -OutFile $env:tmp\wazuh-agent.msi
msiexec.exe /i $env:tmp\wazuh-agent.msi /q WAZUH_MANAGER='127.0.0.1' WAZUH_REGISTRATION_PASSWORD='the-password' WAZUH_AGENT_NAME='laptop-a'
NET START Wazuh
```

Check in **WSL**:

```bash
docker exec ct-lab-wazuh /var/ossec/bin/agent_control -l
```

**It worked if** you see `Name: laptop-a ... Active`.

| Problem | Fix |
| --- | --- |
| Agent not listed | Wait 30 s and check again. Then look at the end of `C:\Program Files (x86)\ossec-agent\ossec.log` (open in Notepad). |
| `ossec.log` says it cannot connect to `127.0.0.1` | Use WSL's own IP instead. In WSL: `hostname -I` (first address, e.g. `172.24.13.5`). In `C:\Program Files (x86)\ossec-agent\ossec.conf` (Notepad as Administrator) put it in `<address>...</address>`, then `Restart-Service -Name wazuh`. This IP changes when Windows restarts: check it again on review day. |
| `Invalid password` in `ossec.log` | Wrong enrollment password: copy it again from `lab/wazuh/authd.pass` and reinstall (uninstall "Wazuh Agent" in Settings, Apps first). |
| `NET START Wazuh` says already started | Fine. |

---

## Step 4. Laptop A, Windows: opt in to real actions

This lets CyberTrace change **this** laptop's firewall, and only after you approve. Copy the CyberTrace
active-response script from the repo into the Wazuh agent. First, in **WSL**:

```bash
cp ~/projects/CyberTrace/agent/windows/cybertrace-ar.* /mnt/c/Users/Public/
```

Then in **PowerShell as Administrator**:

```powershell
Copy-Item C:\Users\Public\cybertrace-ar.cmd, C:\Users\Public\cybertrace-ar.ps1 "C:\Program Files (x86)\ossec-agent\active-response\bin\"
Restart-Service -Name wazuh
dir "C:\Program Files (x86)\ossec-agent\active-response\bin\cybertrace-ar.*"
```

**It worked if** `dir` lists both files.

---

## Step 5. Laptop A, WSL: configure and start CyberTrace

Open `~/projects/CyberTrace/.env` (for example `code ~/projects/CyberTrace/.env`) and set these lines (add the
ones that are missing):

```ini
DATA_MODE=live                  # real data (the default)
HOST_MONITOR=off                # Wazuh already watches this laptop; on would open a second case for the same attack
LLM_PROVIDER=gemini             # required: real computers never get canned answers
MONITOR_ENABLED=true            # cases appear by themselves, no button press
WAZUH_AR_HOSTS=laptop-a         # the ONLY laptop CyberTrace may change
BLOCKABLE_INTERNAL_IPS=192.168.1.35   # Laptop B's IP from step 1.2
REVIEWER_PASSWORD=pick-a-real-password
```

Why `BLOCKABLE_INTERNAL_IPS`: CyberTrace's policy normally **refuses to block any internal address** (192.168.x.x,
10.x.x.x...), because blocking one could cut off your own systems. This setting makes an exception for Laptop B
only, and tells the AI that this one internal IP may be blocked. Every other internal IP stays protected.

Start the backend (WSL terminal 1) and the dashboard (WSL terminal 2):

```bash
# terminal 1
cd ~/projects/CyberTrace/backend && source ../.venv/bin/activate
uvicorn app.main:app --port 8000

# terminal 2
cd ~/projects/CyberTrace/frontend && npm run dev
```

Open http://localhost:5173 in Windows. When you approve or undo, the form asks for the reviewer name and
password: use `REVIEWER_USERNAME` / `REVIEWER_PASSWORD` from `.env`.

Leave the dashboard on the **Real computers** tab (the default): the case about Laptop A appears there.

**It worked if** the **System health** page shows Gemini and Wazuh as OK. Also check Gemini from WSL:
`python scripts/check_gemini.py`.

> CyberTrace runs at most 20 automatic analyses an hour, to protect the free Gemini quota. If you rehearse many times
> in a row, cases can wait; raise `MONITOR_MAX_ANALYSES_PER_HOUR` in `.env` for that day.
>
> If you change `.env` later, stop uvicorn (`Ctrl + C`) and start it again: it reads `.env` only at start.
> If Laptop B's IP changes (new network), update `BLOCKABLE_INTERNAL_IPS` and restart uvicorn.

---

## Step 6. Rehearse once (the day before)

Do the whole of step 7 once. Then also check, on Laptop A, that Windows really logged Laptop B's IP
(**PowerShell as Administrator**):

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 1 | Format-List TimeCreated, Message
```

**It worked if** the message shows `Source Network Address: 192.168.1.35` (Laptop B).

---

## Step 7. The live demo

### 7.1 Before: show that Laptop B can reach Laptop A

On **Laptop B**:

```powershell
Test-NetConnection 192.168.1.20 -Port 445        # TcpTestSucceeded : True
```

### 7.2 The attack: Laptop B guesses passwords

On **Laptop B**, normal PowerShell. This tries 15 wrong passwords for a made-up account `demo_user` on Laptop A
(the account does not exist, so nobody's real account gets locked):

```powershell
$A = "192.168.1.20"
1..15 | ForEach-Object { net use "\\$A\IPC$" "Wrong-Pass-$_" /user:demo_user 2>&1 | Select-String "error"; Start-Sleep 1 }
```

**It is working if** every line says `System error 1326` (user name or password is incorrect). Windows 11 waits
about 2 seconds after each wrong password, so this takes 30 to 60 seconds.

### 7.3 Wazuh alerts, CyberTrace opens the case

After 8 or more failures within 4 minutes, Wazuh raises rule **60204 "Multiple Windows Logon Failures"**
(level 10). Within a few seconds the dashboard (**Real computers** tab) shows a new case about `laptop-a` and `192.168.1.35`, and Gemini
analyses it (10 to 30 s). Open the case. Show the audience:

- the timeline of failed logons, each with its Wazuh event,
- the ATT&CK technique (brute force), and that every claim cites an event ID,
- the proposed action: **block_ip 192.168.1.35**, and the audit log line "Blocking internal IP 192.168.1.35 is permitted: the team listed it in
  BLOCKABLE_INTERNAL_IPS (a demo laptop)".

Wait until Laptop B's loop has finished and the case says **Needs Review** before you approve. While the attack is still
growing, CyberTrace may analyse the case again, and it refuses a decision on the older report. Reload and decide again
if that happens.

### 7.4 Approve: Laptop A blocks Laptop B

Fill in the reviewer name, password and a reason (for example "Laptop B is guessing passwords"), then click
**Approve block ip**. CyberTrace sends the action through Wazuh to Laptop A and waits (up
to 45 s) for Laptop A's own report. **It worked if** the case ends **CLOSED** with the post-action check
"laptop-a reported: ... block_ip done: 2 firewall rules now block 192.168.1.35".

Prove it on **Laptop B**:

```powershell
Test-NetConnection 192.168.1.20 -Port 445        # now TcpTestSucceeded : False
```

and on **Laptop A** (PowerShell):

```powershell
Get-NetFirewallRule -DisplayName "CyberTrace block*" | Format-Table DisplayName, Direction, Action, Enabled
```

### 7.5 Undo

On the case, click **Undo this action...**, write a reason (for example "demo finished"), click **Undo the
action**. Then on Laptop B, `Test-NetConnection 192.168.1.20 -Port 445` shows `True` again, and the
`Get-NetFirewallRule` line on Laptop A shows nothing.

---

## When something goes wrong

| What you see | What to check | Fix |
| --- | --- | --- |
| Laptop B shows `System error 53` (network path not found) before the block | Laptop B cannot reach port 445 | Step 1 again (profile Private, firewall rule, same Wi-Fi, try a hotspot). |
| No case appears | Did Wazuh get the events? In WSL: `docker exec ct-lab-wazuh grep -c '"id":"60204"' /var/ossec/logs/alerts/alerts.json` | `0`: run the attack again (needs 8+ failures within 4 minutes). Still `0`: check `docker exec ct-lab-wazuh grep -c '"eventID":"4625"' /var/ossec/logs/alerts/alerts.json`; if that is also `0`, the agent is not sending (step 3) or auditing is off (`auditpol` in step 1.1). |
| Wazuh has 60204 but still no case | Is the monitor on? | `MONITOR_ENABLED=true` in `.env` and restart uvicorn, or click **Pull Wazuh alerts** in the Attack lab box on the **Cases** page (it shows while the lab is running). Check too that the **Real computers** tab is selected. |
| Two cases for the same attack | `HOST_MONITOR` is on, so CyberTrace also read the Windows log itself | Use the Wazuh case (its alert name starts with "Wazuh 60204"): only that one can really block. Set `HOST_MONITOR=off` and restart uvicorn. |
| Case is FAILED | The case shows the error | Usually Gemini: `python scripts/check_gemini.py`. Then click **Run the agent again** on the case. |
| The AI proposes something else (escalate, disable_account) | Is Laptop B's IP exactly in `BLOCKABLE_INTERNAL_IPS`, and did you restart uvicorn? | Fix `.env`, restart, then write in the reason box "Laptop B (192.168.1.35) is still guessing passwords. Is block_ip appropriate?" and click **Request more evidence** |
| Approve refused: "internal address" | `BLOCKABLE_INTERNAL_IPS` missing or a different IP | Same as above: the IP in the case must match `.env` exactly. |
| Case ESCALATED: "Not run on laptop-a: no Wazuh agent named laptop-a" | Agent name | `WAZUH_AR_HOSTS` must equal the name shown by `agent_control -l`. |
| Case ESCALATED: "No report from laptop-a within 45 s" | Is the script installed (step 4)? Look at `C:\Program Files (x86)\ossec-agent\active-response\active-responses.log` | Copy both files again and `Restart-Service -Name wazuh`. A slow laptop may need more time: `WAZUH_AR_VERIFY_SECONDS=90` in `.env`. |
| `active-responses.log` shows "failed: ..." | The script's own reason is there and in the case | Usually a wrong IP in the case; fix and run the demo again. |
| Agent was Active yesterday, Disconnected today | Windows restarted: the WSL IP changed or the lab is down | `python scripts/lab.py up --agents`; if you used the WSL IP in step 3, update `<address>` and `Restart-Service -Name wazuh`. |

**Emergency unblock** (if the undo fails and Laptop B must reach Laptop A again), on Laptop A as Administrator:

```powershell
Remove-NetFirewallRule -DisplayName "CyberTrace block*"
```

## After the review

- Laptop A: `Disable-NetFirewallRule -Name FPS-SMB-In-TCP` if you did not use file sharing before.
- Remove `BLOCKABLE_INTERNAL_IPS` from `.env` (and `WAZUH_AR_HOSTS` if you no longer want real actions).
- To remove the agent: Settings, Apps, uninstall "Wazuh Agent".

## Variant: three machines

If the main laptop (Wazuh, backend, dashboard) should **not** be the victim, Laptop A becomes a third laptop.
Then follow [WAZUH_AGENTS.md](WAZUH_AGENTS.md) sections 1 to 3 for the main laptop (port forwarding of 1514/1515
from Windows to WSL) and install the agent on Laptop A with `WAZUH_MANAGER` set to the **main laptop's** Wi-Fi
IP instead of `127.0.0.1`. Everything else in this guide stays the same: step 1 is between Laptop A and Laptop B,
and steps 4 and the firewall checks happen on Laptop A.
