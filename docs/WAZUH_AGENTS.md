# Wazuh agents on the team's laptops (Day 24)

Until now Wazuh only saw the Docker lab. With a **Wazuh agent** on each team laptop, real Windows events
reach the lab's Wazuh manager, and CyberTrace opens cases from them:

| Windows event | Becomes | Opens a case when |
| --- | --- | --- |
| 4625 failed logon, 4624 logon, 4740 lockout | `failed_login`, `successful_login`, `account_locked_out` | Wazuh level 10+ (e.g. rule 60204 "Multiple Windows logon failures") |
| 4720 new user | `user_created` | always |
| 4728 / 4732 / 4756 added to a group | `group_member_added` (`admin_group_member_added` for Administrators) | always for admin groups |
| Defender 1116 / 1117 | `malware_detected`, `malware_action_taken` | always |

**Safety rule: CyberTrace never changes a real laptop.** When a reviewer approves an action on a laptop case,
the action is **recommended**, not run: the case shows the exact PowerShell commands (for example
`Disable-LocalUser -Name "support_tmp"`), and the case goes to ESCALATED until the laptop's owner runs them.
Real automatic actions stay inside the Docker lab.

```text
team laptop (Wazuh agent) --1514/1515--> Windows PC running the lab --> WSL --> Docker: Wazuh manager
                                                                                     |
                                       CyberTrace <-- alerts.json -------------------+
```

## 1. On the PC that runs the lab (WSL Ubuntu)

```bash
cd ~/projects/CyberTrace/backend && source ../.venv/bin/activate
python scripts/lab.py up --agents        # lab + Wazuh, ports 1514/1515 open; prints the enrollment password
hostname -I | awk '{print $1}'           # the WSL IP address, e.g. 172.24.13.5 (needed in step 2)
```

The password is kept in `lab/wazuh/authd.pass` (never committed). Only the Wazuh manager is reachable from
outside; the lab server, attacker and employee containers stay on their closed network.

## 2. On the same PC, in Windows (PowerShell **as Administrator**)

WSL is a small virtual machine, so other laptops cannot reach it directly. Forward the two ports from Windows
to WSL and allow them through the Windows firewall. Replace `172.24.13.5` with the WSL IP from step 1:

```powershell
netsh interface portproxy add v4tov4 listenport=1514 listenaddress=0.0.0.0 connectport=1514 connectaddress=172.24.13.5
netsh interface portproxy add v4tov4 listenport=1515 listenaddress=0.0.0.0 connectport=1515 connectaddress=172.24.13.5
New-NetFirewallRule -DisplayName "Wazuh agents" -Direction Inbound -Protocol TCP -LocalPort 1514,1515 -Action Allow
ipconfig     # note this PC's Wi-Fi IPv4 address, e.g. 192.168.1.20: the laptops connect to it
```

The WSL IP changes after a restart of Windows. Then remove the old forwards and add them again:
`netsh interface portproxy reset`.

## 3. On each team laptop (PowerShell **as Administrator**)

Use the same version as the manager (4.14.1). Replace the IP with the lab PC's Wi-Fi address from step 2,
the password with the one from step 1, and the name with your own:

```powershell
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.1-1.msi -OutFile $env:tmp\wazuh-agent.msi
msiexec.exe /i $env:tmp\wazuh-agent.msi /q WAZUH_MANAGER='192.168.1.20' WAZUH_REGISTRATION_PASSWORD='the-password' WAZUH_AGENT_NAME='sneha-laptop'
```

To also send Microsoft Defender detections, open `C:\Program Files (x86)\ossec-agent\ossec.conf` in Notepad
(as Administrator) and add this before the last `</ossec_config>`:

```xml
<localfile>
  <location>Microsoft-Windows-Windows Defender/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Then start the agent: `NET START Wazuh`

Check on the lab PC (WSL) that the laptop is connected:

```bash
docker exec ct-lab-wazuh /var/ossec/bin/agent_control -l     # the laptop should be "Active"
```

## 4. Safe tests (on a laptop, PowerShell as Administrator)

| Test | Command | Expected case |
| --- | --- | --- |
| New admin account | `net user ct_test Test-Pass-123! /add` then `net localgroup administrators ct_test /add` | "New administrator account", proposes disabling `ct_test` |
| Defender | download the harmless EICAR test file from https://www.eicar.org/download-anti-malware-testfile/ | "Malware detected on a laptop", proposes quarantining the file |
| Wrong passwords | `runas /user:ct_test cmd` and type a wrong password about 10 times | Windows logon guessing (Wazuh 60204) |

Then click **Pull Wazuh alerts** on the dashboard (or run with `MONITOR_ENABLED=true` and the cases appear by
themselves). Approve the action, and the case shows the commands to run. Clean up afterwards:
`net user ct_test /delete`.

## Remove an agent

On the laptop: Settings, Apps, uninstall "Wazuh Agent". On the lab PC:
`docker exec -it ct-lab-wazuh /var/ossec/bin/manage_agents` and choose R (remove).
