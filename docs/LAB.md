# The attack lab (Day 14)

Until Day 13 every case came from a JSON scenario and every action was simulated.
The lab adds a **real** attack, **real** logs and **real** response actions, all inside
three small Docker containers that cannot reach the internet or your home network.

| Container | IP | What it does |
| --- | --- | --- |
| `ct-lab-target` (hostname `lab-server-01`) | 198.51.100.10 | Ubuntu with an SSH server. rsyslog writes a real `/var/log/auth.log`. A tiny endpoint sensor (Day 15) writes new programs and new files to `/var/log/lab-sensor.log`. Has `iptables`. Accounts `alice` (weak password on purpose) and `bob` |
| `ct-lab-attacker` | 198.51.100.66 | Tries passwords against the server over SSH (`/lab/brute.sh`). With a found password it can plant a fake miner (`/lab/malware.sh`: a renamed copy of `sleep`, harmless) |
| `ct-lab-employee` | 198.51.100.20 | Logs in normally as alice, so the logs contain a normal login to compare with |

What happens in a lab demo:

1. The attacker really guesses passwords over SSH. sshd writes real lines to auth.log.
2. **Check the lab for attacks** (dashboard button, or `python scripts/lab.py detect`) reads auth.log and the sensor log, turns each line into an event, and runs three detection rules. Each new attack becomes a case.
   - `LAB-SSH-BRUTE`: 5 or more failed SSH logins from one IP within 5 minutes (high if a success follows)
   - `LAB-EXEC-TMP`: a program started from a temporary or hidden folder (`/tmp/`, `/dev/shm/`, `.something/`)
   - `LAB-FILE-TMP`: an executable file appeared there but has not run
3. The agent investigates the real events. The evidence check and policy pre-check run exactly as for scenarios.
4. When you approve, CyberTrace **really** changes the lab server:
   - `block_ip` adds `iptables -A CT-BLOCK -s <ip> -j DROP`
   - `disable_account` runs `usermod -L <user>` and ends the user's sessions
   - `isolate_host` drops all incoming traffic except loopback
   - `kill_process` runs `pkill -KILL -x <name>` (Day 15)
   - `quarantine_file` moves the file to `/var/quarantine/<sha256>` with no permissions (Day 15)
   - `reset_password` sets a random password nobody sees, forces a change at next login, and ends sessions (Day 15)
5. The **post-action check** is also real. It reads the firewall rule or account status, asks the attacker machine to try again, then reads auth.log and the firewall's dropped-packet counter. The case shows each piece as evidence (`E9000x` records), plus the exact commands that ran.

`198.51.100.0/24` is a documentation range. CyberTrace treats it as "the internet", so the policy allows blocking those IPs. The lab network is marked `internal` in `lab/docker-compose.yml`, so nothing in it can reach outside, and no ports are opened on your computer. The backend talks to the containers only through `docker exec`.

## One-time setup: Docker in WSL

Pick **one** of these two options.

**Option A: Docker Desktop (easiest).**
1. Install Docker Desktop for Windows from docker.com.
2. Open Docker Desktop > Settings > Resources > WSL integration, and turn on your Ubuntu distro.
3. Close and reopen the Ubuntu terminal.

**Option B: Docker Engine inside Ubuntu (no Docker Desktop).**

```bash
sudo apt update && sudo apt install -y docker.io docker-compose-v2
sudo usermod -aG docker $USER      # lets you run docker without sudo
# close the Ubuntu window, open it again, then:
sudo service docker start          # needed after each Windows restart
```

Check that it works with `docker run --rm hello-world`. It should print "Hello from Docker!".

## Run it

From the `backend` folder with the venv active (`source ../.venv/bin/activate`):

```bash
python scripts/lab.py up                 # first time: builds the images, takes 2-5 minutes
python scripts/lab.py demo               # attack, detect, approve, block, check: all in the terminal
python scripts/lab.py demo --kind stolen    # the attacker finds alice's password: the agent proposes locking alice
python scripts/lab.py demo --kind malware   # ...then runs a fake miner from /tmp/.cache: kill_process
python scripts/lab.py demo --kind dropper   # ...only drops the file: quarantine_file
```

Each `demo` prints the commands that ran and ends with `post-action check: effective: ...`.
Run `python scripts/lab.py up` again after pulling Day 15, so the target image gets the sensor.

### With the dashboard (for the real demo)

Start the backend and dashboard as usual (see the README). The case list now has an **Attack lab** box. Then:

```bash
python scripts/lab.py reset              # clean start: no blocks, no locks, empty auth.log
python scripts/lab.py normal             # alice logs in normally from 198.51.100.20
python scripts/lab.py attack --succeed   # the attack (about 30 seconds)
python scripts/lab.py plant              # optional (Day 15): log in with the stolen password and start a fake miner
```

Click **Check the lab for attacks**. The new case opens. Read the report, then approve. The Outcome box shows **real change in the lab**, the commands, and the post-action check. Then prove it from the terminal:

```bash
python scripts/lab.py status                              # shows the blocked IP or locked account
docker exec ct-lab-target iptables -L CT-BLOCK -v -n      # the real firewall rule and its packet counter
docker exec ct-lab-target tail -5 /var/log/auth.log       # the real log
```

With `LLM_PROVIDER=fake`, lab cases use an offline rule-based analyst (`backend/app/lab/analyst.py`) that follows the same rules as the agent. With `LLM_PROVIDER=gemini`, Gemini investigates the real logs.

## Wazuh SIEM (Day 17)

`python scripts/lab.py up --wazuh` adds a real Wazuh SIEM manager. See [WAZUH.md](WAZUH.md).

## Other commands

| Command | What it does |
| --- | --- |
| `python scripts/lab.py status` | Blocked IPs, locked accounts, isolation, quarantined files |
| `python scripts/lab.py reset` | Remove CyberTrace's firewall rules, unlock accounts, restore the lab passwords, remove the fake miner and the quarantine, empty both logs |
| `python scripts/lab.py down` | Stop and delete the containers (the images stay, so `up` is quick next time) |
| `docker exec -it ct-lab-target bash` | Open a shell on the lab server and look around |

## Troubleshooting

| Problem | Fix |
| --- | --- |
| `permission denied ... docker.sock` | Option B: run `sudo usermod -aG docker $USER`, then close and reopen Ubuntu |
| `Cannot connect to the Docker daemon` | Start Docker Desktop, or `sudo service docker start` |
| Dashboard says "Not running" | `python scripts/lab.py up`, then click Refresh |
| `iptables ... Permission denied` inside the target | The target needs `cap_add: [NET_ADMIN]`. It is in the compose file, so run `python scripts/lab.py up` again so the container is recreated |
| `apt-get ... exit code 100` while building | A network hiccup. Run `python scripts/lab.py up` again |
| Detect finds no attack | The attack needs 5 failures within 5 minutes. Run `python scripts/lab.py attack` again |

## Safety

- The attack scripts only target `198.51.100.10` on the internal lab network. Do not point them anywhere else.
- The lab passwords are fake and exist only inside the containers.
- CyberTrace still checks policy before every action. It never runs a command that came from the model: the commands are fixed in `backend/app/lab/actions.py`, and the target must be a valid IP or Linux user name.
