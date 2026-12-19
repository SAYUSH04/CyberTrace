# Wazuh SIEM in the lab (Day 17)

[Wazuh](https://wazuh.com) is a free, open-source SIEM. In the lab, a real **Wazuh 4.14 manager** runs next to the
lab server:

```text
lab-server-01 --(auth log over syslog, UDP 514)--> Wazuh manager --(its own rules)--> alerts.json
                                                                                         |
CyberTrace  <--("Pull Wazuh alerts" / scripts/lab.py wazuh-sync)-------------------------+
     |
     +--> case -> AI report -> human approval -> REAL action on lab-server-01 -> real post-check
```

No Wazuh agent is needed: the lab server's rsyslog forwards its auth log to the manager, and Wazuh decodes the SSH
lines with its standard rules. For the lab's password-guessing attack, Wazuh raises:

| Wazuh rule | Level | Meaning |
| --- | --- | --- |
| 5710 / 5760 | 5 | sshd: invalid user / authentication failed (one per attempt) |
| 5551 | 10 | PAM: multiple failed logins in a short time |
| 5763 | 10 | sshd: brute force trying to get access to the system |
| 40112 | 12 | Multiple authentication failures followed by a success |

CyberTrace uses Wazuh twice:

- **As the alert source.** Alerts at level 10 or more (`WAZUH_MIN_LEVEL`) open a case. Alerts from the same IP within 10 minutes become **one** case, named after the strongest rule.
- **As the log source.** Every Wazuh alert becomes an event (`E30001`, ...) that the agent must cite, with Wazuh's rule ID, level and MITRE IDs kept in the event.

Approved actions still run for real on `lab-server-01`, with the same policy check and post-action check as other lab cases.

## Run it

It needs about 2 GB more memory than the basic lab. The first download is about 1 GB.

```bash
python scripts/lab.py up --wazuh         # lab + Wazuh; waits until Wazuh is ready (1-3 minutes)
python scripts/lab.py demo --kind wazuh  # attack -> Wazuh alert -> case -> approve block_ip -> real block -> effective
```

With the dashboard:
1. Run `python scripts/lab.py reset`.
2. Run `python scripts/lab.py attack` (or `attack --succeed`).
3. Wait about 5 seconds.
4. Click **Pull Wazuh alerts** in the Attack lab box.

The box shows the Wazuh alert count when Wazuh is running.

To look at Wazuh's own view:

```bash
docker exec ct-lab-wazuh tail -n 5 /var/ossec/logs/alerts/alerts.log    # readable alerts
docker exec ct-lab-wazuh /var/ossec/bin/wazuh-control status
```

`docker logs ct-lab-wazuh` shows filebeat errors about `wazuh.indexer`. They are expected: the lab runs only the manager, without the Wazuh indexer and dashboard, which would need about 8 GB more.

## Wazuh agents on real laptops (Day 24)

See [WAZUH_AGENTS.md](WAZUH_AGENTS.md): `python scripts/lab.py up --agents`, then install the Wazuh agent on each Windows laptop. Actions on laptops are only recommended, never run.

## A Wazuh installed somewhere else

Set `WAZUH_ALERTS_FILE=/path/to/alerts.json` in `.env`, and CyberTrace reads that file instead of the lab container. Actions on hosts other than `lab-server-01` stay simulated.

## Settings (.env)

| Setting | Default | Meaning |
| --- | --- | --- |
| `WAZUH_CONTAINER` | `ct-lab-wazuh` | Container to read `alerts.json` from |
| `WAZUH_ALERTS_FILE` | empty | Read this file instead of the container |
| `WAZUH_MIN_LEVEL` | `10` | Lowest Wazuh level that opens a case |
