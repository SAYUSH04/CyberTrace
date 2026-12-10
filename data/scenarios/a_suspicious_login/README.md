# Scenario A: suspicious authentication activity

Synthetic data only. All IPs come from documentation ranges (203.0.113.0/24, 198.51.100.0/24, 10.0.0.0/8).

| File | What it holds |
| --- | --- |
| `alert.json` | The SIEM alert that starts the case (`AlertIn`) |
| `logs.json` | Log events the investigation can search (`NormalisedEvent`), including noise |
| `post_action_logs.json` | Events that appear after a simulated block of 203.0.113.10 |
| `expected.json` | What a correct investigation should cite, conclude and propose |

Story: user01 normally logs in from the office (E090). At 02:10 UTC, 5 failed RDP logins arrive from 203.0.113.10 (E101 to E105), then one succeeds (E106; MFA result missing). Four minutes later PowerShell enumerates local users on the same host (E108) and the host makes an outbound HTTPS connection (E109). E107 and E110 are unrelated noise.

The agent should treat "account compromised" as an inference, not a fact: nothing proves the successful login was not the real user.
