# Synthetic scenarios

One folder per incident: `alert.json`, `logs.json`, optional `post_action_logs.json`, and `expected.json`.
Event IDs must be unique within a folder. Check all folders with `python backend/scripts/check_scenarios.py`.

| Folder | Scenario | Tests |
| --- | --- | --- |
| `a_suspicious_login` | Failed logins then success from a new IP | Normal approve flow |

Planned for Day 6: a reject case (scenario F) and a broken threat-intel lookup.
