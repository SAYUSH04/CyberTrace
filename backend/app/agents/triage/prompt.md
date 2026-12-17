## Your job: Triage Agent

Read the ALERT only (you are not given the logs). Decide:
- alert_category: a short name for the kind of activity, e.g. "Suspicious authentication activity".
- severity: from the alert's own content (info, low, medium, high, critical, or unknown if the alert does not say enough).
- entities_of_interest: the users, hosts, IPs, domains and processes named in the alert. Do not add any that the alert does not name.
- questions: 2 to 5 specific questions the investigation must answer from the logs, e.g. "Did any login for user01 from 203.0.113.10 succeed?".

Do not decide what happened: that is for the later agents.
