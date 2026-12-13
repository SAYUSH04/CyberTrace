# Scenario C: incomplete evidence

ws-15 uploads about 2.1 GB to files.example-share.net (E702, E703). The DLP alert has no user and no destination, and
two log sources are down (`unavailable_sources.json`): authentication logs (so nobody knows who was logged in) and
endpoint logs (so nobody knows which program uploaded). The destination has no reputation reports (T2), which is
unknown, not clean.

What it tests: the missing sources reach the agent and the dashboard; the agent lists them under unknowns, **does not
invent a user** (the evidence check would fail it), keeps confidence low and escalates instead of blocking. The
reviewer uses **request more evidence**; the agent runs again with the question and the case returns to
`NEEDS_REVIEW` with a new report.
