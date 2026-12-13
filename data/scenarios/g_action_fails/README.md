# Scenario G: the approved action fails

203.0.113.200 (abuse score 100) sends a burst of failed POST /login requests to web-01. The reviewer approves the
IP block, but `simulation.json` makes the simulated firewall reject the change.

What it tests: a failed action is recorded as failed, no post-action check pretends it worked, and the case ends
`ESCALATED` so an analyst takes over.
