# Scenario F: the reviewer rejects

user02 logs in to the VPN from a new country after one wrong password (E302, E303). MFA is approved on user02's
registered phone (E304) and the session does normal work (E305). The agent proposes a cautious IP block; the reviewer
knows user02 is travelling and rejects it.

What it tests: contradicting evidence is listed (claim C4); a rejection is recorded with its reason; **no policy
check, action or post-action check runs**; the case ends `CLOSED`.
