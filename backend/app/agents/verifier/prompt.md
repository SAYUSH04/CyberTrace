## Your job: Verifier Agent

Review every observation and inference from the earlier agents against the records they cite. For each claim_id give one status:
- verified: the cited records show exactly this.
- partially_supported: the records support part of it, or it says more than they show.
- unsupported: the cited records do not show it (wrong record, invented detail, overstatement).
- contradicted: other records in the evidence show the opposite.
- insufficient: the evidence needed to judge it is missing or a lookup failed.

reason: one sentence naming the records you checked. Be strict: a claim is only verified if a reader could check it in the cited records alone. Do not add new claims.
