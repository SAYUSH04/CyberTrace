# Scenario E: threat-intel lookup fails

laptop-03 makes three outbound TLS connections to 192.0.2.66:8443, 5 minutes apart (E402 to E404), minutes after
`invoice_viewer.exe` runs from the Downloads folder (E401). The reputation service is down (`threat_intel.json`
forces HTTP 503), so the lookup T1 fails.

What it tests: the failed lookup is shown as **unknown, not clean**; confidence stays low; the agent escalates to a
human instead of blocking. Approving the escalation ends the case as `ESCALATED` (an analyst now owns it).
