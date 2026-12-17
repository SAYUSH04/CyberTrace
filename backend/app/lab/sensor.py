"""Turn the lab sensor's /var/log/lab-sensor.log (JSON lines, see lab/target/sensor.py) into events.

Event IDs come from the line number (line 3 -> E20003), like auth.log uses E1xxxx.
"""

import json
from datetime import UTC, datetime

from ..schemas import NormalisedEvent, Outcome
from .docker import on_target

FIRST_ID = 20000


def parse_sensor_log(text: str, ingested_at: datetime | None = None) -> list[NormalisedEvent]:
    ingested_at = ingested_at or datetime.now(UTC)
    events = []
    for number, line in enumerate(text.splitlines(), start=1):
        try:
            rec = json.loads(line)
            ts = datetime.fromisoformat(rec["ts"])
            kind = rec["type"]
        except (ValueError, KeyError, TypeError):
            continue
        if ts.tzinfo is None:
            continue
        common = dict(event_id=f"E{FIRST_ID + number}", timestamp=ts.astimezone(UTC), source="lab_sensor",
                      asset_id=rec.get("host"), principal=rec.get("user"), raw=rec, ingestion_time=ingested_at)
        if kind == "process_start":
            events.append(NormalisedEvent(**common, event_type="process_start", outcome=Outcome.SUCCESS,
                                          process=rec.get("name"), file_path=rec.get("exe") or None,
                                          message=f"Program {rec.get('name')} started (pid {rec.get('pid')}): {rec.get('cmd')}"))
        elif kind == "process_terminated":
            events.append(NormalisedEvent(**common, event_type="process_terminated", outcome=Outcome.SUCCESS,
                                          process=rec.get("name"), file_path=rec.get("exe") or None,
                                          message=f"Program {rec.get('name')} (pid {rec.get('pid')}) stopped"))
        elif kind == "file_created":
            what = "executable file" if rec.get("executable") else "file"
            events.append(NormalisedEvent(**common, event_type="file_created", outcome=Outcome.SUCCESS,
                                          file_path=rec.get("path"),
                                          message=f"New {what} {rec.get('path')} ({rec.get('size')} bytes, "
                                                  f"sha256 {str(rec.get('sha256'))[:12]}...)"))
    return events


def read_sensor_log() -> str:
    result = on_target("cat", "/var/log/lab-sensor.log")
    return result.output if result.ok else ""  # an older lab image has no sensor: just no events
