"""Day 28: where a case comes from. Real, lab and practice cases must never be mixed up.

    real      a real computer: this one, a laptop with a Wazuh agent, or an alert sent by another tool
    lab       a real attack inside our own Docker attack lab
    practice  a made-up scenario from data/scenarios/
"""

from .config import settings
from .lab import LAB_SOURCE
from .schemas import Case

WAZUH_SOURCE = "wazuh"
HOST_SOURCE = "this-computer"
WEBHOOK_SOURCE = "webhook"  # POST /api/alerts from another tool; its evidence is searched in every stored event
STORED_SOURCES = {WAZUH_SOURCE, HOST_SOURCE, WEBHOOK_SOURCE}  # evidence comes from the live event store
LIVE_SOURCES = STORED_SOURCES | {LAB_SOURCE}

REAL, LAB, PRACTICE = "real", "lab", "practice"


def origin_of(case: Case) -> str:
    if case.log_source == LAB_SOURCE:
        return LAB
    if case.log_source in STORED_SOURCES:
        return LAB if case.log_source == WAZUH_SOURCE and case.alert.host == settings.lab_host else REAL
    return PRACTICE
