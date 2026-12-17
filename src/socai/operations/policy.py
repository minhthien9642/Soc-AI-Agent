from __future__ import annotations


CASE_STATES = {"new", "triaging", "investigating", "awaiting_context", "contained", "resolved", "closed"}
TRANSITIONS = {
    "new": {"triaging", "investigating", "awaiting_context"},
    "triaging": {"investigating", "awaiting_context", "resolved"},
    "investigating": {"awaiting_context", "contained", "resolved"},
    "awaiting_context": {"triaging", "investigating", "resolved"},
    "contained": {"investigating", "resolved"},
    "resolved": {"closed", "investigating"},
    "closed": {"investigating"},
}
SLA_MINUTES = {"p1": 15, "p2": 60, "p3": 240, "p4": 1440}
