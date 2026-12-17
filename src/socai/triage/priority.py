from __future__ import annotations

RANK = {"p1": 1, "p2": 2, "p3": 3, "p4": 4}


def asset_criticality(evidence):
    """Highest criticality among trusted registry assets matched to this alert, if any."""
    levels = [asset.get("criticality") for item in evidence
              if item.get("tool") == "get_asset_authorization" and item.get("source_system") == "local_asset_registry"
              for asset in (item.get("data") or {}).get("assets", []) if asset.get("criticality") in RANK]
    return min(levels, key=RANK.get) if levels else None


def triage_priority(verdict, outcome, source_priority, *, criticality=None):
    """Return {"priority", "source_priority", "reason"}.

    malicious + attempted/unknown -> P1 (P2 when the rule itself was only P3/P4,
      raised back to P1 when a P1/P2 asset is involved); malicious + blocked -> P2;
    inconclusive -> one level below the rule, still queued for an analyst;
    benign -> P4; no assessment -> the rule's priority unchanged.
    """
    source = RANK.get(source_priority, 3)
    critical_asset = criticality in {"p1", "p2"}
    if verdict == "malicious":
        if outcome == "blocked":
            level, reason = 2, "AI: malicious, attempt blocked"
        elif source <= 2 or critical_asset:
            level, reason = 1, "AI: malicious, attempted or outcome unknown" + (" on a critical asset" if critical_asset and source > 2 else "")
        else:
            level, reason = 2, "AI: malicious from a low-severity rule"
    elif verdict == "inconclusive":
        level, reason = min(4, source + 1), "AI: inconclusive, analyst verification needed below rule severity"
    elif verdict == "benign":
        level, reason = 4, "AI: benign with verified legitimacy context"
    else:
        level, reason = source, "No AI assessment; rule severity kept"
    return {"priority": "p" + str(level), "source_priority": "p" + str(source), "asset_criticality": criticality, "reason": reason}
