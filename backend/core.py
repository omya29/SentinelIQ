from datetime import timedelta
from typing import Any, Dict, List, Optional, Tuple, Union

MITRE_RULES = [
    {
        "pattern": "sudo",
        "technique_id": "T1548.003",
        "technique_name": "Sudo and Sudo Caching",
        "tactic": "Privilege Escalation",
        "confidence": 60,
        "min_occurrences": 1,
    },
    {
        "pattern": "session opened",
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Initial Access, Persistence",
        "confidence": 40,
        "min_occurrences": 2,
    },
    {
        "pattern": "authentication failure",
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "confidence": 80,
        "min_occurrences": 3,
    },
    {
        "pattern": "integrity checksum changed",
        "technique_id": "T1565.001",
        "technique_name": "Stored Data Manipulation",
        "tactic": "Impact",
        "confidence": 50,
        "min_occurrences": 1,
    },
    {
        "pattern": "rootkit",
        "technique_id": "T1014",
        "technique_name": "Rootkit",
        "tactic": "Defense Evasion",
        "confidence": 90,
        "min_occurrences": 1,
    },
    {
        "pattern": "scan",
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "confidence": 70,
        "min_occurrences": 1,
    },
]


def severity_label(level: Optional[int]) -> str:
    """Map a Wazuh rule level integer to human-readable severity label."""
    if level is None:
        return "Low"
    if level >= 15:
        return "Critical"
    if level >= 12:
        return "High"
    if level >= 7:
        return "Medium"
    return "Low"


def heuristic_seed_score(
    features_or_alert_count: Union[Dict[str, Any], int],
    max_severity: Optional[int] = None,
    distinct_rules: Optional[int] = None,
    distinct_ips: Optional[int] = None,
) -> float:
    """
    Compute heuristic seed priority score for an incident:
    min(100, 3*alert_count + 6*max_severity + 4*distinct_rules + 5*distinct_ips)
    """
    if isinstance(features_or_alert_count, dict):
        alert_count = features_or_alert_count.get("alert_count", 0)
        max_sev = features_or_alert_count.get("max_severity", 0)
        rules = features_or_alert_count.get("distinct_rules", 0)
        ips = features_or_alert_count.get("distinct_ips", 0)
    else:
        alert_count = features_or_alert_count
        max_sev = max_severity or 0
        rules = distinct_rules or 0
        ips = distinct_ips or 0

    score = alert_count * 3 + max_sev * 6 + rules * 4 + ips * 5
    return float(min(100, round(score, 2)))


def split_into_groups(
    rows: List[Union[Tuple, List]],
    window_minutes: int = 5,
) -> List[List[Union[Tuple, List]]]:
    """
    Pure grouping function.
    Given rows with (alert_id, timestamp, host, severity, source_ip, ...),
    group alerts by host and correlation window (timestamp gap <= window_minutes).
    Assumes rows are sorted by (host, timestamp).
    """
    groups: List[List[Any]] = []
    current_group: List[Any] = []
    current_host = None
    last_timestamp = None
    window_delta = timedelta(minutes=window_minutes)

    for row in rows:
        _alert_id, ts, host = row[0], row[1], row[2]

        if current_host != host:
            if current_group:
                groups.append(current_group)
            current_group = [row]
            current_host = host
            last_timestamp = ts
            continue

        if last_timestamp is not None and (ts - last_timestamp) > window_delta:
            if current_group:
                groups.append(current_group)
            current_group = [row]
        else:
            current_group.append(row)
        last_timestamp = ts

    if current_group:
        groups.append(current_group)

    return groups


def match_mitre(
    descriptions: List[str],
    rules: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Dict[str, Any]]:
    """
    Match a list of alert descriptions against MITRE technique rules.
    Returns matched techniques satisfying the minimum occurrence threshold.
    """
    if rules is None:
        rules = MITRE_RULES

    matched: Dict[str, Dict[str, Any]] = {}
    lowered_descriptions = [d.lower() for d in descriptions if d]

    for rule in rules:
        matching = [d for d in lowered_descriptions if rule["pattern"] in d]
        if len(matching) >= rule["min_occurrences"]:
            tech_id = rule["technique_id"]
            matched[tech_id] = {
                "technique_name": rule["technique_name"],
                "tactic": rule["tactic"],
                "confidence": rule["confidence"],
                "evidence": matching[:3],
                "occurrences": len(matching),
            }

    return matched
