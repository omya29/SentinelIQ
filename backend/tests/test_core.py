import os
import sys
from datetime import datetime, timedelta
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core import (
    MITRE_RULES,
    heuristic_seed_score,
    match_mitre,
    severity_label,
    split_into_groups,
)


def test_severity_labels():
    assert severity_label(None) == "Low"
    assert severity_label(0) == "Low"
    assert severity_label(3) == "Low"
    assert severity_label(6) == "Low"
    assert severity_label(7) == "Medium"
    assert severity_label(11) == "Medium"
    assert severity_label(12) == "High"
    assert severity_label(14) == "High"
    assert severity_label(15) == "Critical"
    assert severity_label(16) == "Critical"


def test_heuristic_seed_score_formula():
    # formula: min(100, 3*alert_count + 6*max_severity + 4*distinct_rules + 5*distinct_ips)
    # Case 1: alert_count=1, max_severity=2, distinct_rules=1, distinct_ips=1
    # 3(1) + 6(2) + 4(1) + 5(1) = 3 + 12 + 4 + 5 = 24
    score1 = heuristic_seed_score(1, 2, 1, 1)
    assert score1 == 24.0

    # Case 2: Dict format input
    features = {
        "alert_count": 2,
        "max_severity": 5,
        "distinct_rules": 2,
        "distinct_ips": 1,
    }
    # 3(2) + 6(5) + 4(2) + 5(1) = 6 + 30 + 8 + 5 = 49
    score2 = heuristic_seed_score(features)
    assert score2 == 49.0

    # Case 3: Cap at 100
    features_large = {
        "alert_count": 50,
        "max_severity": 15,
        "distinct_rules": 10,
        "distinct_ips": 5,
    }
    # 3(50) + 6(15) + 4(10) + 5(5) = 150 + 90 + 40 + 25 = 305 -> 100
    assert heuristic_seed_score(features_large) == 100.0


def test_window_splitting():
    t0 = datetime(2026, 10, 30, 10, 0, 0)
    rows = [
        # Host A: t0, t0+2m (same group), t0+8m (new group >5m)
        (1, t0, "host-a", 3, "10.0.0.1"),
        (2, t0 + timedelta(minutes=2), "host-a", 4, "10.0.0.1"),
        (3, t0 + timedelta(minutes=8), "host-a", 5, "10.0.0.1"),
        # Host B: starts new group immediately because host changes
        (4, t0 + timedelta(minutes=1), "host-b", 7, "10.0.0.2"),
        (5, t0 + timedelta(minutes=3), "host-b", 8, "10.0.0.2"),
    ]

    groups = split_into_groups(rows, window_minutes=5)
    assert len(groups) == 3

    # Group 1: alerts 1 and 2
    assert [r[0] for r in groups[0]] == [1, 2]
    assert groups[0][0][2] == "host-a"

    # Group 2: alert 3
    assert [r[0] for r in groups[1]] == [3]
    assert groups[1][0][2] == "host-a"

    # Group 3: alerts 4 and 5
    assert [r[0] for r in groups[2]] == [4, 5]
    assert groups[2][0][2] == "host-b"


def test_split_into_groups_empty():
    assert split_into_groups([]) == []


def test_mitre_thresholds():
    # sudo T1548.003 needs 1
    # session opened T1078 needs 2
    # authentication failure T1110 needs 3

    # 1. Only 1 sudo occurrence -> matches T1548.003
    matches = match_mitre(["User executed command using sudo"])
    assert "T1548.003" in matches
    assert matches["T1548.003"]["technique_name"] == "Sudo and Sudo Caching"

    # 2. Only 1 session opened -> does NOT meet min_occurrences 2
    matches = match_mitre(["PAM: session opened for user test"])
    assert "T1078" not in matches

    # 2 session opened -> meets threshold
    matches = match_mitre([
        "PAM: session opened for user test",
        "sshd: session opened for user admin",
    ])
    assert "T1078" in matches
    assert matches["T1078"]["technique_name"] == "Valid Accounts"

    # 3. Authentication failure: 2 occurrences -> not matched
    matches = match_mitre([
        "PAM: authentication failure for user root",
        "sshd: authentication failure from 192.168.1.5",
    ])
    assert "T1110" not in matches

    # 3 authentication failure -> meets threshold
    matches = match_mitre([
        "PAM: authentication failure for user root",
        "sshd: authentication failure from 192.168.1.5",
        "vsftpd: authentication failure for user anonymous",
    ])
    assert "T1110" in matches
    assert matches["T1110"]["technique_name"] == "Brute Force"
