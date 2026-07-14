"""
test_log_analyzer.py

Pytest unit tests for log_analyzer.py.
Verifies alert triggering and false-positive avoidance for:
  - Failed-logon brute force (correlated with successful login)
  - Lateral movement (explicit credentials / unexpected network logins)
  - Suspicious process creation (encoded PowerShell / dual-use binaries)
  - Privilege escalation (Special privileges for non-baseline accounts)
"""

import sys
from pathlib import Path
import pytest

# Setup paths
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.append(str(ROOT_DIR / "src"))

import log_analyzer


def test_detect_failed_logon_bruteforce_should_alert():
    # 8 failed logons (4625) within 120s
    events = []
    attacker_ip = "198.51.100.40"
    
    # 8 failed attempts
    for i in range(8):
        events.append({
            "record_id": 100 + i,
            "event_id": 4625,
            "description": "An account failed to log on",
            "timestamp": f"2026-07-14T12:00:{10+i:02d}Z",
            "account": "target_user",
            "source_ip": attacker_ip,
            "host": "SRV-TARGET",
            "extra": {"logon_type": 3}
        })

    # One successful logon right after
    events.append({
        "record_id": 108,
        "event_id": 4624,
        "description": "An account was successfully logged on",
        "timestamp": "2026-07-14T12:00:25Z",
        "account": "target_user",
        "source_ip": attacker_ip,
        "host": "SRV-TARGET",
        "extra": {"logon_type": 3}
    })

    alerts = log_analyzer.detect_failed_logon_bruteforce(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "BRUTE_FORCE_LOGON"
    assert alerts[0]["account"] == "target_user"
    assert alerts[0]["failed_attempts"] == 8
    assert alerts[0]["successful_logon_after_burst"] is True
    assert "brute force may have succeeded" in alerts[0]["summary"]


def test_detect_failed_logon_bruteforce_should_not_alert_benign():
    events = []
    attacker_ip = "198.51.100.40"
    
    # Only 4 failed attempts (below threshold of 8)
    for i in range(4):
        events.append({
            "record_id": 100 + i,
            "event_id": 4625,
            "description": "An account failed to log on",
            "timestamp": f"2026-07-14T12:00:{10+i:02d}Z",
            "account": "target_user",
            "source_ip": attacker_ip,
            "host": "SRV-TARGET",
            "extra": {"logon_type": 3}
        })

    alerts = log_analyzer.detect_failed_logon_bruteforce(events)
    assert len(alerts) == 0


def test_detect_lateral_movement_explicit_credentials():
    # Explicit credential logon (Event ID 4648)
    events = [{
        "record_id": 200,
        "event_id": 4648,
        "description": "A logon was attempted using explicit credentials",
        "timestamp": "2026-07-14T12:05:00Z",
        "account": "domain_admin",
        "source_ip": "10.0.0.50",
        "host": "SRV-DC01",
        "extra": {
            "target_server": "SRV-DC01",
            "process_name": "C:\\Windows\\System32\\net.exe"
        }
    }]

    alerts = log_analyzer.detect_lateral_movement(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "LATERAL_MOVEMENT"
    assert alerts[0]["account"] == "domain_admin"
    assert alerts[0]["target_host"] == "SRV-DC01"
    assert alerts[0]["severity"] == "High"


def test_detect_lateral_movement_unrecognized_network_logon():
    # Successful logon (Event ID 4624, Logon Type 3) from unrecognized IP
    # Whitelisted is 10.0.0.15. Unrecognized is 203.0.113.88
    events = [{
        "record_id": 201,
        "event_id": 4624,
        "description": "An account was successfully logged on",
        "timestamp": "2026-07-14T12:06:00Z",
        "account": "normal_user",
        "source_ip": "203.0.113.88",
        "host": "SRV-FILE",
        "extra": {"logon_type": 3}
    }]

    alerts = log_analyzer.detect_lateral_movement(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "LATERAL_MOVEMENT"
    assert alerts[0]["source_host"] == "203.0.113.88"
    assert alerts[0]["severity"] == "Medium"


def test_detect_suspicious_processes():
    # Obfuscated PowerShell launch (Event ID 4688)
    events = [{
        "record_id": 300,
        "event_id": 4688,
        "description": "A new process has been created",
        "timestamp": "2026-07-14T12:10:00Z",
        "account": "hacker",
        "host": "SRV-FILE",
        "extra": {
            "new_process_name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "command_line": "powershell.exe -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
            "parent_process": "cmd.exe"
        }
    }]

    alerts = log_analyzer.detect_suspicious_processes(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "SUSPICIOUS_PROCESS"
    assert alerts[0]["severity"] == "Critical"
    assert len(alerts[0]["matched_indicators"]) > 0


def test_detect_privilege_escalation():
    # Special privilege logon (Event ID 4672) for user outside admin baseline
    # Expected admin baseline: {"administrator", "svc_backup", "domainadmin"}
    # Target user "guest_user" is NOT in the baseline.
    events = [{
        "record_id": 400,
        "event_id": 4672,
        "description": "Special privileges assigned to new logon",
        "timestamp": "2026-07-14T12:15:00Z",
        "account": "guest_user",
        "host": "SRV-TARGET",
        "extra": {"privileges": "SeDebugPrivilege"}
    }]

    alerts = log_analyzer.detect_privilege_escalation(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "PRIVILEGE_ESCALATION"
    assert alerts[0]["account"] == "guest_user"
    assert alerts[0]["severity"] == "High"
