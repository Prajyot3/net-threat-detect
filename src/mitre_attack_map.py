"""
mitre_attack_map.py

Central lookup table mapping internal detection rule names to MITRE ATT&CK
techniques. Keeping this in one module means the packet analyzer, the log
analyzer, and the report generator all cite the same technique IDs/names
instead of hard-coding strings in three places.

Reference: https://attack.mitre.org/
"""

MITRE_MAP = {
    # --- Network-based detections (packet_analyzer.py) ---
    "PORT_SCAN": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": (
            "Adversary is enumerating open ports/services on a host or "
            "range of hosts, typically a precursor to exploitation."
        ),
    },
    "BRUTE_FORCE_NETWORK": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "description": (
            "Repeated authentication attempts observed at the network layer "
            "against a service (SSH, RDP, FTP, Telnet, etc.)."
        ),
    },
    "DNS_ANOMALY": {
        "technique_id": "T1071.004",
        "technique_name": "Application Layer Protocol: DNS",
        "tactic": "Command and Control",
        "description": (
            "Unusual DNS query volume, entropy, or record types consistent "
            "with DNS tunneling / C2 over DNS or domain generation algorithms."
        ),
    },
    # --- Host log-based detections (log_analyzer.py) ---
    "BRUTE_FORCE_LOGON": {
        "technique_id": "T1110.001",
        "technique_name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "description": (
            "Multiple Windows Event ID 4625 (failed logon) events against the "
            "same account or host in a short time window."
        ),
    },
    "LATERAL_MOVEMENT": {
        "technique_id": "T1021",
        "technique_name": "Remote Services",
        "tactic": "Lateral Movement",
        "description": (
            "Explicit credential logons (4648) or network logons (4624, "
            "Logon Type 3/10) from a host/account pair not seen in the "
            "established baseline, suggesting pivoting between hosts."
        ),
    },
    "SUSPICIOUS_PROCESS": {
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": (
            "Event ID 4688 (process creation) shows a scripting interpreter "
            "or admin tool launched with suspicious/obfuscated arguments."
        ),
    },
    "PRIVILEGE_ESCALATION": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Privilege Escalation",
        "description": (
            "Event ID 4672 (special privileges assigned to new logon) tied "
            "to an account outside the expected admin baseline."
        ),
    },
}


def get(rule_name: str) -> dict:
    """Return the MITRE mapping dict for an internal rule name."""
    return MITRE_MAP.get(rule_name, {
        "technique_id": "UNMAPPED",
        "technique_name": "Unmapped",
        "tactic": "Unknown",
        "description": "No MITRE ATT&CK mapping defined for this rule.",
    })
