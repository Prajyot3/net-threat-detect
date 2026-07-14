"""
log_analyzer.py

Ingests Windows Security Event Log records (simulated here as JSON, but the
parsing layer is written so it's easy to swap in a real source -- e.g. the
`python-evtx` library for raw .evtx files, or `win32evtlog` when running on
a live Windows host with pywin32) and flags:

  1. Failed-logon brute force  -> MITRE T1110.001 (Password Guessing)
  2. Lateral movement           -> MITRE T1021     (Remote Services)
  3. Suspicious process creation -> MITRE T1059    (Command & Scripting Interpreter)
  4. Privilege escalation        -> MITRE T1078    (Valid Accounts)

Relevant Windows Event IDs used:
  4624 - Successful logon
  4625 - Failed logon
  4648 - Logon attempted using explicit credentials (classic lateral-movement signal)
  4672 - Special privileges assigned to new logon
  4688 - New process created

Usage:
    python3 log_analyzer.py --events ../data/sample_windows_events.json
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent))
from mitre_attack_map import get as mitre_get

# ---------------------------------------------------------------------------
# Tunable thresholds / indicators
# ---------------------------------------------------------------------------
FAILED_LOGON_THRESHOLD = 8         # 4625 events for same account within window
FAILED_LOGON_WINDOW_SECONDS = 120

# Process names / command-line patterns commonly abused post-compromise.
SUSPICIOUS_PROCESS_NAMES = {
    "powershell.exe", "cmd.exe", "psexec.exe", "wmic.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
}
SUSPICIOUS_CMDLINE_PATTERNS = [
    r"-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}",   # base64-encoded PowerShell
    r"-nop\b", r"-noni\b", r"-w(indowstyle)?\s+hidden",
    r"downloadstring", r"invoke-expression", r"iex\s*\(",
    r"mimikatz", r"net\.exe\s+user\s+.*\s+/add",
]

ADMIN_ACCOUNT_BASELINE = {"administrator", "svc_backup", "domainadmin"}  # example baseline


def parse_timestamp(ts_str):
    return datetime.strptime(ts_str, "%Y-%m-%dT%H:%M:%SZ")


def load_events(path):
    with open(path) as f:
        return json.load(f)


def detect_failed_logon_bruteforce(events):
    alerts = []
    activity = defaultdict(lambda: {"count": 0, "first": None, "last": None, "hosts": set(), "src_ips": set()})

    for ev in events:
        if ev["event_id"] == 4625:
            account = ev["account"]
            ts = parse_timestamp(ev["timestamp"])
            rec = activity[account]
            if rec["first"] is None:
                rec["first"] = ts
            rec["last"] = ts
            rec["count"] += 1
            rec["hosts"].add(ev["host"])
            rec["src_ips"].add(ev["source_ip"])

    for account, rec in activity.items():
        window = (rec["last"] - rec["first"]).total_seconds()
        if rec["count"] >= FAILED_LOGON_THRESHOLD and window <= FAILED_LOGON_WINDOW_SECONDS:
            alerts.append({
                "rule": "BRUTE_FORCE_LOGON",
                "severity": "Critical",
                "account": account,
                "failed_attempts": rec["count"],
                "source_ips": sorted(rec["src_ips"]),
                "target_hosts": sorted(rec["hosts"]),
                "window_seconds": round(window, 2),
                "burst_end_ts": rec["last"],  # internal use for correlation, stripped before output
                "mitre": mitre_get("BRUTE_FORCE_LOGON"),
                "summary": (
                    f"{rec['count']} failed logon attempts (Event ID 4625) against account "
                    f"'{account}' from {sorted(rec['src_ips'])} within {round(window, 1)}s -- "
                    f"consistent with password-guessing brute force."
                ),
            })

    # Correlate: did a brute-forced account then log in successfully after the
    # failed-attempt burst ended? That's the strongest signal the attack succeeded.
    success_events = [e for e in events if e["event_id"] == 4624]
    for alert in alerts:
        burst_end = alert["burst_end_ts"]
        for se in success_events:
            if se["account"] == alert["account"] and se["source_ip"] in alert["source_ips"]:
                se_ts = parse_timestamp(se["timestamp"])
                if se_ts >= burst_end:
                    alert["successful_logon_after_burst"] = True
                    alert["summary"] += (
                        " A successful logon (4624) for the same account/source followed "
                        "the failed-attempt burst -- the brute force may have succeeded."
                    )
        del alert["burst_end_ts"]
    return alerts


def detect_lateral_movement(events):
    alerts = []
    for ev in events:
        if ev["event_id"] == 4648:
            account = ev["account"]
            target = ev.get("extra", {}).get("target_server", ev.get("host"))
            alerts.append({
                "rule": "LATERAL_MOVEMENT",
                "severity": "High",
                "account": account,
                "source_host": ev["source_ip"],
                "target_host": target,
                "process_used": ev.get("extra", {}).get("process_name", "unknown"),
                "timestamp": ev["timestamp"],
                "mitre": mitre_get("LATERAL_MOVEMENT"),
                "summary": (
                    f"Explicit-credential logon (Event ID 4648) for account '{account}' from "
                    f"{ev['source_ip']} to {target} using {ev.get('extra', {}).get('process_name', 'unknown')} -- "
                    f"typical of an attacker pivoting between hosts after initial compromise."
                ),
            })
        # Network logon (type 3) or RDP logon (type 10) from an unexpected host is
        # also a lateral-movement indicator worth flagging.
        if ev["event_id"] == 4624 and ev.get("extra", {}).get("logon_type") in (3, 10):
            if ev["source_ip"] not in ("10.0.0.15",):  # crude baseline of "known" hosts
                alerts.append({
                    "rule": "LATERAL_MOVEMENT",
                    "severity": "Medium",
                    "account": ev["account"],
                    "source_host": ev["source_ip"],
                    "target_host": ev["host"],
                    "logon_type": ev["extra"]["logon_type"],
                    "timestamp": ev["timestamp"],
                    "mitre": mitre_get("LATERAL_MOVEMENT"),
                    "summary": (
                        f"Network/RDP logon (Event ID 4624, type {ev['extra']['logon_type']}) for "
                        f"'{ev['account']}' from unrecognized host {ev['source_ip']} to {ev['host']}."
                    ),
                })
    return alerts


def detect_suspicious_processes(events):
    alerts = []
    for ev in events:
        if ev["event_id"] != 4688:
            continue
        extra = ev.get("extra", {})
        proc_path = extra.get("new_process_name", "")
        cmdline = extra.get("command_line", "")
        proc_name = proc_path.split("\\")[-1].lower() if proc_path else ""

        matched_patterns = []
        for pattern in SUSPICIOUS_CMDLINE_PATTERNS:
            if re.search(pattern, cmdline, re.IGNORECASE):
                matched_patterns.append(pattern)

        is_suspicious_binary = proc_name in SUSPICIOUS_PROCESS_NAMES

        if matched_patterns or (is_suspicious_binary and len(cmdline) > 60):
            alerts.append({
                "rule": "SUSPICIOUS_PROCESS",
                "severity": "Critical" if matched_patterns else "Medium",
                "account": ev["account"],
                "host": ev["host"],
                "process": proc_path,
                "command_line": cmdline,
                "parent_process": extra.get("parent_process", "unknown"),
                "matched_indicators": matched_patterns,
                "timestamp": ev["timestamp"],
                "mitre": mitre_get("SUSPICIOUS_PROCESS"),
                "summary": (
                    f"Process creation (Event ID 4688) on {ev['host']} by '{ev['account']}': "
                    f"{proc_name} launched with suspicious arguments"
                    + (f" matching pattern(s): {matched_patterns}" if matched_patterns else "")
                    + f". Command line: {cmdline[:120]}{'...' if len(cmdline) > 120 else ''}"
                ),
            })
    return alerts


def detect_privilege_escalation(events):
    alerts = []
    for ev in events:
        if ev["event_id"] == 4672:
            account = ev["account"].lower()
            if account not in ADMIN_ACCOUNT_BASELINE:
                alerts.append({
                    "rule": "PRIVILEGE_ESCALATION",
                    "severity": "High",
                    "account": ev["account"],
                    "host": ev["host"],
                    "privileges": ev.get("extra", {}).get("privileges", "unknown"),
                    "timestamp": ev["timestamp"],
                    "mitre": mitre_get("PRIVILEGE_ESCALATION"),
                    "summary": (
                        f"Special privileges assigned (Event ID 4672) to account '{ev['account']}' "
                        f"on {ev['host']}, which is outside the expected admin baseline "
                        f"({sorted(ADMIN_ACCOUNT_BASELINE)})."
                    ),
                })
    return alerts


def run_analysis(events_path):
    events = load_events(events_path)
    alerts = []
    alerts.extend(detect_failed_logon_bruteforce(events))
    alerts.extend(detect_lateral_movement(events))
    alerts.extend(detect_suspicious_processes(events))
    alerts.extend(detect_privilege_escalation(events))
    return alerts


def main():
    parser = argparse.ArgumentParser(description="Windows Event Log threat analyzer")
    parser.add_argument("--events", required=True, help="Path to JSON file of simulated Windows event records")
    parser.add_argument("--out", default=None, help="Optional path to write alerts as JSON")
    args = parser.parse_args()

    alerts = run_analysis(args.events)

    print(f"\n=== Log Analysis Complete: {len(alerts)} alert(s) ===\n")
    for a in alerts:
        print(f"[{a['severity']}] {a['rule']} ({a['mitre']['technique_id']} - {a['mitre']['technique_name']})")
        print(f"    {a['summary']}\n")

    if args.out:
        with open(args.out, "w") as f:
            json.dump(alerts, f, indent=2)
        print(f"[+] Alerts written to {args.out}")


if __name__ == "__main__":
    main()
