#!/usr/bin/env python3
"""
run_demo.py

One-command demo of the full pipeline:
  1. Generate synthetic pcap + Windows event log sample data
  2. Run the packet analyzer
  3. Run the Windows Event Log analyzer
  4. Generate the combined Markdown, HTML, and PDF incident reports
  5. Run cheap automated output verification checks on the output files

Run from the project root:
    python3 run_demo.py
"""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
DATA = ROOT / "data"
REPORTS = ROOT / "reports"

DATA.mkdir(exist_ok=True)
REPORTS.mkdir(exist_ok=True)


def run(cmd):
    print(f"\n$ {' '.join(cmd)}")
    result = subprocess.run(cmd, cwd=str(SRC))
    if result.returncode != 0:
        print(f"[!] Command failed: {' '.join(cmd)}")
        sys.exit(result.returncode)


def main():
    py = sys.executable

    # 1. Generate sample data
    run([py, "generate_sample_data.py"])

    # 2. Run packet analyzer
    run([py, "packet_analyzer.py",
         "--pcap", str(DATA / "sample_traffic.pcap"),
         "--out", str(DATA / "packet_alerts.json")])

    # 3. Run log analyzer
    run([py, "log_analyzer.py",
         "--events", str(DATA / "sample_windows_events.json"),
         "--out", str(DATA / "log_alerts.json")])

    # 4. Generate reports (Markdown, HTML, PDF) via incident_report.py
    run([py, "incident_report.py",
         "--packet-alerts", str(DATA / "packet_alerts.json"),
         "--log-alerts", str(DATA / "log_alerts.json"),
         "--out", str(REPORTS / "incident_report.md")])

    print("\n[+] Detection and generation finished. Starting automated report verification...")

    # 5. Load latest.json to run automated checks on timestamped output files
    latest_json_path = REPORTS / "latest.json"
    if not latest_json_path.exists():
        print("[!] Error: latest.json pointer file was not created!")
        sys.exit(1)

    with open(latest_json_path) as f:
        pointer = json.load(f)

    pdf_path = REPORTS / pointer["pdf"]
    html_path = REPORTS / pointer["html"]
    md_path = REPORTS / pointer["markdown"]

    # Check 1: File existence
    for path in (pdf_path, html_path, md_path):
        if not path.exists():
            print(f"[!] Error: Generated report file not found: {path}")
            sys.exit(1)

    # Check 2: Assert PDF file size is above 5KB
    pdf_size = pdf_path.stat().st_size
    print(f"[*] PDF size: {pdf_size / 1024:.2f} KB ({pdf_path.name})")
    assert pdf_size > 5000, f"PDF file size is dangerously small ({pdf_size} bytes). Might be empty/corrupt."

    # Check 3: Assert HTML contains expected marker strings
    print(f"[*] Verifying HTML report contents ({html_path.name})...")
    with open(html_path, "r", encoding="utf-8") as f:
        html_content = f.read()

    expected_markers = [
        "MITRE ATT&CK",
        "T1046",        # Port scans
        "T1110",        # Brute-force network
        "T1071.004",    # DNS anomalous queries
        "T1110.001",    # Host failed logons
        "T1021",        # Lateral movement
        "T1059",        # Suspicious processes
        "T1078",        # Privilege escalation
        "Executive Summary",
        "Indicators of Compromise"
    ]

    for marker in expected_markers:
        assert marker in html_content, f"HTML report missing expected validation marker: '{marker}'"

    # Check 4: Assert Markdown contains expected markers too
    print(f"[*] Verifying Markdown report contents ({md_path.name})...")
    with open(md_path, "r", encoding="utf-8") as f:
        md_content = f.read()

    for marker in expected_markers:
        assert marker in md_content, f"Markdown report missing expected validation marker: '{marker}'"

    print("\n[+] Verification successful! All automated checks passed.")
    print(f"    Latest HTML report: {html_path}")
    print(f"    Latest PDF report:  {pdf_path}")
    print(f"    Latest Markdown:    {md_path}")
    print(f"    Latest Pointer:     {latest_json_path}")


if __name__ == "__main__":
    main()
