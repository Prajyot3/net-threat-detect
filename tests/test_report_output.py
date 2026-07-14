"""
test_report_output.py

Pytest unit tests verifying report generation output validity.
Asserts that generated reports exist, have correct size (PDF > 5KB),
and contain key indicators / marker strings.
"""

import asyncio
import json
import sys
from pathlib import Path
import pytest

# Setup paths
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.append(str(ROOT_DIR / "src"))
sys.path.append(str(ROOT_DIR / "src" / "dashboard"))

from app import run_analysis_pipeline

REPORTS_DIR = ROOT_DIR / "reports"


def test_report_pipeline_and_output_verification():
    """Triggers the full threat analysis pipeline and runs validation assertions on report files."""
    # 1. Execute end-to-end analysis & generation via asyncio.run
    latest_pointer = asyncio.run(run_analysis_pipeline())

    assert latest_pointer is not None
    assert "pdf" in latest_pointer
    assert "html" in latest_pointer
    assert "markdown" in latest_pointer

    pdf_path = REPORTS_DIR / latest_pointer["pdf"]
    html_path = REPORTS_DIR / latest_pointer["html"]
    md_path = REPORTS_DIR / latest_pointer["markdown"]

    # 2. Assert files exist
    assert pdf_path.exists(), f"PDF report {pdf_path.name} was not created!"
    assert html_path.exists(), f"HTML report {html_path.name} was not created!"
    assert md_path.exists(), f"Markdown report {md_path.name} was not created!"

    # 3. Assert PDF file size is above a minimal sane threshold (5KB)
    pdf_size = pdf_path.stat().st_size
    assert pdf_size > 5000, f"PDF report file size is too small ({pdf_size} bytes). Sane limit > 5000 bytes."

    # 4. Assert HTML contains expected threat signatures/markers (MITRE techniques, tactics)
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
        assert marker in html_content, f"HTML report missing key validation marker: '{marker}'"

    # 5. Assert Markdown contains same validation markers
    with open(md_path, "r", encoding="utf-8") as f:
        md_content = f.read()

    for marker in expected_markers:
        assert marker in md_content, f"Markdown report missing key validation marker: '{marker}'"

    print("\n[+] Verification unit tests successfully completed.")
