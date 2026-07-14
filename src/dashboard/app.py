"""
app.py

FastAPI dashboard server for the Network Threat Detection & Log Analysis Tool.
Exposes REST endpoints for findings, history, and triggers re-run of the detection pipeline.
Serves a lightweight, polished SPA frontend at the root.
"""

import asyncio
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any

from fastapi import FastAPI, HTTPException, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

# Setup import paths
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.append(str(ROOT_DIR / "src"))

import packet_analyzer
import log_analyzer
import incident_report
from generate_sample_data import build_pcap, build_windows_events

app = FastAPI(
    title="Network Threat Detection & Log Analysis Dashboard",
    description="Local dashboard for visualizing security detection rules and MITRE ATT&CK mappings",
    version="1.0.0"
)

# Directories
DATA_DIR = ROOT_DIR / "data"
REPORTS_DIR = ROOT_DIR / "reports"

DATA_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

# Mount reports directory as static so reports can be downloaded directly
app.mount("/reports", StaticFiles(directory=str(REPORTS_DIR)), name="reports")

# In-memory async lock for the re-run endpoint to prevent overlapping executions
rerun_lock = asyncio.Lock()


async def run_analysis_pipeline():
    """Runs the synthetic data generation and detection engines, then updates report files."""
    # 1. Generate synthetic data
    build_pcap()
    build_windows_events()

    # 2. Run analyzers
    pcap_path = DATA_DIR / "sample_traffic.pcap"
    events_path = DATA_DIR / "sample_windows_events.json"

    packet_alerts = packet_analyzer.run_analysis(pcap_path=str(pcap_path))
    log_alerts = log_analyzer.run_analysis(events_path=str(events_path))

    # 3. Write raw alert JSON outputs
    with open(DATA_DIR / "packet_alerts.json", "w") as f:
        json.dump(packet_alerts, f, indent=2)
    with open(DATA_DIR / "log_alerts.json", "w") as f:
        json.dump(log_alerts, f, indent=2)

    # 4. Generate base report
    report_md = incident_report.render_report(packet_alerts, log_alerts)
    with open(REPORTS_DIR / "incident_report.md", "w") as f:
        f.write(report_md)

    # 5. Generate versioned files
    now_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    md_filename = f"incident_report_{now_str}.md"
    html_filename = f"incident_report_{now_str}.html"
    pdf_filename = f"incident_report_{now_str}.pdf"

    with open(REPORTS_DIR / md_filename, "w") as f:
        f.write(report_md)

    report_html = incident_report.render_html_report(packet_alerts, log_alerts)
    with open(REPORTS_DIR / html_filename, "w") as f:
        f.write(report_html)

    incident_report.render_pdf_report(packet_alerts, log_alerts, str(REPORTS_DIR / pdf_filename))

    # 6. Update latest.json pointer
    latest_data = {
        "timestamp": timestamp_utc,
        "markdown": md_filename,
        "html": html_filename,
        "pdf": pdf_filename
    }
    with open(REPORTS_DIR / "latest.json", "w") as f:
        json.dump(latest_data, f, indent=2)

    return latest_data


@app.on_event("startup")
async def startup_event():
    """Initializes sample data and alerts if not already present."""
    if not (DATA_DIR / "packet_alerts.json").exists() or not (DATA_DIR / "log_alerts.json").exists() or not (REPORTS_DIR / "latest.json").exists():
        print("[*] Initial alerts data or report missing. Seeding sample database...")
        await run_analysis_pipeline()


@app.get("/", response_class=HTMLResponse)
async def get_dashboard():
    """Serves the dashboard UI SPA."""
    template_path = Path(__file__).resolve().parent / "templates" / "index.html"
    if not template_path.exists():
        return HTMLResponse("<h2>Error: Dashboard frontend index.html template not found.</h2>", status_code=404)
    with open(template_path, encoding="utf-8") as f:
        return f.read()


@app.get("/api/alerts")
def get_alerts():
    """Aggregates all findings from the packet and log analyzer outputs."""
    p_path = DATA_DIR / "packet_alerts.json"
    l_path = DATA_DIR / "log_alerts.json"

    packet_alerts = []
    log_alerts = []

    if p_path.exists():
        with open(p_path) as f:
            packet_alerts = json.load(f)
    if l_path.exists():
        with open(l_path) as f:
            log_alerts = json.load(f)

    # Label source type
    for a in packet_alerts:
        a["source_type"] = "Network"
        if "timestamp" not in a and "window_seconds" in a:
            a["timestamp"] = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ") # Fallback placeholder for GUI timeline
    for a in log_alerts:
        a["source_type"] = "Host Log"

    all_alerts = packet_alerts + log_alerts
    # Sort by severity rank, then timestamp
    severity_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    all_alerts.sort(key=lambda x: (severity_rank.get(x.get("severity", "Low"), 4), x.get("timestamp", "")))

    return all_alerts


@app.get("/api/reports")
def get_reports() -> List[Dict[str, str]]:
    """Lists historical reports based on timestamped report files."""
    if not REPORTS_DIR.exists():
        return []

    # Find all incident_report_YYYYMMDD_HHMMSS.md files
    md_files = list(REPORTS_DIR.glob("incident_report_*.md"))
    reports_list = []

    # Pattern to match timestamp
    pattern = re.compile(r"incident_report_(\d{8})_(\d{6})\.md")

    for f in md_files:
        match = pattern.match(f.name)
        if not match:
            continue
        date_str = match.group(1)
        time_str = match.group(2)
        
        # Parse friendly timestamp
        try:
            dt = datetime.strptime(f"{date_str}_{time_str}", "%Y%m%d_%H%M%S")
            friendly_time = dt.strftime("%Y-%m-%d %H:%M:%S Local")
        except Exception:
            friendly_time = f"{date_str[:4]}-{date_str[4:6]}-{date_str[6:]} {time_str[:2]}:{time_str[2:4]}"

        base_name = f.name[:-3]  # remove '.md'
        reports_list.append({
            "timestamp": friendly_time,
            "key": f"{date_str}_{time_str}",
            "markdown": f.name,
            "html": f"{base_name}.html",
            "pdf": f"{base_name}.pdf"
        })

    # Sort reports descending (newest first)
    reports_list.sort(key=lambda x: x["key"], reverse=True)
    return reports_list


@app.get("/api/reports/latest")
def get_latest_pointer():
    """Gets the filename mapping of the latest generated reports."""
    pointer_path = REPORTS_DIR / "latest.json"
    if not pointer_path.exists():
        raise HTTPException(status_code=404, detail="No reports generated yet.")
    with open(pointer_path) as f:
        return json.load(f)


@app.post("/api/re-run")
async def trigger_rerun():
    """Triggers end-to-end data regeneration and analysis. Gated by lock."""
    if rerun_lock.locked():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An analysis run is already in progress. Please wait."
        )

    async with rerun_lock:
        try:
            latest_report_info = await run_analysis_pipeline()
            return {"status": "Success", "message": "Analysis run completed successfully.", "latest": latest_report_info}
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Pipeline execution failed: {str(e)}"
            )


if __name__ == "__main__":
    import uvicorn
    # Bind to localhost for safe local portfolio testing
    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=True)
