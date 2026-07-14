# Defensive SOC Analyst Portfolio: Network Threat Detection & Log Analysis Tool

This repository contains a defensive security and SOC analyst tool that combines network packet capture (PCAP) analysis with Windows Security Event Log parsing. It detects common adversary techniques, correlates network and host logs to identify successful intrusion indicators, maps detections directly to the **MITRE ATT&CK®** framework, generates professional HTML/PDF/Markdown incident reports, and provides an interactive local web dashboard.

> [!WARNING]
> **Security & Scope Note:** This tool and its dashboard are intended for local demo and portfolio use only. The dashboard has **no authentication mechanisms** and has **not been hardened** for exposure on a public network. If FastAPI binds to `0.0.0.0` (such as in the Docker configuration), it is to allow container communication, but you must not expose this port directly to public interfaces.

---

## 🛠️ Architecture Overview

The following diagram illustrates how raw network traffic and Windows events flow through the detection pipeline, correlate alerts, export documents, and load into the FastAPI monitoring interface.

```mermaid
flowchart TD
    subgraph "1. Input Sources"
        PCAP[Raw PCAP / Sniffed Packets]
        EVT[Simulated Windows Events JSON]
    end

    subgraph "2. Analysis & Detection Engines"
        PA[packet_analyzer.py]
        LA[log_analyzer.py]
        MAP[(mitre_attack_map.py)]
    end

    subgraph "3. Correlation & Reporting"
        IR[incident_report.py]
        MD[incident_report.md]
        HTML[incident_report.html]
        PDF[incident_report.pdf]
        PTR[latest.json Pointer]
    end

    subgraph "4. SOC Analyst Interface"
        DB[FastAPI app.py]
        UI[index.html SPA Client]
    end

    PCAP -->|Scapy Parsing| PA
    EVT -->|JSON Ingestion| LA
    MAP -->|Technique Definition| PA
    MAP -->|Technique Definition| LA
    
    PA -->|packet_alerts.json| IR
    LA -->|log_alerts.json| IR
    
    IR -->|Compile findings| MD
    IR -->|Compile findings| HTML
    IR -->|Compile findings| PDF
    IR -->|Update pointer| PTR
    
    PTR -.->|Load paths| DB
    HTML -.->|Display / Download| DB
    PDF -.->|Download| DB
    DB -->|API endpoints| UI
    UI -->|Trigger Re-run / Lock| DB
    DB -.->|Trigger execution| PA
    DB -.->|Trigger execution| LA
```

---

## 📊 Heuristics & MITRE ATT&CK Mapping

The tool employs threshold-based heuristics to identify suspicious activity. Every detector maps back to a single source of truth (`src/mitre_attack_map.py`):

| Detection Category | Heuristic Threshold / Signal | Event Source | MITRE ATT&CK Mapping |
| :--- | :--- | :--- | :--- |
| **Port Scan** | $\ge$ 10 distinct destination ports scanned from one source IP within 30 seconds. | Network (TCP SYN) | **T1046** - Network Service Discovery |
| **Service Brute Force** | $\ge$ 10 TCP SYN connection attempts to SSH (22), Telnet (23), FTP (21), RDP (3389), MySQL (3306), or VNC (5900) within 60 seconds from one source IP. | Network (TCP SYN) | **T1110** - Brute Force |
| **DNS Tunneling / DGA** | (a) $\ge$ 15 queries in 30 seconds from one IP, OR (b) Subdomain label length $\ge$ 20 characters with Shannon entropy $\ge$ 3.5 bits/char. | Network (DNS TXT/A) | **T1071.004** - Application Layer Protocol: DNS |
| **Logon Brute Force** | $\ge$ 8 failed logons (Event ID 4625) within 120 seconds for the same account. **Correlated:** Alert raised to Critical if a successful logon (4624) from the same source IP occurs after the burst. | Host (Security Logs) | **T1110.001** - Brute Force: Password Guessing |
| **Lateral Movement** | (a) Explicit credential logons (4648) using `net.exe` or administrative processes, OR (b) Network (Logon Type 3) or RDP (Logon Type 10) logons from unrecognized source IPs outside baseline. | Host (Security Logs) | **T1021** - Remote Services |
| **Suspicious Process** | Event ID 4688 creation of command scripting interpreters (`powershell.exe`, `cmd.exe`) containing obfuscation patterns (`-enc`, `-nop`, `hidden`), download string payloads, or admin commands (`net user /add`). | Host (Security Logs) | **T1059** - Command and Scripting Interpreter |
| **Privilege Escalation** | Event ID 4672 (special privileges assigned to new logon) for a user account outside the administrative baseline (`administrator`, `svc_backup`, `domainadmin`). | Host (Security Logs) | **T1078** - Valid Accounts |

---

## 🚀 Setup Instructions

### Local Development (Python 3.11+)

1. **Clone the repository and enter the directory**:
   ```bash
   cd net-threat-detect
   ```

2. **Create a virtual environment and activate it**:
   ```bash
   python -m venv venv
   # On Windows:
   .\venv\Scripts\activate
   # On macOS/Linux:
   source venv/bin/activate
   ```

3. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

4. **Verify installation by running unit tests**:
   ```bash
   python -m pytest tests/
   ```

---

## 💻 Ingesting Real-World Data

You can point the analyzers at real logs and traffic instead of the seeded synthetic samples:

### 1. Capturing Real Network Traffic (PCAPs)
You can sniff traffic directly on a network interface using the `packet_analyzer.py` tool (requires administrator/root privileges):
```bash
# Sniff interface 'eth0' for 120 seconds and output alerts
python src/packet_analyzer.py --live eth0 --duration 120 --out data/packet_alerts.json
```
Alternatively, read any standard PCAP or PCAPNG capture file generated by Wireshark, tcpdump, or a firewall appliance:
```bash
python src/packet_analyzer.py --pcap path/to/my_capture.pcap --out data/packet_alerts.json
```

### 2. Extracting Real Windows Security Event Logs
To analyze real host logs, export specific event IDs from a Windows Security Log. Open an administrative PowerShell prompt on your Windows endpoint or domain controller and execute the following query:
```powershell
# Query logons, privilege assignments, and process creations, then convert to JSON
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624,4625,4648,4672,4688} -MaxEvents 20000 | 
    Select-Object TimeCreated, Id, 
    @{N='Account';E={$_.Properties[1].Value}}, 
    @{N='SourceAddress';E={$_.Properties[18].Value}}, 
    MachineName, Message | 
    ConvertTo-Json -Depth 3 | Out-File -FilePath c:\exported_events.json -Encoding utf8
```
Move the generated `exported_events.json` file to the `data/` folder and run the analyzer:
```bash
python src/log_analyzer.py --events data/exported_events.json --out data/log_alerts.json
```

---

## 🏃 Running the Demo Pipeline

To run the entire pipeline end-to-end (generate synthetic samples, execute detections, create all 3 report versions, and run automated verification assertions) in a single command, execute the following script from the root:

```bash
python run_demo.py
```

This generates:
- `data/sample_traffic.pcap` & `data/sample_windows_events.json`
- `data/packet_alerts.json` & `data/log_alerts.json`
- `reports/latest.json` (pointing to the filenames of the latest report set)
- `reports/incident_report_YYYYMMDD_HHMMSS.md`, `.html`, and `.pdf` (with full metrics, page numbers, color-coded tables, and remediation plans)

---

## 🐳 Docker Deployment

The interactive dashboard can be spun up in Docker using the provided configuration. The Docker image automatically executes `pytest` during the build step, ensuring that the container will not deploy if any detection heuristic or verification check fails.

1. **Start the container**:
   ```bash
   docker compose up --build
   ```

2. **Access the dashboard**:
   Open your browser and navigate to `http://localhost:8000`.

3. **Dashboard Capabilities**:
   - **Metrics & Graphs:** Doughnut chart showing severity splits and grouped bar chart mapping event timelines.
   - **Detailed Table:** Filter alerts by severity and source type, search by terms, and click the `+` expander to view raw JSON indicators (e.g. command lines, source IPs, port sequences).
   - **History Archive:** Lists all previously generated report versions with direct download links.
   - **Pipeline Trigger:** Click the **Run Threat Analysis** button to run the detection engines on the fly. The dashboard implements a **synchronized backend lock** to block overlapping executions and updates metrics in real-time.

---

## ⚠️ Limitations & Defensive Scope

- **Heuristics vs. Machine Learning:** Detections are purely heuristic and rule-based. They are optimized for high-fidelity indicators and signature analysis but will not catch novel/evasive behaviors that deviate from static thresholds without triggering alerts.
- **Static Baselines:** The baselines (e.g. `ADMIN_ACCOUNT_BASELINE` in `log_analyzer.py` and local IPs in the SSH parser) are hardcoded placeholders. In a production SOC environment, these should be loaded dynamically from an Asset Management database, Active Directory, or an event broker.
- **Synthetic Data Disclaimer:** The synthetic pcap and JSON events are generated to safely simulate malicious behavior using documentation-range IP addresses (RFC 5737 Test-Net ranges: `203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`). These do not contain exploit payloads or real network malicious packets.
- **Scapy Windows Driver:** When running Scapy on Windows host systems, warnings regarding "winpcap/npcap is not installed" are normal when sniffing is not available at Layer 2. The script automatically falls back to Layer 3 sockets, which is fully sufficient for parsing offline capture files.
