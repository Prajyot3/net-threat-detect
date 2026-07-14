"""
incident_report.py

Combines the alerts produced by packet_analyzer.py and log_analyzer.py into
a single incident report (Markdown, HTML, and PDF), formatted the way a SOC
analyst / threat hunter would hand it off: executive summary, chronological
findings, IOC table, MITRE ATT&CK mapping, and remediation recommendations.

Usage:
    python3 incident_report.py \
        --packet-alerts ../data/packet_alerts.json \
        --log-alerts ../data/log_alerts.json \
        --out ../reports/incident_report.md
"""

import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

# ReportLab imports for polished PDF generation
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.pdfgen import canvas

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

REMEDIATION_MAP = {
    "PORT_SCAN": [
        "Confirm whether the source IP is authorized (internal vuln scanner) or external/unknown.",
        "If external, block the source IP at the perimeter firewall and check for a follow-on connection to any of the probed ports.",
        "Review firewall/IDS rules to ensure alerting on sequential multi-port SYN probes from a single source.",
    ],
    "BRUTE_FORCE_NETWORK": [
        "Block or rate-limit the source IP at the firewall/WAF immediately.",
        "Rotate credentials for any account targeted on the affected service.",
        "Enforce account lockout policies and MFA on the targeted service (SSH/RDP/etc.).",
        "Restrict the service to a VPN or bastion host rather than exposing it directly to the internet.",
    ],
    "DNS_ANOMALY": [
        "Isolate the host generating anomalous DNS queries pending investigation for DGA malware or a tunneling implant.",
        "Sinkhole or block the destination domain(s) at the DNS resolver/firewall.",
        "Deploy DNS logging/analytics (e.g. query length, entropy, NXDOMAIN rate) if not already in place.",
    ],
    "BRUTE_FORCE_LOGON": [
        "Reset the password for the targeted account immediately, especially if a successful logon followed the failed-attempt burst.",
        "Enable account lockout thresholds and MFA for the affected account.",
        "Block the source IP and review VPN/firewall logs for related activity.",
    ],
    "LATERAL_MOVEMENT": [
        "Validate whether the explicit-credential logon / cross-host activity was authorized administrative work.",
        "If unauthorized, isolate both the source and target hosts from the network pending forensic imaging.",
        "Review use of admin shares, PsExec, WMI, and similar remote-execution tooling; restrict to jump hosts where possible.",
    ],
    "SUSPICIOUS_PROCESS": [
        "Isolate the affected host from the network.",
        "Capture memory and disk image before remediation if this is confirmed malicious.",
        "Decode and analyze any encoded command lines (e.g. base64 PowerShell) to determine payload and C2 destination.",
        "Apply application allow-listing / constrained language mode for PowerShell to limit future abuse.",
    ],
    "PRIVILEGE_ESCALATION": [
        "Verify whether the account should hold elevated privileges; if not, revoke immediately.",
        "Audit group membership changes and review for unauthorized additions to privileged groups.",
    ],
}


def load_alerts(path):
    if not path or not Path(path).exists():
        return []
    with open(path) as f:
        return json.load(f)


def severity_rank(alert):
    return SEVERITY_ORDER.get(alert.get("severity", "Low"), 4)


def collect_iocs(alerts):
    """Pull out attacker-associated IPs/accounts/hosts across all alerts for a
    single IOC table."""
    ips = Counter()
    accounts = Counter()

    for a in alerts:
        for key in ("src_ip", "source_ips", "source_host"):
            val = a.get(key)
            if isinstance(val, list):
                for v in val:
                    ips[v] += 1
            elif isinstance(val, str):
                ips[val] += 1
        if "account" in a:
            accounts[a["account"]] += 1

    return ips, accounts


# --- Markdown Report Generator ---
def render_report(packet_alerts, log_alerts, report_title="Network Threat Detection & Incident Report"):
    all_alerts = packet_alerts + log_alerts
    all_alerts.sort(key=severity_rank)

    ips, accounts = collect_iocs(all_alerts)
    severity_counts = Counter(a.get("severity", "Unknown") for a in all_alerts)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines = []
    lines.append(f"# {report_title}\n")
    lines.append(f"**Generated:** {generated_at}  ")
    lines.append(f"**Total findings:** {len(all_alerts)}  ")
    lines.append(
        f"**Severity breakdown:** "
        + ", ".join(f"{sev}: {count}" for sev, count in sorted(severity_counts.items(), key=lambda x: SEVERITY_ORDER.get(x[0], 4)))
        + "\n"
    )

    # --- Executive Summary ---
    lines.append("## 1. Executive Summary\n")
    if not all_alerts:
        lines.append("No suspicious activity was identified in the analyzed traffic and log data.\n")
    else:
        top_rules = Counter(a["rule"] for a in all_alerts)
        rule_desc = ", ".join(f"{rule.replace('_', ' ').title()} ({count})" for rule, count in top_rules.most_common())
        lines.append(
            f"Analysis of the captured network traffic and simulated Windows Security "
            f"Event Log data identified **{len(all_alerts)} finding(s)** across the following "
            f"categories: {rule_desc}. "
        )
        crit = severity_counts.get("Critical", 0)
        if crit:
            lines.append(
                f"\n\n**{crit} finding(s) are rated Critical** and indicate likely successful "
                f"or in-progress compromise (credential brute forcing with evidence of a "
                f"subsequent successful logon, and/or execution of an obfuscated PowerShell "
                f"command). Immediate containment actions are recommended -- see Section 5.\n"
            )
        else:
            lines.append("\n")

    # --- Findings detail, most severe first ---
    lines.append("## 2. Detailed Findings\n")
    for i, a in enumerate(all_alerts, 1):
        mitre = a.get("mitre", {})
        lines.append(f"### 2.{i} [{a.get('severity', 'Unknown')}] {a['rule'].replace('_', ' ').title()}")
        lines.append(f"- **MITRE ATT&CK:** {mitre.get('technique_id', 'N/A')} -- "
                      f"{mitre.get('technique_name', 'N/A')} (Tactic: {mitre.get('tactic', 'N/A')})")
        lines.append(f"- **Details:** {a.get('summary', 'No summary available.')}")

        # surface a few key structured fields per source type without dumping the whole dict
        detail_fields = []
        for key in ("src_ip", "dst_ip", "dst_port", "service", "account", "source_ips",
                    "target_hosts", "host", "process", "command_line", "timestamp"):
            if key in a and key not in ("summary", "rule", "severity", "mitre"):
                detail_fields.append(f"`{key}`: {a[key]}")
        if detail_fields:
            lines.append(f"- **Indicators:** {'; '.join(detail_fields)}")
        lines.append("")

    # --- IOC Table ---
    lines.append("## 3. Indicators of Compromise (IOCs)\n")
    if ips:
        lines.append("| IP Address | Times Referenced Across Findings |")
        lines.append("|---|---|")
        for ip, count in ips.most_common():
            lines.append(f"| {ip} | {count} |")
        lines.append("")
    if accounts:
        lines.append("| Account | Times Referenced Across Findings |")
        lines.append("|---|---|")
        for acct, count in accounts.most_common():
            lines.append(f"| {acct} | {count} |")
        lines.append("")
    if not ips and not accounts:
        lines.append("No IOCs extracted (no findings).\n")

    # --- MITRE ATT&CK Mapping Summary ---
    lines.append("## 4. MITRE ATT&CK Technique Mapping\n")
    lines.append("| Technique ID | Technique Name | Tactic | Findings |")
    lines.append("|---|---|---|---|")
    seen_techniques = {}
    for a in all_alerts:
        m = a.get("mitre", {})
        tid = m.get("technique_id", "N/A")
        seen_techniques.setdefault(tid, {"name": m.get("technique_name"), "tactic": m.get("tactic"), "count": 0})
        seen_techniques[tid]["count"] += 1
    for tid, info in seen_techniques.items():
        lines.append(f"| {tid} | {info['name']} | {info['tactic']} | {info['count']} |")
    lines.append("")

    # --- Recommendations ---
    lines.append("## 5. Recommended Remediation Steps\n")
    rules_present = list(dict.fromkeys(a["rule"] for a in all_alerts))  # preserve order, de-dup
    if not rules_present:
        lines.append("No action required.\n")
    for rule in rules_present:
        lines.append(f"**{rule.replace('_', ' ').title()}:**")
        for step in REMEDIATION_MAP.get(rule, ["Review manually; no predefined playbook for this rule."]):
            lines.append(f"- {step}")
        lines.append("")

    lines.append("## 6. Methodology / Tooling\n")
    lines.append(
        "- Network traffic analyzed with a custom Python/Scapy packet analyzer "
        "(port scan, brute-force, and DNS-anomaly heuristics).\n"
        "- Host activity analyzed from Windows Security Event Log records "
        "(Event IDs 4624, 4625, 4648, 4672, 4688).\n"
        "- Findings mapped to MITRE ATT&CK for standardized reporting.\n"
        "- Thresholds and detection logic are defined in `packet_analyzer.py` and "
        "`log_analyzer.py` and should be tuned to the target environment's baseline "
        "before production use.\n"
    )

    return "\n".join(lines)


# --- HTML Report Generator ---
def render_html_report(packet_alerts, log_alerts, report_title="Network Threat Detection & Incident Report"):
    all_alerts = packet_alerts + log_alerts
    all_alerts.sort(key=severity_rank)

    ips, accounts = collect_iocs(all_alerts)
    severity_counts = Counter(a.get("severity", "Unknown") for a in all_alerts)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # Render severity metrics cards
    metrics_html = ""
    for sev in ["Critical", "High", "Medium", "Low"]:
        count = severity_counts.get(sev, 0)
        metrics_html += f"""
        <div class="metric-card card-border-{sev.lower()}">
            <div class="metric-value text-{sev.lower()}">{count}</div>
            <div class="metric-label">{sev} Severity</div>
        </div>
        """

    # Render detailed findings cards
    findings_html = ""
    if not all_alerts:
        findings_html = "<p>No suspicious activity was identified in the analyzed data.</p>"
    else:
        for i, a in enumerate(all_alerts, 1):
            mitre = a.get("mitre", {})
            sev = a.get("severity", "Unknown").lower()

            detail_fields = []
            for key in ("src_ip", "dst_ip", "dst_port", "service", "account", "source_ips",
                        "target_hosts", "host", "process", "command_line", "timestamp"):
                if key in a and key not in ("summary", "rule", "severity", "mitre"):
                    detail_fields.append(f"<span class='indicator-badge'><strong>{key}</strong>: {a[key]}</span>")
            indicators_str = " ".join(detail_fields) if detail_fields else "None"

            findings_html += f"""
            <div class="finding-card card-border-{sev}">
                <div class="finding-header">
                    <span class="finding-title">2.{i} {a['rule'].replace('_', ' ').title()}</span>
                    <span class="severity-badge badge-{sev}">{a.get('severity', 'Unknown')}</span>
                </div>
                <div class="finding-body">
                    <p><strong>MITRE ATT&CK:</strong> <a href="https://attack.mitre.org/techniques/{mitre.get('technique_id', '')}" target="_blank">{mitre.get('technique_id', 'N/A')}</a> &mdash; {mitre.get('technique_name', 'N/A')} (Tactic: {mitre.get('tactic', 'N/A')})</p>
                    <p><strong>Details:</strong> {a.get('summary', 'No summary available.')}</p>
                    <div class="indicators-section">
                        <strong>Indicators:</strong> {indicators_str}
                    </div>
                </div>
            </div>
            """

    # Render IOC table
    ioc_html = ""
    if ips:
        ioc_html += """
        <h3>IP Addresses</h3>
        <table class="data-table">
            <thead>
                <tr>
                    <th>IP Address</th>
                    <th>Times Referenced Across Findings</th>
                </tr>
            </thead>
            <tbody>
        """
        for ip, count in ips.most_common():
            ioc_html += f"<tr><td><code>{ip}</code></td><td>{count}</td></tr>"
        ioc_html += "</tbody></table><br>"

    if accounts:
        ioc_html += """
        <h3>User Accounts</h3>
        <table class="data-table">
            <thead>
                <tr>
                    <th>Account</th>
                    <th>Times Referenced Across Findings</th>
                </tr>
            </thead>
            <tbody>
        """
        for acct, count in accounts.most_common():
            ioc_html += f"<tr><td><code>{acct}</code></td><td>{count}</td></tr>"
        ioc_html += "</tbody></table>"

    if not ips and not accounts:
        ioc_html = "<p>No IOCs extracted (no findings).</p>"

    # Render MITRE mapping table
    mitre_html = """
    <table class="data-table">
        <thead>
            <tr>
                <th>Technique ID</th>
                <th>Technique Name</th>
                <th>Tactic</th>
                <th>Findings Count</th>
            </tr>
        </thead>
        <tbody>
    """
    seen_techniques = {}
    for a in all_alerts:
        m = a.get("mitre", {})
        tid = m.get("technique_id", "N/A")
        seen_techniques.setdefault(tid, {"name": m.get("technique_name"), "tactic": m.get("tactic"), "count": 0})
        seen_techniques[tid]["count"] += 1

    for tid, info in seen_techniques.items():
        mitre_html += f"""
        <tr>
            <td><a href="https://attack.mitre.org/techniques/{tid}" target="_blank"><code>{tid}</code></a></td>
            <td>{info['name']}</td>
            <td>{info['tactic']}</td>
            <td>{info['count']}</td>
        </tr>
        """
    mitre_html += "</tbody></table>"

    # Render Recommendations
    rec_html = ""
    rules_present = list(dict.fromkeys(a["rule"] for a in all_alerts))
    if not rules_present:
        rec_html = "<p>No action required.</p>"
    else:
        for rule in rules_present:
            rec_html += f"<h4>{rule.replace('_', ' ').title()}</h4><ul>"
            for step in REMEDIATION_MAP.get(rule, ["Review manually; no predefined playbook for this rule."]):
                rec_html += f"<li>{step}</li>"
            rec_html += "</ul>"

    # Combine everything into the HTML template
    html_template = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{report_title}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <style>
        :root {{
            --bg-color: #0f172a;
            --text-color: #e2e8f0;
            --card-bg: #1e293b;
            --border-color: #334155;
            --accent-primary: #3b82f6;
            --accent-success: #10b981;
            --severity-critical: #ef4444;
            --severity-high: #f97316;
            --severity-medium: #eab308;
            --severity-low: #3b82f6;
            --muted-text: #94a3b8;
        }}
        body {{
            font-family: 'Inter', sans-serif;
            background-color: var(--bg-color);
            color: var(--text-color);
            margin: 0;
            padding: 40px 20px;
            line-height: 1.6;
        }}
        .container {{
            max-width: 1000px;
            margin: 0 auto;
        }}
        header {{
            border-bottom: 2px solid var(--border-color);
            padding-bottom: 20px;
            margin-bottom: 30px;
        }}
        h1 {{
            margin: 0 0 10px 0;
            font-size: 2.2rem;
            background: linear-gradient(135deg, #60a5fa, #3b82f6);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }}
        .meta-info {{
            font-size: 0.9rem;
            color: var(--muted-text);
        }}
        h2 {{
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 8px;
            margin-top: 40px;
            font-size: 1.5rem;
            color: #3b82f6;
        }}
        h3, h4 {{
            margin-top: 25px;
            margin-bottom: 10px;
        }}
        .metrics-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .metric-card {{
            background-color: var(--card-bg);
            border-radius: 8px;
            padding: 20px;
            text-align: center;
            border-left: 5px solid var(--border-color);
        }}
        .metric-value {{
            font-size: 2rem;
            font-weight: 700;
            margin-bottom: 5px;
        }}
        .metric-label {{
            font-size: 0.9rem;
            color: var(--muted-text);
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}
        .finding-card {{
            background-color: var(--card-bg);
            border-radius: 8px;
            padding: 20px;
            margin-bottom: 20px;
            border-left: 5px solid var(--border-color);
        }}
        .finding-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 15px;
            flex-wrap: wrap;
            gap: 10px;
        }}
        .finding-title {{
            font-size: 1.2rem;
            font-weight: 600;
        }}
        .severity-badge {{
            padding: 4px 10px;
            border-radius: 12px;
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
        }}
        .badge-critical {{ background-color: rgba(239, 68, 68, 0.2); color: var(--severity-critical); border: 1px solid var(--severity-critical); }}
        .badge-high {{ background-color: rgba(249, 115, 22, 0.2); color: var(--severity-high); border: 1px solid var(--severity-high); }}
        .badge-medium {{ background-color: rgba(234, 179, 8, 0.2); color: var(--severity-medium); border: 1px solid var(--severity-medium); }}
        .badge-low {{ background-color: rgba(59, 130, 246, 0.2); color: var(--severity-low); border: 1px solid var(--severity-low); }}
        
        .card-border-critical {{ border-left-color: var(--severity-critical); }}
        .card-border-high {{ border-left-color: var(--severity-high); }}
        .card-border-medium {{ border-left-color: var(--severity-medium); }}
        .card-border-low {{ border-left-color: var(--severity-low); }}
        
        .text-critical {{ color: var(--severity-critical); }}
        .text-high {{ color: var(--severity-high); }}
        .text-medium {{ color: var(--severity-medium); }}
        .text-low {{ color: var(--severity-low); }}
        
        .indicators-section {{
            margin-top: 15px;
            padding-top: 15px;
            border-top: 1px solid var(--border-color);
        }}
        .indicator-badge {{
            display: inline-block;
            background-color: #0f172a;
            border: 1px solid var(--border-color);
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.8rem;
            margin-right: 5px;
            margin-bottom: 5px;
            font-family: monospace;
        }}
        .data-table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
            background-color: var(--card-bg);
            border-radius: 8px;
            overflow: hidden;
        }}
        .data-table th, .data-table td {{
            padding: 12px 15px;
            text-align: left;
            border-bottom: 1px solid var(--border-color);
        }}
        .data-table th {{
            background-color: rgba(59, 130, 246, 0.1);
            color: #3b82f6;
            font-weight: 600;
        }}
        .data-table tr:last-child td {{
            border-bottom: none;
        }}
        a {{
            color: #60a5fa;
            text-decoration: none;
        }}
        a:hover {{
            text-decoration: underline;
        }}
        code {{
            font-family: monospace;
            background-color: rgba(0,0,0,0.2);
            padding: 2px 4px;
            border-radius: 4px;
        }}
        ul {{
            padding-left: 20px;
        }}
        li {{
            margin-bottom: 8px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>{report_title}</h1>
            <div class="meta-info">
                <span><strong>Generated:</strong> {generated_at}</span> &bull; 
                <span><strong>Total Findings:</strong> {len(all_alerts)}</span>
            </div>
        </header>

        <section>
            <h2>1. Executive Summary</h2>
            <div class="metrics-grid">
                {metrics_html}
            </div>
            <p>
                Analysis of the captured network traffic and simulated Windows Security Event Log data identified 
                <strong>{len(all_alerts)} finding(s)</strong>.
            </p>
        </section>

        <section>
            <h2>2. Detailed Findings</h2>
            {findings_html}
        </section>

        <section>
            <h2>3. Indicators of Compromise (IOCs)</h2>
            {ioc_html}
        </section>

        <section>
            <h2>4. MITRE ATT&CK Technique Mapping</h2>
            {mitre_html}
        </section>

        <section>
            <h2>5. Recommended Remediation Steps</h2>
            {rec_html}
        </section>

        <section>
            <h2>6. Methodology / Tooling</h2>
            <ul>
                <li>Network traffic analyzed with a custom Python/Scapy packet analyzer (port scan, brute-force, and DNS-anomaly heuristics).</li>
                <li>Host activity analyzed from Windows Security Event Log records (Event IDs 4624, 4625, 4648, 4672, 4688).</li>
                <li>Findings mapped to MITRE ATT&CK for standardized reporting.</li>
                <li>Thresholds and detection logic are defined in <code>packet_analyzer.py</code> and <code>log_analyzer.py</code> and should be tuned to the target environment's baseline before production use.</li>
            </ul>
        </section>
    </div>
</body>
</html>
"""
    return html_template


# --- Numbered Canvas for report footer and header page numbers ---
class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, page_count):
        self.saveState()
        self.setFont("Helvetica", 9)
        self.setFillColor(colors.HexColor("#64748B"))
        self.setStrokeColor(colors.HexColor("#E2E8F0"))
        self.setLineWidth(0.5)

        # Header - only pages > 1
        if self._pageNumber > 1:
            self.drawString(54, 750, "Network Threat Detection & Incident Report")
            self.line(54, 742, 558, 742)

        # Footer - all pages
        self.line(54, 55, 558, 55)
        page_text = f"Page {self._pageNumber} of {page_count}"
        self.drawRightString(558, 40, page_text)
        self.drawString(54, 40, "CONFIDENTIAL - FOR DEFENSIVE USE ONLY")
        self.restoreState()


# --- PDF Report Generator ---
def render_pdf_report(packet_alerts, log_alerts, out_pdf_path, report_title="Network Threat Detection & Incident Report"):
    all_alerts = packet_alerts + log_alerts
    all_alerts.sort(key=severity_rank)

    # 54pt is 0.75 inch margins
    doc = SimpleDocTemplate(
        out_pdf_path,
        pagesize=letter,
        leftMargin=54, rightMargin=54,
        topMargin=72, bottomMargin=72
    )

    styles = getSampleStyleSheet()

    # Define styled colors
    primary_color = colors.HexColor("#1E3A8A")  # Dark Blue
    text_color = colors.HexColor("#1F2937")     # Off-black
    muted_color = colors.HexColor("#4B5563")    # Gray

    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=22,
        leading=26,
        textColor=primary_color,
        spaceAfter=12
    )

    h1_style = ParagraphStyle(
        'SectionH1',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=15,
        leading=18,
        textColor=primary_color,
        spaceBefore=16,
        spaceAfter=8,
        keepWithNext=True
    )

    h2_style = ParagraphStyle(
        'SubSectionH2',
        parent=styles['Heading3'],
        fontName='Helvetica-Bold',
        fontSize=11,
        leading=14,
        textColor=colors.HexColor("#0D9488"),  # Teal
        spaceBefore=10,
        spaceAfter=5,
        keepWithNext=True
    )

    body_style = ParagraphStyle(
        'BodyTextCustom',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9.5,
        leading=13.5,
        textColor=text_color,
        spaceAfter=6
    )

    bullet_style = ParagraphStyle(
        'BulletCustom',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=13,
        textColor=text_color,
        leftIndent=15,
        firstLineIndent=-10,
        spaceAfter=4
    )

    meta_style = ParagraphStyle(
        'MetaStyle',
        parent=styles['Normal'],
        fontName='Helvetica-Oblique',
        fontSize=9.5,
        leading=12,
        textColor=muted_color,
        spaceAfter=15
    )

    story = []

    # Title & Metadata
    story.append(Paragraph(report_title, title_style))
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story.append(Paragraph(f"<b>Generated:</b> {generated_at} | <b>Total Findings:</b> {len(all_alerts)}", meta_style))
    story.append(Spacer(1, 10))

    # 1. Executive Summary
    story.append(Paragraph("1. Executive Summary", h1_style))
    summary_text = (
        f"Analysis of the captured network traffic and simulated Windows Security "
        f"Event Log data identified <b>{len(all_alerts)} finding(s)</b>. The findings are "
        f"summarized below by severity."
    )
    story.append(Paragraph(summary_text, body_style))

    # Summary table
    severity_counts = Counter(a.get("severity", "Unknown") for a in all_alerts)
    metrics_data = [
        ["Critical", "High", "Medium", "Low"],
        [str(severity_counts.get("Critical", 0)),
         str(severity_counts.get("High", 0)),
         str(severity_counts.get("Medium", 0)),
         str(severity_counts.get("Low", 0))]
    ]
    metrics_table = Table(metrics_data, colWidths=[126, 126, 126, 126])
    metrics_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#F1F5F9")),
        ('TEXTCOLOR', (0,0), (0,0), colors.HexColor("#EF4444")),  # Red
        ('TEXTCOLOR', (1,0), (1,0), colors.HexColor("#F97316")),  # Orange
        ('TEXTCOLOR', (2,0), (2,0), colors.HexColor("#EAB308")),  # Yellow
        ('TEXTCOLOR', (3,0), (3,0), colors.HexColor("#3B82F6")),  # Blue
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
        ('TOPPADDING', (0,0), (-1,-1), 6),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#CBD5E1")),
        ('FONTSIZE', (0,0), (-1,-1), 9.5),
    ]))
    story.append(metrics_table)
    story.append(Spacer(1, 15))

    # 2. Detailed Findings
    story.append(Paragraph("2. Detailed Findings", h1_style))
    if not all_alerts:
        story.append(Paragraph("No suspicious activity was identified.", body_style))
    else:
        for i, a in enumerate(all_alerts, 1):
            mitre = a.get("mitre", {})
            rule_name = a['rule'].replace('_', ' ').title()
            severity = a.get('severity', 'Unknown')

            sev_colors = {
                "Critical": colors.HexColor("#EF4444"),
                "High": colors.HexColor("#F97316"),
                "Medium": colors.HexColor("#EAB308"),
                "Low": colors.HexColor("#3B82F6")
            }
            sev_color = sev_colors.get(severity, primary_color)

            finding_story = []
            finding_story.append(Paragraph(f"<b>2.{i} [{severity}] {rule_name}</b>", ParagraphStyle(
                'FindingTitle', parent=h2_style, textColor=sev_color, spaceBefore=4, keepWithNext=True
            )))
            finding_story.append(Paragraph(
                f"<b>MITRE ATT&CK:</b> {mitre.get('technique_id', 'N/A')} - {mitre.get('technique_name', 'N/A')} "
                f"(Tactic: {mitre.get('tactic', 'N/A')})", body_style
            ))
            finding_story.append(Paragraph(f"<b>Details:</b> {a.get('summary', 'N/A')}", body_style))

            detail_fields = []
            for key in ("src_ip", "dst_ip", "dst_port", "service", "account", "source_ips",
                        "target_hosts", "host", "process", "command_line", "timestamp"):
                if key in a and key not in ("summary", "rule", "severity", "mitre"):
                    detail_fields.append(f"<b>{key}</b>: {a[key]}")

            if detail_fields:
                finding_story.append(Paragraph(f"<b>Indicators:</b> {'; '.join(detail_fields)}", ParagraphStyle(
                    'IndicatorText', parent=body_style, fontName='Courier', fontSize=8, leading=11
                )))

            finding_story.append(Spacer(1, 8))
            story.append(KeepTogether(finding_story))

    # 3. Indicators of Compromise
    story.append(Paragraph("3. Indicators of Compromise (IOCs)", h1_style))
    ips, accounts = collect_iocs(all_alerts)
    if not ips and not accounts:
        story.append(Paragraph("No IOCs extracted.", body_style))
    else:
        if ips:
            story.append(Paragraph("<b>IP Addresses:</b>", h2_style))
            ip_data = [["IP Address", "Times Referenced"]]
            for ip, count in ips.most_common():
                ip_data.append([ip, str(count)])
            ip_table = Table(ip_data, colWidths=[252, 252])
            ip_table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#F1F5F9")),
                ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#CBD5E1")),
                ('BOTTOMPADDING', (0,0), (-1,-1), 4),
                ('TOPPADDING', (0,0), (-1,-1), 4),
                ('FONTSIZE', (0,0), (-1,-1), 8.5),
            ]))
            story.append(ip_table)
            story.append(Spacer(1, 8))

        if accounts:
            story.append(Paragraph("<b>Accounts:</b>", h2_style))
            acct_data = [["Account", "Times Referenced"]]
            for acct, count in accounts.most_common():
                acct_data.append([acct, str(count)])
            acct_table = Table(acct_data, colWidths=[252, 252])
            acct_table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#F1F5F9")),
                ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#CBD5E1")),
                ('BOTTOMPADDING', (0,0), (-1,-1), 4),
                ('TOPPADDING', (0,0), (-1,-1), 4),
                ('FONTSIZE', (0,0), (-1,-1), 8.5),
            ]))
            story.append(acct_table)
            story.append(Spacer(1, 10))

    # 4. MITRE ATT&CK Mapping
    story.append(Paragraph("4. MITRE ATT&CK Technique Mapping", h1_style))
    seen_techniques = {}
    for a in all_alerts:
        m = a.get("mitre", {})
        tid = m.get("technique_id", "N/A")
        seen_techniques.setdefault(tid, {"name": m.get("technique_name"), "tactic": m.get("tactic"), "count": 0})
        seen_techniques[tid]["count"] += 1

    mitre_data = [["Technique ID", "Technique Name", "Tactic", "Findings Count"]]
    for tid, info in seen_techniques.items():
        mitre_data.append([tid, info["name"], info["tactic"], str(info["count"])])

    mitre_table = Table(mitre_data, colWidths=[80, 180, 160, 84])
    mitre_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#F1F5F9")),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#CBD5E1")),
        ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ('TOPPADDING', (0,0), (-1,-1), 4),
        ('FONTSIZE', (0,0), (-1,-1), 8.5),
    ]))
    story.append(mitre_table)
    story.append(Spacer(1, 10))

    # 5. Recommendations
    story.append(Paragraph("5. Recommended Remediation Steps", h1_style))
    rules_present = list(dict.fromkeys(a["rule"] for a in all_alerts))
    if not rules_present:
        story.append(Paragraph("No remediation required.", body_style))
    else:
        for rule in rules_present:
            story.append(Paragraph(f"<b>{rule.replace('_', ' ').title()}:</b>", h2_style))
            for step in REMEDIATION_MAP.get(rule, ["Review manually."]):
                story.append(Paragraph(f"&bull; {step}", bullet_style))
            story.append(Spacer(1, 3))

    # 6. Methodology
    story.append(Paragraph("6. Methodology / Tooling", h1_style))
    story.append(Paragraph("&bull; Network traffic analyzed with a custom Python/Scapy packet analyzer.", bullet_style))
    story.append(Paragraph("&bull; Host activity analyzed from Windows Security Event Log records.", bullet_style))
    story.append(Paragraph("&bull; Findings mapped to MITRE ATT&CK for standardized reporting.", bullet_style))
    story.append(Paragraph("&bull; Heuristic thresholds defined in packet_analyzer.py and log_analyzer.py.", bullet_style))

    doc.build(story, canvasmaker=NumberedCanvas)


def main():
    parser = argparse.ArgumentParser(description="Generate an incident report from analyzer alert output")
    parser.add_argument("--packet-alerts", default=None, help="Path to packet_analyzer.py JSON output")
    parser.add_argument("--log-alerts", default=None, help="Path to log_analyzer.py JSON output")
    parser.add_argument("--out", required=True, help="Path to write the Markdown report")
    args = parser.parse_args()

    packet_alerts = load_alerts(args.packet_alerts)
    log_alerts = load_alerts(args.log_alerts)

    # 1. Generate base Markdown report
    report_md = render_report(packet_alerts, log_alerts)

    out_path = Path(args.out)
    out_dir = out_path.parent
    out_dir.mkdir(parents=True, exist_ok=True)

    # 2. Write Markdown report to exact path requested (backward compatibility)
    with open(out_path, "w") as f:
        f.write(report_md)
    print(f"[+] Base incident report written to {out_path}")

    # 3. Create versioned filenames
    now_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    md_filename = f"incident_report_{now_str}.md"
    html_filename = f"incident_report_{now_str}.html"
    pdf_filename = f"incident_report_{now_str}.pdf"

    versioned_md = out_dir / md_filename
    versioned_html = out_dir / html_filename
    versioned_pdf = out_dir / pdf_filename

    # Write versioned Markdown
    with open(versioned_md, "w") as f:
        f.write(report_md)

    # Write versioned HTML
    report_html = render_html_report(packet_alerts, log_alerts)
    with open(versioned_html, "w") as f:
        f.write(report_html)

    # Write versioned PDF
    render_pdf_report(packet_alerts, log_alerts, str(versioned_pdf))

    # 4. Update pointer file latest.json
    latest_data = {
        "timestamp": timestamp_utc,
        "markdown": md_filename,
        "html": html_filename,
        "pdf": pdf_filename
    }
    latest_json_path = out_dir / "latest.json"
    with open(latest_json_path, "w") as f:
        json.dump(latest_data, f, indent=2)

    print(f"[+] Versioned reports and latest.json generated successfully in {out_dir}")


if __name__ == "__main__":
    main()
