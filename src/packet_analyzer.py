"""
packet_analyzer.py

Reads a pcap file (or, optionally, sniffs live traffic) with Scapy and
flags three categories of suspicious behavior:

  1. Port scans          -> MITRE T1046  (Network Service Discovery)
  2. Brute-force attempts -> MITRE T1110  (Brute Force, network layer)
  3. Anomalous DNS queries -> MITRE T1071.004 (App Layer Protocol: DNS)

Detection here is heuristic / threshold-based, which is standard for a
first-pass triage tool. It is intentionally simple so the logic is easy to
audit and tune -- thresholds are declared as constants at the top of the
file, not buried in the functions.

Usage:
    python3 packet_analyzer.py --pcap ../data/sample_traffic.pcap
    python3 packet_analyzer.py --live eth0 --duration 60   # requires root
"""

import argparse
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

from scapy.all import rdpcap, sniff, IP, TCP, UDP, DNS, DNSQR

sys.path.append(str(Path(__file__).resolve().parent))
from mitre_attack_map import get as mitre_get

# ---------------------------------------------------------------------------
# Tunable thresholds. In a production tool these would live in a config file
# (YAML/JSON) rather than as constants, but they are surfaced here clearly
# so reviewers can see exactly what "suspicious" means in this tool.
# ---------------------------------------------------------------------------
PORT_SCAN_DISTINCT_PORT_THRESHOLD = 10   # distinct dst ports from one src -> one dst
PORT_SCAN_WINDOW_SECONDS = 30

BRUTE_FORCE_PORTS = {22: "SSH", 23: "Telnet", 21: "FTP", 3389: "RDP", 3306: "MySQL", 5900: "VNC"}
BRUTE_FORCE_ATTEMPT_THRESHOLD = 10       # SYNs to same dst:port from one src
BRUTE_FORCE_WINDOW_SECONDS = 60

DNS_QUERY_RATE_THRESHOLD = 15            # queries from one src within window
DNS_RATE_WINDOW_SECONDS = 30
DNS_LABEL_LENGTH_SUSPICIOUS = 20         # subdomain label longer than this is suspicious
DNS_ENTROPY_SUSPICIOUS = 3.5             # Shannon entropy (bits/char) above this is suspicious


def shannon_entropy(s: str) -> float:
    """Shannon entropy in bits/char -- high entropy subdomains are a classic
    indicator of DGA (domain generation algorithm) or DNS tunneling."""
    if not s:
        return 0.0
    freq = defaultdict(int)
    for ch in s:
        freq[ch] += 1
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def load_packets(pcap_path=None, iface=None, duration=30):
    if pcap_path:
        return rdpcap(pcap_path)
    if iface:
        # Live capture requires elevated privileges on most systems.
        return sniff(iface=iface, timeout=duration)
    raise ValueError("Must supply either pcap_path or iface")


def detect_port_scans(packets):
    """Group SYN packets by (src -> dst) and flag when one source touches
    many distinct destination ports on the same target within the window."""
    alerts = []
    # src_ip -> dst_ip -> {ports: set, first_ts: float, last_ts: float}
    activity = defaultdict(lambda: defaultdict(lambda: {"ports": set(), "first": None, "last": None}))

    for pkt in packets:
        if IP in pkt and TCP in pkt and pkt[TCP].flags == "S":
            src, dst = pkt[IP].src, pkt[IP].dst
            port = pkt[TCP].dport
            ts = float(pkt.time)
            rec = activity[src][dst]
            if rec["first"] is None:
                rec["first"] = ts
            rec["last"] = ts
            rec["ports"].add(port)

    for src, dsts in activity.items():
        for dst, rec in dsts.items():
            window = rec["last"] - rec["first"]
            if len(rec["ports"]) >= PORT_SCAN_DISTINCT_PORT_THRESHOLD and window <= PORT_SCAN_WINDOW_SECONDS + 1:
                alerts.append({
                    "rule": "PORT_SCAN",
                    "severity": "High",
                    "src_ip": src,
                    "dst_ip": dst,
                    "distinct_ports_hit": len(rec["ports"]),
                    "sample_ports": sorted(rec["ports"])[:15],
                    "window_seconds": round(window, 2),
                    "mitre": mitre_get("PORT_SCAN"),
                    "summary": (
                        f"{src} probed {len(rec['ports'])} distinct ports on {dst} "
                        f"within {round(window, 1)}s -- consistent with a TCP SYN port scan."
                    ),
                })
    return alerts


def detect_brute_force(packets):
    """Flag repeated connection attempts to a known auth-service port from
    the same source within the time window."""
    alerts = []
    activity = defaultdict(lambda: {"count": 0, "first": None, "last": None})

    for pkt in packets:
        if IP in pkt and TCP in pkt and pkt[TCP].flags == "S":
            dport = pkt[TCP].dport
            if dport in BRUTE_FORCE_PORTS:
                key = (pkt[IP].src, pkt[IP].dst, dport)
                ts = float(pkt.time)
                rec = activity[key]
                if rec["first"] is None:
                    rec["first"] = ts
                rec["last"] = ts
                rec["count"] += 1

    for (src, dst, port), rec in activity.items():
        window = rec["last"] - rec["first"]
        if rec["count"] >= BRUTE_FORCE_ATTEMPT_THRESHOLD and window <= BRUTE_FORCE_WINDOW_SECONDS + 1:
            alerts.append({
                "rule": "BRUTE_FORCE_NETWORK",
                "severity": "Critical",
                "src_ip": src,
                "dst_ip": dst,
                "dst_port": port,
                "service": BRUTE_FORCE_PORTS[port],
                "attempt_count": rec["count"],
                "window_seconds": round(window, 2),
                "mitre": mitre_get("BRUTE_FORCE_NETWORK"),
                "summary": (
                    f"{src} made {rec['count']} connection attempts to {dst}:{port} "
                    f"({BRUTE_FORCE_PORTS[port]}) within {round(window, 1)}s -- "
                    f"consistent with a brute-force / credential-stuffing attempt."
                ),
            })
    return alerts


def detect_dns_anomalies(packets):
    """Two signals: (a) abnormally high query rate from one source, and
    (b) individual queries with long/high-entropy subdomain labels that
    suggest DGA malware or DNS tunneling."""
    alerts = []
    query_activity = defaultdict(lambda: {"count": 0, "first": None, "last": None, "queries": []})
    suspicious_queries = []

    for pkt in packets:
        if IP in pkt and UDP in pkt and pkt.haslayer(DNS) and pkt[DNS].qd is not None:
            src = pkt[IP].src
            ts = float(pkt.time)
            try:
                qname = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
            except Exception:
                continue

            rec = query_activity[src]
            if rec["first"] is None:
                rec["first"] = ts
            rec["last"] = ts
            rec["count"] += 1
            rec["queries"].append(qname)

            label = qname.split(".")[0] if "." in qname else qname
            entropy = shannon_entropy(label)
            if len(label) >= DNS_LABEL_LENGTH_SUSPICIOUS and entropy >= DNS_ENTROPY_SUSPICIOUS:
                suspicious_queries.append({"src_ip": src, "qname": qname, "label_length": len(label),
                                            "entropy": round(entropy, 2)})

    # Rate-based alert
    for src, rec in query_activity.items():
        window = rec["last"] - rec["first"]
        if rec["count"] >= DNS_QUERY_RATE_THRESHOLD and window <= DNS_RATE_WINDOW_SECONDS + 1:
            alerts.append({
                "rule": "DNS_ANOMALY",
                "severity": "Medium",
                "src_ip": src,
                "query_count": rec["count"],
                "window_seconds": round(window, 2),
                "mitre": mitre_get("DNS_ANOMALY"),
                "summary": (
                    f"{src} issued {rec['count']} DNS queries within {round(window, 1)}s -- "
                    f"abnormal query volume, possible DNS tunneling or beaconing."
                ),
            })

    # Entropy-based alert (deduplicated by src)
    by_src = defaultdict(list)
    for sq in suspicious_queries:
        by_src[sq["src_ip"]].append(sq)
    for src, items in by_src.items():
        alerts.append({
            "rule": "DNS_ANOMALY",
            "severity": "High",
            "src_ip": src,
            "suspicious_query_count": len(items),
            "sample_queries": [i["qname"] for i in items[:5]],
            "mitre": mitre_get("DNS_ANOMALY"),
            "summary": (
                f"{src} issued {len(items)} DNS queries with abnormally long/high-entropy "
                f"subdomain labels (e.g. {items[0]['qname']}) -- consistent with DGA malware "
                f"or DNS-based data exfiltration/tunneling."
            ),
        })

    return alerts


def run_analysis(pcap_path=None, iface=None, duration=30):
    packets = load_packets(pcap_path=pcap_path, iface=iface, duration=duration)
    alerts = []
    alerts.extend(detect_port_scans(packets))
    alerts.extend(detect_brute_force(packets))
    alerts.extend(detect_dns_anomalies(packets))
    return alerts


def main():
    parser = argparse.ArgumentParser(description="Network packet threat analyzer (Scapy-based)")
    src_group = parser.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--pcap", help="Path to a .pcap/.pcapng file to analyze")
    src_group.add_argument("--live", help="Network interface to sniff live (requires root)")
    parser.add_argument("--duration", type=int, default=30, help="Seconds to sniff when using --live")
    parser.add_argument("--out", default=None, help="Optional path to write alerts as JSON")
    args = parser.parse_args()

    alerts = run_analysis(pcap_path=args.pcap, iface=args.live, duration=args.duration)

    print(f"\n=== Packet Analysis Complete: {len(alerts)} alert(s) ===\n")
    for a in alerts:
        print(f"[{a['severity']}] {a['rule']} ({a['mitre']['technique_id']} - {a['mitre']['technique_name']})")
        print(f"    {a['summary']}\n")

    if args.out:
        with open(args.out, "w") as f:
            json.dump(alerts, f, indent=2)
        print(f"[+] Alerts written to {args.out}")


if __name__ == "__main__":
    main()
