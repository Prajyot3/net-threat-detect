"""
test_packet_analyzer.py

Pytest unit tests for packet_analyzer.py.
Verifies alert triggering and false-positive avoidance for port scans,
network brute force, and DNS anomalies.
"""

import sys
from pathlib import Path
import pytest
from scapy.all import IP, TCP, UDP, DNS, DNSQR

# Setup paths
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.append(str(ROOT_DIR / "src"))

import packet_analyzer


def test_shannon_entropy():
    # Low entropy (all same characters)
    assert packet_analyzer.shannon_entropy("aaaaa") == 0.0
    # Higher entropy
    assert packet_analyzer.shannon_entropy("abcdefg") > 2.0


def test_detect_port_scans_should_alert():
    packets = []
    src = "203.0.113.50"
    dst = "192.0.2.10"
    base_time = 1000.0

    # Create 10 distinct TCP SYN connection attempts within 30 seconds
    for i in range(10):
        pkt = IP(src=src, dst=dst) / TCP(sport=50000+i, dport=80+i, flags="S")
        pkt.time = base_time + (i * 1.0)  # Total window 9 seconds
        packets.append(pkt)

    alerts = packet_analyzer.detect_port_scans(packets)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "PORT_SCAN"
    assert alerts[0]["src_ip"] == src
    assert alerts[0]["dst_ip"] == dst
    assert alerts[0]["distinct_ports_hit"] == 10
    assert alerts[0]["severity"] == "High"


def test_detect_port_scans_should_not_alert_benign():
    packets = []
    src = "203.0.113.50"
    dst = "192.0.2.10"
    base_time = 1000.0

    # Only 5 connection attempts (below threshold of 10)
    for i in range(5):
        pkt = IP(src=src, dst=dst) / TCP(sport=50000+i, dport=80+i, flags="S")
        pkt.time = base_time + i
        packets.append(pkt)

    # 10 connection attempts but spread far apart (60 seconds, above window of 30s)
    for i in range(10):
        pkt = IP(src=src, dst=dst) / TCP(sport=60000+i, dport=1000+i, flags="S")
        pkt.time = base_time + (i * 10.0)  # Total window 90 seconds
        packets.append(pkt)

    alerts = packet_analyzer.detect_port_scans(packets)
    # The first 5 are below count; the next 10 are outside time window, so 0 alerts expected
    assert len(alerts) == 0


def test_detect_brute_force_should_alert():
    packets = []
    src = "203.0.113.50"
    dst = "192.0.2.10"
    base_time = 1000.0

    # 10 attempts to SSH port 22 within 60s
    for i in range(10):
        pkt = IP(src=src, dst=dst) / TCP(sport=50000+i, dport=22, flags="S")
        pkt.time = base_time + (i * 2.0)  # 18 seconds window
        packets.append(pkt)

    alerts = packet_analyzer.detect_brute_force(packets)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "BRUTE_FORCE_NETWORK"
    assert alerts[0]["service"] == "SSH"
    assert alerts[0]["attempt_count"] == 10


def test_detect_brute_force_should_not_alert_benign():
    packets = []
    src = "203.0.113.50"
    dst = "192.0.2.10"
    base_time = 1000.0

    # 5 attempts to port 22 (below threshold of 10)
    for i in range(5):
        pkt = IP(src=src, dst=dst) / TCP(sport=50000+i, dport=22, flags="S")
        pkt.time = base_time + i
        packets.append(pkt)

    # 10 attempts to a non-monitored port (port 80 is not in auth ports whitelist)
    for i in range(10):
        pkt = IP(src=src, dst=dst) / TCP(sport=50000+i, dport=80, flags="S")
        pkt.time = base_time + i
        packets.append(pkt)

    alerts = packet_analyzer.detect_brute_force(packets)
    assert len(alerts) == 0


def test_detect_dns_anomalies_rate_alert():
    packets = []
    src = "192.0.2.15"
    resolver = "10.0.0.1"
    base_time = 1000.0

    # 15 queries within 30s (threshold is 15)
    for i in range(15):
        pkt = (IP(src=src, dst=resolver) /
               UDP(sport=53000, dport=53) /
               DNS(rd=1, qd=DNSQR(qname=f"test-{i}.google.com")))
        pkt.time = base_time + i
        packets.append(pkt)

    alerts = packet_analyzer.detect_dns_anomalies(packets)
    # Filter for rate-based query volume alert
    rate_alerts = [a for a in alerts if "volume" in a["summary"]]
    assert len(rate_alerts) == 1
    assert rate_alerts[0]["src_ip"] == src
    assert rate_alerts[0]["query_count"] == 15


def test_detect_dns_anomalies_entropy_alert():
    packets = []
    src = "192.0.2.15"
    resolver = "10.0.0.1"
    base_time = 1000.0

    # Single query with high entropy & long length (> 20 chars label)
    # E.g. "z1y2x3w4v5u6t7s8r9q0p1o2n3m4l5k.ex.com"
    long_label = "z1y2x3w4v5u6t7s8r9q0p1o2n3m4l5k"
    pkt = (IP(src=src, dst=resolver) /
           UDP(sport=53000, dport=53) /
           DNS(rd=1, qd=DNSQR(qname=f"{long_label}.example.com")))
    pkt.time = base_time
    packets.append(pkt)

    alerts = packet_analyzer.detect_dns_anomalies(packets)
    entropy_alerts = [a for a in alerts if "entropy" in a["summary"]]
    assert len(entropy_alerts) == 1
    assert entropy_alerts[0]["src_ip"] == src
    assert entropy_alerts[0]["suspicious_query_count"] == 1
