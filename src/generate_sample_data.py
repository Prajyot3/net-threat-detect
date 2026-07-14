"""
generate_sample_data.py

Creates two synthetic inputs so the rest of the toolkit can be demoed
end-to-end without needing a live network tap or a real Windows box:

1. data/sample_traffic.pcap
   - A benign baseline conversation
   - A TCP SYN port scan from one attacker IP against a target
   - An SSH brute-force burst (repeated SYNs to port 22 from one IP)
   - A batch of high-entropy/DNS-tunneling-style queries

2. data/sample_windows_events.json
   - Benign logons
   - A failed-logon brute-force burst (Event ID 4625)
   - A lateral-movement-style explicit credential logon (Event ID 4648)
   - A suspicious process creation (Event ID 4688) with an encoded
     PowerShell command line

Run directly: python3 generate_sample_data.py
"""

import json
import random
import string
import time
from pathlib import Path

from scapy.all import IP, TCP, UDP, DNS, DNSQR, Ether, wrpcap

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DATA_DIR.mkdir(exist_ok=True)


def _rand_label(n=20):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def build_pcap():
    packets = []
    base_time = time.time()
    t = base_time

    internal_host = "10.0.0.15"
    server = "10.0.0.50"
    attacker = "203.0.113.77"       # TEST-NET-3, safe documentation range
    dns_attacker = "198.51.100.23"  # TEST-NET-2, safe documentation range
    dns_resolver = "10.0.0.1"

    # --- 1. Benign baseline traffic: a normal HTTPS-ish exchange ---
    for _ in range(6):
        pkt = Ether() / IP(src=internal_host, dst=server) / TCP(
            sport=random.randint(40000, 60000), dport=443, flags="S"
        )
        pkt.time = t
        packets.append(pkt)
        t += random.uniform(0.5, 2.0)

    # --- 2. Port scan: one source IP, many destination ports, tight timing ---
    scan_ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445,
                  3306, 3389, 5900, 8080, 8443, 8000, 6379, 27017, 9200]
    for port in scan_ports:
        pkt = Ether() / IP(src=attacker, dst=server) / TCP(
            sport=random.randint(1024, 65535), dport=port, flags="S"
        )
        pkt.time = t
        packets.append(pkt)
        t += random.uniform(0.02, 0.08)  # fast, machine-driven timing

    # --- 3. SSH brute force: same src/dst, same port, many attempts ---
    for _ in range(30):
        pkt = Ether() / IP(src=attacker, dst=server) / TCP(
            sport=random.randint(1024, 65535), dport=22, flags="S"
        )
        pkt.time = t
        packets.append(pkt)
        t += random.uniform(0.3, 1.2)

    # --- 4. DNS anomalies: high-entropy subdomains (DGA / tunneling style) ---
    for _ in range(25):
        qname = f"{_rand_label(28)}.suspicious-c2-domain.net"
        pkt = (
            Ether()
            / IP(src=dns_attacker, dst=dns_resolver)
            / UDP(sport=random.randint(1024, 65535), dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname, qtype="TXT"))
        )
        pkt.time = t
        packets.append(pkt)
        t += random.uniform(0.1, 0.4)

    # A few normal DNS queries mixed in for contrast
    for domain in ["www.example.com", "login.microsoftonline.com", "api.github.com"]:
        pkt = (
            Ether()
            / IP(src=internal_host, dst=dns_resolver)
            / UDP(sport=random.randint(1024, 65535), dport=53)
            / DNS(rd=1, qd=DNSQR(qname=domain, qtype="A"))
        )
        pkt.time = t
        packets.append(pkt)
        t += random.uniform(1, 3)

    out_path = DATA_DIR / "sample_traffic.pcap"
    wrpcap(str(out_path), packets)
    print(f"[+] Wrote {len(packets)} packets to {out_path}")


def build_windows_events():
    events = []
    base_time = time.time()
    t = base_time
    event_id_counter = 1000

    def add_event(event_id, description, account, source_ip, host, extra=None):
        nonlocal t, event_id_counter
        event_id_counter += 1
        events.append({
            "record_id": event_id_counter,
            "event_id": event_id,
            "description": description,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)),
            "account": account,
            "source_ip": source_ip,
            "host": host,
            "extra": extra or {},
        })
        t += random.uniform(0.5, 3.0)

    # --- Benign successful logons (baseline) ---
    for i in range(5):
        add_event(4624, "An account was successfully logged on",
                  account="jdoe", source_ip="10.0.0.15", host="WKSTN-12",
                  extra={"logon_type": 2})

    # --- Failed logon brute force burst (T1110.001) ---
    attacker_ip = "203.0.113.77"
    for i in range(12):
        add_event(4625, "An account failed to log on",
                  account="administrator", source_ip=attacker_ip, host="SRV-DC01",
                  extra={"logon_type": 3, "failure_reason": "Unknown user name or bad password"})

    # One successful logon right after the burst -> classic brute-force success pattern
    add_event(4624, "An account was successfully logged on",
              account="administrator", source_ip=attacker_ip, host="SRV-DC01",
              extra={"logon_type": 3})

    # --- Lateral movement: explicit credential logon to a second host (T1021) ---
    add_event(4648, "A logon was attempted using explicit credentials",
              account="administrator", source_ip="SRV-DC01", host="SRV-FILE02",
              extra={"target_server": "SRV-FILE02", "process_name": "C:\\Windows\\System32\\net.exe"})

    add_event(4672, "Special privileges assigned to new logon",
              account="attacker_priv", source_ip="SRV-DC01", host="SRV-FILE02",
              extra={"privileges": "SeDebugPrivilege, SeBackupPrivilege"})

    # --- Suspicious process creation (T1059) ---
    add_event(4688, "A new process has been created",
              account="administrator", source_ip="SRV-FILE02", host="SRV-FILE02",
              extra={
                  "new_process_name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                  "command_line": (
                      "powershell.exe -NoP -NonI -W Hidden -Enc "
                      "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
                  ),
                  "parent_process": "C:\\Windows\\System32\\cmd.exe",
              })

    # A second, more ordinary process creation for contrast
    add_event(4688, "A new process has been created",
              account="jdoe", source_ip="10.0.0.15", host="WKSTN-12",
              extra={
                  "new_process_name": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
                  "command_line": "WINWORD.EXE /n",
                  "parent_process": "C:\\Windows\\explorer.exe",
              })

    out_path = DATA_DIR / "sample_windows_events.json"
    with open(out_path, "w") as f:
        json.dump(events, f, indent=2)
    print(f"[+] Wrote {len(events)} simulated Windows events to {out_path}")


if __name__ == "__main__":
    build_pcap()
    build_windows_events()
