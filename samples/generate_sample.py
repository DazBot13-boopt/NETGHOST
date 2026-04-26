"""
NETGHOST — Sample PCAP Generator
Creates a realistic sample PCAP for demonstration and testing.
"""

import os
import random
import time
from scapy.all import (
    IP, TCP, UDP, DNS, DNSQR, ICMP, ARP, Ether, Raw, wrpcap
)

SAMPLES_DIR = os.path.dirname(__file__)


def generate_sample_pcap(output_path: str | None = None) -> str:
    """Generate a sample PCAP with various traffic patterns."""
    if output_path is None:
        output_path = os.path.join(SAMPLES_DIR, "sample_capture.pcap")

    packets = []
    base_time = time.time() - 300  # Start 5 min ago

    local_ips = ["192.168.1.10", "192.168.1.20", "192.168.1.30", "192.168.1.50"]
    external_ips = ["8.8.8.8", "1.1.1.1", "93.184.216.34", "151.101.1.69"]
    suspicious_ip = "10.0.0.99"

    t = base_time

    # 1. Normal DNS queries
    domains = ["google.com", "github.com", "stackoverflow.com", "python.org", "example.com"]
    for i in range(20):
        t += random.uniform(0.5, 3.0)
        src = random.choice(local_ips)
        domain = random.choice(domains)
        pkt = IP(src=src, dst="8.8.8.8") / UDP(sport=random.randint(1024, 65535), dport=53) / \
              DNS(rd=1, qd=DNSQR(qname=domain))
        pkt.time = t
        packets.append(pkt)

    # 2. HTTP-like TCP connections
    for i in range(15):
        t += random.uniform(0.1, 1.0)
        src = random.choice(local_ips)
        dst = random.choice(external_ips)
        sport = random.randint(40000, 65000)
        # SYN
        syn = IP(src=src, dst=dst) / TCP(sport=sport, dport=80, flags="S")
        syn.time = t
        packets.append(syn)
        # SYN-ACK
        t += 0.05
        sa = IP(src=dst, dst=src) / TCP(sport=80, dport=sport, flags="SA")
        sa.time = t
        packets.append(sa)
        # ACK + data
        t += 0.02
        ack = IP(src=src, dst=dst) / TCP(sport=sport, dport=80, flags="A") / \
              Raw(load=f"GET /page{i} HTTP/1.1\r\nHost: {dst}\r\n\r\n".encode())
        ack.time = t
        packets.append(ack)
        # FIN
        t += random.uniform(0.1, 0.5)
        fin = IP(src=src, dst=dst) / TCP(sport=sport, dport=80, flags="FA")
        fin.time = t
        packets.append(fin)

    # 3. Port scan simulation (suspicious)
    t += 5
    for port in range(1, 50):
        t += 0.01
        pkt = IP(src=suspicious_ip, dst="192.168.1.10") / TCP(sport=random.randint(40000, 65000), dport=port, flags="S")
        pkt.time = t
        packets.append(pkt)

    # 4. DNS tunneling simulation (long queries)
    t += 2
    for i in range(10):
        t += random.uniform(1, 3)
        long_subdomain = "".join(random.choices("abcdef0123456789", k=60))
        domain = f"{long_subdomain}.tunnel.suspicious-domain.com"
        pkt = IP(src="192.168.1.30", dst="8.8.8.8") / UDP(sport=random.randint(1024, 65535), dport=53) / \
              DNS(rd=1, qd=DNSQR(qname=domain))
        pkt.time = t
        packets.append(pkt)

    # 5. Beaconing simulation (regular interval connections)
    t += 5
    for i in range(20):
        t += 10.0 + random.uniform(-0.5, 0.5)  # ~10s interval with jitter
        sport = random.randint(40000, 65000)
        pkt = IP(src="192.168.1.50", dst="203.0.113.42") / TCP(sport=sport, dport=443, flags="S")
        pkt.time = t
        packets.append(pkt)

    # 6. ICMP ping
    t += 2
    for i in range(5):
        t += 1
        pkt = IP(src="192.168.1.10", dst="8.8.8.8") / ICMP(type=8)
        pkt.time = t
        packets.append(pkt)
        t += 0.05
        reply = IP(src="8.8.8.8", dst="192.168.1.10") / ICMP(type=0)
        reply.time = t
        packets.append(reply)

    # Sort by time and write
    packets.sort(key=lambda p: float(p.time))
    wrpcap(output_path, packets)
    return output_path
