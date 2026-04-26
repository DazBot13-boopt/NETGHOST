"""
NETGHOST — Protocol Dissectors
Extracts detailed information from each protocol layer.
"""

from dataclasses import dataclass


@dataclass
class PacketInfo:
    timestamp: float = 0.0
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    protocol: str = "UNKNOWN"
    length: int = 0
    info: str = ""
    flags: str = ""
    payload: bytes = b""
    raw_layers: list = None  # type: ignore

    def __post_init__(self):
        if self.raw_layers is None:
            self.raw_layers = []

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "length": self.length,
            "info": self.info,
            "flags": self.flags,
        }


def dissect_packet(packet) -> PacketInfo:
    """Dissect a Scapy packet into a PacketInfo structure."""
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.http import HTTPRequest, HTTPResponse
    from scapy.layers.l2 import ARP

    info = PacketInfo(
        timestamp=float(packet.time),
        length=len(packet),
    )

    # Layer 2 — ARP
    if packet.haslayer(ARP):
        arp = packet[ARP]
        info.protocol = "ARP"
        info.src_ip = arp.psrc
        info.dst_ip = arp.pdst
        op = "Request" if arp.op == 1 else "Reply"
        info.info = f"ARP {op}: Who has {arp.pdst}? Tell {arp.psrc}"
        return info

    # Layer 3 — IP
    if not packet.haslayer(IP):
        info.protocol = "L2"
        info.info = packet.summary()
        return info

    ip = packet[IP]
    info.src_ip = ip.src
    info.dst_ip = ip.dst

    # Layer 4 — TCP
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        info.src_port = tcp.sport
        info.dst_port = tcp.dport
        info.flags = str(tcp.flags)
        info.protocol = "TCP"

        # HTTP
        if packet.haslayer(HTTPRequest):
            http = packet[HTTPRequest]
            method = http.Method.decode() if http.Method else "?"
            path = http.Path.decode() if http.Path else "/"
            host = http.Host.decode() if http.Host else ""
            info.protocol = "HTTP"
            info.info = f"{method} {path} (Host: {host})"
        elif packet.haslayer(HTTPResponse):
            info.protocol = "HTTP"
            info.info = "HTTP Response"
        else:
            flag_str = str(tcp.flags)
            info.info = f"TCP {info.src_port} → {info.dst_port} [{flag_str}]"

    # Layer 4 — UDP
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        info.src_port = udp.sport
        info.dst_port = udp.dport
        info.protocol = "UDP"

        # DNS
        if packet.haslayer(DNS):
            dns = packet[DNS]
            info.protocol = "DNS"
            if dns.qr == 0 and packet.haslayer(DNSQR):
                qname = packet[DNSQR].qname.decode().rstrip(".")
                info.info = f"DNS Query: {qname}"
            elif dns.qr == 1:
                info.info = f"DNS Response (answers: {dns.ancount})"
            else:
                info.info = "DNS"
        else:
            info.info = f"UDP {info.src_port} → {info.dst_port}"

    # ICMP
    elif packet.haslayer(ICMP):
        icmp = packet[ICMP]
        info.protocol = "ICMP"
        icmp_type = {0: "Echo Reply", 8: "Echo Request", 3: "Dest Unreachable", 11: "TTL Exceeded"}
        info.info = f"ICMP {icmp_type.get(icmp.type, f'Type {icmp.type}')}"

    else:
        info.protocol = f"IP/{ip.proto}"
        info.info = f"IP Protocol {ip.proto}"

    return info
