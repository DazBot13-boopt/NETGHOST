"""
NETGHOST — Connection Timeline Builder
Reconstruct chronological event timeline from packets.
"""

import time
from collections import defaultdict
from analyzer.protocols import PacketInfo


def build_timeline(packets: list[PacketInfo], max_events: int = 200) -> list[dict]:
    """Build a chronological timeline of network events."""
    events = []

    # Track TCP connections (SYN -> SYN-ACK -> data -> FIN)
    tcp_sessions: dict[tuple, dict] = {}

    for p in packets:
        ts = time.strftime("%H:%M:%S", time.localtime(p.timestamp))
        ms = f".{int((p.timestamp % 1) * 1000):03d}"

        if p.protocol == "TCP":
            session_key = (
                min(p.src_ip, p.dst_ip),
                max(p.src_ip, p.dst_ip),
                min(p.src_port, p.dst_port),
                max(p.src_port, p.dst_port),
            )

            if "S" in p.flags and "A" not in p.flags:
                events.append({
                    "time": f"{ts}{ms}",
                    "timestamp": p.timestamp,
                    "type": "TCP_SYN",
                    "src": f"{p.src_ip}:{p.src_port}",
                    "dst": f"{p.dst_ip}:{p.dst_port}",
                    "info": f"Connection initiated → {p.dst_ip}:{p.dst_port}",
                    "icon": "connect",
                })
                tcp_sessions[session_key] = {"start": p.timestamp, "packets": 1}

            elif "F" in p.flags:
                events.append({
                    "time": f"{ts}{ms}",
                    "timestamp": p.timestamp,
                    "type": "TCP_FIN",
                    "src": f"{p.src_ip}:{p.src_port}",
                    "dst": f"{p.dst_ip}:{p.dst_port}",
                    "info": f"Connection closed",
                    "icon": "disconnect",
                })

            elif "R" in p.flags:
                events.append({
                    "time": f"{ts}{ms}",
                    "timestamp": p.timestamp,
                    "type": "TCP_RST",
                    "src": f"{p.src_ip}:{p.src_port}",
                    "dst": f"{p.dst_ip}:{p.dst_port}",
                    "info": f"Connection reset",
                    "icon": "error",
                })

        elif p.protocol == "DNS":
            events.append({
                "time": f"{ts}{ms}",
                "timestamp": p.timestamp,
                "type": "DNS",
                "src": p.src_ip,
                "dst": p.dst_ip,
                "info": p.info,
                "icon": "dns",
            })

        elif p.protocol == "HTTP":
            events.append({
                "time": f"{ts}{ms}",
                "timestamp": p.timestamp,
                "type": "HTTP",
                "src": f"{p.src_ip}:{p.src_port}",
                "dst": f"{p.dst_ip}:{p.dst_port}",
                "info": p.info,
                "icon": "http",
            })

        elif p.protocol == "ARP":
            events.append({
                "time": f"{ts}{ms}",
                "timestamp": p.timestamp,
                "type": "ARP",
                "src": p.src_ip,
                "dst": p.dst_ip,
                "info": p.info,
                "icon": "arp",
            })

        elif p.protocol == "ICMP":
            events.append({
                "time": f"{ts}{ms}",
                "timestamp": p.timestamp,
                "type": "ICMP",
                "src": p.src_ip,
                "dst": p.dst_ip,
                "info": p.info,
                "icon": "icmp",
            })

    events.sort(key=lambda e: e["timestamp"])
    return events[:max_events]
