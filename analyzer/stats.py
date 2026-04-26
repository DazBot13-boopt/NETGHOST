"""
NETGHOST — Traffic Statistics
Compute statistics from parsed packets.
"""

from collections import Counter, defaultdict
from analyzer.protocols import PacketInfo


def compute_stats(packets: list[PacketInfo]) -> dict:
    """Compute comprehensive traffic statistics."""
    if not packets:
        return {"error": "No packets to analyze"}

    total_bytes = sum(p.length for p in packets)
    protocols = Counter(p.protocol for p in packets)
    src_ips = Counter(p.src_ip for p in packets if p.src_ip)
    dst_ips = Counter(p.dst_ip for p in packets if p.dst_ip)
    dst_ports = Counter(p.dst_port for p in packets if p.dst_port)

    # Conversations (src_ip <-> dst_ip)
    conversations: dict[tuple, int] = defaultdict(int)
    for p in packets:
        if p.src_ip and p.dst_ip:
            pair = tuple(sorted([p.src_ip, p.dst_ip]))
            conversations[pair] += p.length

    # Time range
    timestamps = [p.timestamp for p in packets if p.timestamp > 0]
    duration = max(timestamps) - min(timestamps) if len(timestamps) > 1 else 0

    # Bandwidth
    avg_bandwidth = total_bytes / duration if duration > 0 else 0

    return {
        "total_packets": len(packets),
        "total_bytes": total_bytes,
        "total_bytes_human": _human_size(total_bytes),
        "duration_seconds": round(duration, 2),
        "avg_bandwidth_bps": round(avg_bandwidth * 8, 2),
        "avg_bandwidth_human": _human_bitrate(avg_bandwidth * 8),
        "protocols": dict(protocols.most_common(20)),
        "top_src_ips": dict(src_ips.most_common(10)),
        "top_dst_ips": dict(dst_ips.most_common(10)),
        "top_dst_ports": {str(k): v for k, v in dst_ports.most_common(15)},
        "top_conversations": [
            {"pair": f"{p[0]} <-> {p[1]}", "bytes": b, "bytes_human": _human_size(b)}
            for p, b in sorted(conversations.items(), key=lambda x: x[1], reverse=True)[:10]
        ],
        "unique_src_ips": len(src_ips),
        "unique_dst_ips": len(dst_ips),
    }


def _human_size(size: int) -> str:
    for unit in ["B", "KB", "MB", "GB"]:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def _human_bitrate(bps: float) -> str:
    for unit in ["bps", "Kbps", "Mbps", "Gbps"]:
        if bps < 1000:
            return f"{bps:.1f} {unit}"
        bps /= 1000
    return f"{bps:.1f} Tbps"
