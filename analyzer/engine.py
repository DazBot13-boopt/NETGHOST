"""
NETGHOST — Core PCAP Analysis Engine
Reads PCAP files and runs all analysis modules.
"""

import os
import time
import uuid
from scapy.all import rdpcap, PcapReader
from analyzer.protocols import dissect_packet, PacketInfo
from analyzer.stats import compute_stats
from analyzer.anomaly import detect_anomalies
from analyzer.timeline import build_timeline


def analyze_pcap(filepath: str) -> dict:
    """Full analysis of a PCAP file."""
    analysis_id = str(uuid.uuid4())[:8]
    start = time.time()

    if not os.path.exists(filepath):
        return {"error": f"File not found: {filepath}", "analysis_id": analysis_id}

    # Parse packets
    packets_raw = rdpcap(filepath)
    packets: list[PacketInfo] = []
    for pkt in packets_raw:
        try:
            info = dissect_packet(pkt)
            packets.append(info)
        except Exception:
            continue

    # Run analysis modules
    stats = compute_stats(packets)
    anomalies = detect_anomalies(packets)
    timeline_events = build_timeline(packets)
    elapsed = time.time() - start

    return {
        "analysis_id": analysis_id,
        "filename": os.path.basename(filepath),
        "filesize": os.path.getsize(filepath),
        "filesize_human": _human_size(os.path.getsize(filepath)),
        "analysis_time": round(elapsed, 2),
        "timestamp": time.time(),
        "stats": stats,
        "anomalies": anomalies,
        "anomaly_count": len(anomalies),
        "timeline": timeline_events,
        "packets_sample": [p.to_dict() for p in packets[:100]],
        "total_packets": len(packets),
    }


def analyze_live_sample() -> dict:
    """Generate and analyze a sample capture for demo purposes."""
    from samples.generate_sample import generate_sample_pcap
    sample_path = generate_sample_pcap()
    return analyze_pcap(sample_path)


def _human_size(size: int) -> str:
    for unit in ["B", "KB", "MB", "GB"]:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"
