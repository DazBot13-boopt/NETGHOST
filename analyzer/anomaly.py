"""
NETGHOST — Anomaly Detection
Detect suspicious network patterns.
"""

from collections import Counter, defaultdict
from analyzer.protocols import PacketInfo


def detect_anomalies(packets: list[PacketInfo]) -> list[dict]:
    """Run all anomaly detection algorithms on the packet list."""
    anomalies = []
    anomalies.extend(detect_port_scan(packets))
    anomalies.extend(detect_dns_tunneling(packets))
    anomalies.extend(detect_beaconing(packets))
    anomalies.extend(detect_large_transfers(packets))
    anomalies.extend(detect_arp_spoofing(packets))
    return sorted(anomalies, key=lambda a: a.get("severity_score", 0), reverse=True)


def detect_port_scan(packets: list[PacketInfo]) -> list[dict]:
    """Detect port scanning: many different ports from one source."""
    src_ports: dict[str, set] = defaultdict(set)
    for p in packets:
        if p.protocol == "TCP" and "S" in p.flags and "A" not in p.flags:
            src_ports[p.src_ip].add(p.dst_port)

    results = []
    for ip, ports in src_ports.items():
        if len(ports) > 15:
            results.append({
                "type": "PORT_SCAN",
                "severity": "HIGH",
                "severity_score": 8,
                "source": ip,
                "detail": f"{ip} sent SYN to {len(ports)} unique ports",
                "ports_sample": sorted(list(ports))[:20],
                "recommendation": "Investigate source IP. Possible reconnaissance activity.",
            })
    return results


def detect_dns_tunneling(packets: list[PacketInfo]) -> list[dict]:
    """Detect DNS tunneling: unusually long or frequent DNS queries."""
    dns_queries: dict[str, list] = defaultdict(list)
    for p in packets:
        if p.protocol == "DNS" and "Query" in p.info:
            query = p.info.replace("DNS Query: ", "")
            dns_queries[p.src_ip].append(query)

    results = []
    for ip, queries in dns_queries.items():
        # Long subdomain names (potential data encoding)
        long_queries = [q for q in queries if len(q) > 50]
        if long_queries:
            results.append({
                "type": "DNS_TUNNELING",
                "severity": "CRITICAL",
                "severity_score": 9,
                "source": ip,
                "detail": f"{ip} sent {len(long_queries)} DNS queries with unusually long names",
                "sample": long_queries[:5],
                "recommendation": "Possible data exfiltration via DNS. Inspect query contents.",
            })

        # High-frequency DNS (beaconing via DNS)
        if len(queries) > 100:
            results.append({
                "type": "DNS_HIGH_FREQUENCY",
                "severity": "MEDIUM",
                "severity_score": 6,
                "source": ip,
                "detail": f"{ip} made {len(queries)} DNS queries (abnormally high)",
                "recommendation": "May indicate DNS-based C2 communication.",
            })
    return results


def detect_beaconing(packets: list[PacketInfo]) -> list[dict]:
    """Detect beaconing: regular-interval connections to the same destination."""
    connections: dict[tuple, list] = defaultdict(list)
    for p in packets:
        if p.protocol in ("TCP", "HTTP") and p.src_ip and p.dst_ip:
            key = (p.src_ip, p.dst_ip, p.dst_port)
            connections[key].append(p.timestamp)

    results = []
    for (src, dst, port), times in connections.items():
        if len(times) < 5:
            continue
        times.sort()
        intervals = [times[i+1] - times[i] for i in range(len(times)-1)]
        if not intervals:
            continue
        avg = sum(intervals) / len(intervals)
        if avg == 0:
            continue
        variance = sum((i - avg)**2 for i in intervals) / len(intervals)
        std_dev = variance ** 0.5
        cv = std_dev / avg if avg > 0 else float("inf")

        # Low coefficient of variation = regular interval = beaconing
        if cv < 0.3 and len(times) >= 5 and avg > 1:
            results.append({
                "type": "BEACONING",
                "severity": "HIGH",
                "severity_score": 8,
                "source": src,
                "destination": f"{dst}:{port}",
                "detail": f"{src} → {dst}:{port} every ~{avg:.1f}s ({len(times)} connections, CV={cv:.2f})",
                "recommendation": "Regular-interval connections may indicate C2 beaconing.",
            })
    return results


def detect_large_transfers(packets: list[PacketInfo]) -> list[dict]:
    """Detect unusually large data transfers."""
    transfers: dict[tuple, int] = defaultdict(int)
    for p in packets:
        if p.src_ip and p.dst_ip:
            transfers[(p.src_ip, p.dst_ip)] += p.length

    results = []
    threshold = 10 * 1024 * 1024  # 10 MB
    for (src, dst), total in transfers.items():
        if total > threshold:
            results.append({
                "type": "LARGE_TRANSFER",
                "severity": "MEDIUM",
                "severity_score": 5,
                "source": src,
                "destination": dst,
                "detail": f"{src} → {dst}: {total / (1024*1024):.1f} MB transferred",
                "recommendation": "Investigate large data transfer for potential exfiltration.",
            })
    return results


def detect_arp_spoofing(packets: list[PacketInfo]) -> list[dict]:
    """Detect ARP spoofing: multiple IPs claiming the same MAC address."""
    # For this we'd need MAC addresses; simplified detection based on ARP replies
    arp_replies: dict[str, set] = defaultdict(set)
    for p in packets:
        if p.protocol == "ARP" and "Reply" in p.info:
            arp_replies[p.src_ip].add(p.dst_ip)

    results = []
    for ip, targets in arp_replies.items():
        if len(targets) > 10:
            results.append({
                "type": "ARP_SPOOFING",
                "severity": "CRITICAL",
                "severity_score": 9,
                "source": ip,
                "detail": f"{ip} sent ARP replies to {len(targets)} different hosts",
                "recommendation": "Possible ARP spoofing / MITM attack.",
            })
    return results
