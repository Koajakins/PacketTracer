"""Alert and anomaly detection engine for packet analysis."""
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Set, Optional
from collections import defaultdict
from packet_sniffer import PacketInfo


SUSPICIOUS_PORTS = {
    4444, 5555, 31337, 12345, 6667, 6697,   # backdoors / IRC
    1337, 9001, 9030, 9050, 9150,             # Tor
    4443, 8443,                                # alt HTTPS often used by C2
    2222, 2323,                                # alt SSH/Telnet
}

DNS_PORT = 53
LARGE_TRANSFER_BYTES = 1_000_000    # 1 MB in a single connection window
BRUTE_FORCE_THRESHOLD = 20          # connections to same dst port in 60 s
PORT_SCAN_THRESHOLD = 15            # unique dst ports from one src in 60 s


@dataclass
class Alert:
    """A single generated alert."""
    timestamp: datetime
    severity: str          # "critical", "high", "medium", "low", "info"
    category: str          # e.g. "port_scan", "suspicious_port", ...
    source_ip: str
    dest_ip: str
    description: str
    evidence: str = ""     # supporting detail


class AlertEngine:
    """Stateful detection engine — feed packets, get alerts."""

    def __init__(self):
        self.alerts: List[Alert] = []
        # tracking state
        self._src_dst_ports: Dict[str, Dict[str, Set[int]]] = defaultdict(lambda: defaultdict(set))
        self._conn_burst: Dict[tuple, List[datetime]] = defaultdict(list)  # (src, dst, dport) -> timestamps
        self._dns_queries: Dict[str, List[datetime]] = defaultdict(list)   # src -> timestamps
        self._transfer_bytes: Dict[tuple, int] = defaultdict(int)          # (src, dst) -> bytes
        self._alerted_port_scans: Set[str] = set()
        self._alerted_brute: Set[tuple] = set()
        self._alerted_large: Set[tuple] = set()

    def analyze_packet(self, pkt: PacketInfo) -> List[Alert]:
        """Run all detection rules against a packet. Returns new alerts (if any)."""
        new_alerts: List[Alert] = []

        new_alerts += self._check_suspicious_port(pkt)
        new_alerts += self._check_port_scan(pkt)
        new_alerts += self._check_brute_force(pkt)
        new_alerts += self._check_large_transfer(pkt)
        new_alerts += self._check_dns_anomaly(pkt)
        new_alerts += self._check_icmp_anomaly(pkt)

        self.alerts.extend(new_alerts)
        return new_alerts

    def analyze_all(self, packets: List[PacketInfo]) -> List[Alert]:
        """Batch-analyze a list of packets (e.g. after loading a PCAP)."""
        self.clear()
        new = []
        for pkt in packets:
            new += self.analyze_packet(pkt)
        return new

    def clear(self):
        self.alerts.clear()
        self._src_dst_ports.clear()
        self._conn_burst.clear()
        self._dns_queries.clear()
        self._transfer_bytes.clear()
        self._alerted_port_scans.clear()
        self._alerted_brute.clear()
        self._alerted_large.clear()

    # ── Detection rules ───────────────────────────────────────────────

    def _check_suspicious_port(self, pkt: PacketInfo) -> List[Alert]:
        alerts = []
        for port in (pkt.src_port, pkt.dst_port):
            if port and port in SUSPICIOUS_PORTS:
                alerts.append(Alert(
                    timestamp=pkt.timestamp, severity="high",
                    category="suspicious_port",
                    source_ip=pkt.src_ip, dest_ip=pkt.dst_ip,
                    description=f"Traffic on suspicious port {port}",
                    evidence=f"{pkt.protocol} {pkt.src_ip}:{pkt.src_port} → {pkt.dst_ip}:{pkt.dst_port}"
                ))
        return alerts

    def _check_port_scan(self, pkt: PacketInfo) -> List[Alert]:
        if not pkt.dst_port:
            return []
        self._src_dst_ports[pkt.src_ip][pkt.dst_ip].add(pkt.dst_port)
        total_ports = set()
        for dst_ports in self._src_dst_ports[pkt.src_ip].values():
            total_ports |= dst_ports
        if len(total_ports) >= PORT_SCAN_THRESHOLD and pkt.src_ip not in self._alerted_port_scans:
            self._alerted_port_scans.add(pkt.src_ip)
            return [Alert(
                timestamp=pkt.timestamp, severity="critical",
                category="port_scan",
                source_ip=pkt.src_ip, dest_ip=pkt.dst_ip,
                description=f"Possible port scan from {pkt.src_ip} ({len(total_ports)} unique ports)",
                evidence=f"Ports: {', '.join(str(p) for p in sorted(total_ports)[:20])}"
            )]
        return []

    def _check_brute_force(self, pkt: PacketInfo) -> List[Alert]:
        if not pkt.dst_port or pkt.protocol != "TCP":
            return []
        key = (pkt.src_ip, pkt.dst_ip, pkt.dst_port)
        now = pkt.timestamp
        self._conn_burst[key].append(now)
        # keep only last 60 seconds
        cutoff = now - timedelta(seconds=60)
        self._conn_burst[key] = [t for t in self._conn_burst[key] if t >= cutoff]
        if len(self._conn_burst[key]) >= BRUTE_FORCE_THRESHOLD and key not in self._alerted_brute:
            self._alerted_brute.add(key)
            return [Alert(
                timestamp=pkt.timestamp, severity="high",
                category="brute_force",
                source_ip=pkt.src_ip, dest_ip=pkt.dst_ip,
                description=f"Possible brute-force: {len(self._conn_burst[key])} connections to {pkt.dst_ip}:{pkt.dst_port} in 60 s",
                evidence=f"Service: {pkt.dst_port}/tcp"
            )]
        return []

    def _check_large_transfer(self, pkt: PacketInfo) -> List[Alert]:
        key = (pkt.src_ip, pkt.dst_ip)
        self._transfer_bytes[key] += pkt.length
        if self._transfer_bytes[key] >= LARGE_TRANSFER_BYTES and key not in self._alerted_large:
            self._alerted_large.add(key)
            mb = self._transfer_bytes[key] / (1024 * 1024)
            return [Alert(
                timestamp=pkt.timestamp, severity="medium",
                category="large_transfer",
                source_ip=pkt.src_ip, dest_ip=pkt.dst_ip,
                description=f"Large data transfer: {mb:.1f} MB from {pkt.src_ip} → {pkt.dst_ip}",
                evidence=f"{self._transfer_bytes[key]:,} bytes total"
            )]
        return []

    def _check_dns_anomaly(self, pkt: PacketInfo) -> List[Alert]:
        if pkt.dst_port != DNS_PORT and pkt.src_port != DNS_PORT:
            return []
        alerts = []
        # DNS on non-standard source: possible DNS tunnelling
        if pkt.dst_port == DNS_PORT and pkt.length > 512:
            alerts.append(Alert(
                timestamp=pkt.timestamp, severity="medium",
                category="dns_anomaly",
                source_ip=pkt.src_ip, dest_ip=pkt.dst_ip,
                description=f"Oversized DNS packet ({pkt.length} bytes) — possible DNS tunnelling",
                evidence=f"{pkt.protocol} len={pkt.length}"
            ))
        # High-frequency DNS from one source
        self._dns_queries[pkt.src_ip].append(pkt.timestamp)
        cutoff = pkt.timestamp - timedelta(seconds=10)
        self._dns_queries[pkt.src_ip] = [t for t in self._dns_queries[pkt.src_ip] if t >= cutoff]
        if len(self._dns_queries[pkt.src_ip]) > 50:
            alerts.append(Alert(
                timestamp=pkt.timestamp, severity="medium",
                category="dns_flood",
                source_ip=pkt.src_ip, dest_ip=pkt.dst_ip,
                description=f"High DNS query rate from {pkt.src_ip}: {len(self._dns_queries[pkt.src_ip])} in 10 s",
            ))
            self._dns_queries[pkt.src_ip] = []  # reset to avoid spamming
        return alerts

    def _check_icmp_anomaly(self, pkt: PacketInfo) -> List[Alert]:
        if pkt.protocol != "ICMP":
            return []
        if pkt.length > 1000:
            return [Alert(
                timestamp=pkt.timestamp, severity="medium",
                category="icmp_anomaly",
                source_ip=pkt.src_ip, dest_ip=pkt.dst_ip,
                description=f"Large ICMP packet ({pkt.length} bytes) — possible ICMP tunnel or exfiltration",
                evidence=f"ICMP len={pkt.length}"
            )]
        return []
