"""PCAP file load/save and CSV export."""
from typing import List, Optional
from scapy.utils import rdpcap, wrpcap
from scapy.all import Ether, IP
from packet_sniffer import PacketInfo, parse_packet
import csv


class PcapIO:
    """Handles PCAP file import/export and CSV export."""

    @staticmethod
    def load_pcap(filepath: str) -> List[PacketInfo]:
        """Load packets from a PCAP/PCAPNG file, returning parsed PacketInfo list."""
        raw_packets = rdpcap(filepath)
        results = []
        for pkt in raw_packets:
            info = parse_packet(pkt)
            if info:
                results.append(info)
        return results

    @staticmethod
    def save_pcap(filepath: str, packets: List[PacketInfo]):
        """Save captured packets to a PCAP file using their raw bytes."""
        raw = []
        for p in packets:
            if p.raw_bytes:
                try:
                    raw.append(Ether(p.raw_bytes))
                except Exception:
                    try:
                        raw.append(IP(p.raw_bytes))
                    except Exception:
                        continue
        if raw:
            wrpcap(filepath, raw)

    @staticmethod
    def export_csv(filepath: str, packets: List[PacketInfo]):
        """Export packets to CSV."""
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([
                "Timestamp", "Source IP", "Dest IP", "Protocol",
                "Src Port", "Dst Port", "Length", "TTL", "Flags", "Summary"
            ])
            for p in packets:
                writer.writerow([
                    p.timestamp.isoformat(),
                    p.src_ip, p.dst_ip, p.protocol,
                    p.src_port or "", p.dst_port or "",
                    p.length, p.ttl, p.flags, p.payload_summary
                ])
