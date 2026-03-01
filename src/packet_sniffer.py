"""Packet sniffing and capture module."""
from scapy.all import sniff, IP, TCP, UDP, ICMP
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Optional
import threading


@dataclass
class PacketInfo:
    """Container for parsed packet information."""
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    ttl: int
    length: int
    flags: str
    payload_summary: str


class PacketSniffer:
    """Manages passive packet sniffing on network interfaces."""
    
    def __init__(self, callback: Callable[[PacketInfo], None]):
        """
        Initialize sniffer with callback for packet processing.
        
        Args:
            callback: Function called with PacketInfo for each captured packet
        """
        self.callback = callback
        self.running = False
        self.thread: Optional[threading.Thread] = None
        self.packet_count = 0
    
    def start_sniffing(self, interface: str, packet_count: int = 0, 
                      filter_expr: str = ""):
        """
        Start sniffing packets on specified interface.
        
        Args:
            interface: Network interface name (e.g., 'eth0', 'wlan0')
            packet_count: Number of packets to capture (0 = infinite)
            filter_expr: BPF filter expression (e.g., 'tcp port 80')
        """
        if self.running:
            return
        
        self.running = True
        self.thread = threading.Thread(
            target=self._sniff_worker,
            args=(interface, packet_count, filter_expr),
            daemon=True
        )
        self.thread.start()
    
    def stop_sniffing(self):
        """Stop sniffing packets."""
        self.running = False
    
    def _sniff_worker(self, interface: str, packet_count: int, filter_expr: str):
        """Worker thread for packet sniffing."""
        try:
            sniff(
                iface=interface,
                prn=self._process_packet,
                count=packet_count if packet_count > 0 else 0,
                filter=filter_expr,
                store=False,
                stop_filter=lambda x: not self.running
            )
        except Exception as e:
            print(f"Sniffing error: {e}")
        finally:
            self.running = False
    
    def _process_packet(self, packet):
        """Process captured packet and invoke callback."""
        try:
            packet_info = self._parse_packet(packet)
            if packet_info:
                self.callback(packet_info)
                self.packet_count += 1
        except Exception as e:
            print(f"Packet processing error: {e}")
    
    def _parse_packet(self, packet) -> Optional[PacketInfo]:
        """Parse packet into PacketInfo structure."""
        if not packet.haslayer(IP):
            return None
        
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        ttl = ip_layer.ttl
        length = len(packet)
        
        # Determine protocol and ports
        protocol = ip_layer.proto
        src_port = None
        dst_port = None
        flags = ""
        
        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            protocol = "TCP"
            src_port = tcp_layer.sport
            dst_port = tcp_layer.dport
            flags = str(tcp_layer.flags)
        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            protocol = "UDP"
            src_port = udp_layer.sport
            dst_port = udp_layer.dport
        elif packet.haslayer(ICMP):
            protocol = "ICMP"
        else:
            protocol = f"OTHER({protocol})"
        
        payload_summary = packet.summary()
        
        return PacketInfo(
            timestamp=datetime.now(),
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            ttl=ttl,
            length=length,
            flags=flags,
            payload_summary=payload_summary
        )
