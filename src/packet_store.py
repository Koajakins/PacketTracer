"""Data storage and management for captured packets."""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Set, Optional
from collections import defaultdict
from .packet_sniffer import PacketInfo


@dataclass
class ConnectionStats:
    """Statistics for a connection between two hosts."""
    src_ip: str
    dst_ip: str
    packets: List[PacketInfo] = field(default_factory=list)
    total_bytes: int = 0
    protocols: Set[str] = field(default_factory=set)
    ports: Set[int] = field(default_factory=set)
    last_seen: Optional[datetime] = None
    
    def add_packet(self, packet: PacketInfo):
        """Add packet to connection stats."""
        self.packets.append(packet)
        self.total_bytes += packet.length
        self.protocols.add(packet.protocol)
        if packet.dst_port:
            self.ports.add(packet.dst_port)
        self.last_seen = packet.timestamp
    
    @property
    def packet_count(self) -> int:
        return len(self.packets)


class PacketStore:
    """Stores and manages captured packet data."""
    
    def __init__(self, max_packets: int = 10000):
        """
        Initialize packet store.
        
        Args:
            max_packets: Maximum packets to store in memory
        """
        self.max_packets = max_packets
        self.packets: List[PacketInfo] = []
        self.connections: Dict[tuple, ConnectionStats] = {}
        self.unique_ips: Set[str] = set()
        self.ip_first_seen: Dict[str, datetime] = {}
        self.ip_last_seen: Dict[str, datetime] = {}
    
    def add_packet(self, packet: PacketInfo):
        """Add captured packet to store."""
        if len(self.packets) >= self.max_packets:
            self.packets.pop(0)
        
        self.packets.append(packet)
        
        # Track unique IPs
        for ip in [packet.src_ip, packet.dst_ip]:
            if ip not in self.unique_ips:
                self.unique_ips.add(ip)
                self.ip_first_seen[ip] = packet.timestamp
            self.ip_last_seen[ip] = packet.timestamp
        
        # Track connections
        conn_key = (packet.src_ip, packet.dst_ip)
        if conn_key not in self.connections:
            self.connections[conn_key] = ConnectionStats(
                src_ip=packet.src_ip,
                dst_ip=packet.dst_ip
            )
        self.connections[conn_key].add_packet(packet)
    
    def get_packets(self, src_ip: Optional[str] = None, 
                   dst_ip: Optional[str] = None) -> List[PacketInfo]:
        """Get packets filtered by source/destination IP."""
        result = self.packets
        
        if src_ip:
            result = [p for p in result if p.src_ip == src_ip]
        if dst_ip:
            result = [p for p in result if p.dst_ip == dst_ip]
        
        return result
    
    def get_stats_for_ip(self, ip: str) -> Dict:
        """Get statistics for a specific IP address."""
        outgoing = [c for c in self.connections.values() if c.src_ip == ip]
        incoming = [c for c in self.connections.values() if c.dst_ip == ip]
        
        return {
            "ip": ip,
            "first_seen": self.ip_first_seen.get(ip),
            "last_seen": self.ip_last_seen.get(ip),
            "outgoing_connections": len(outgoing),
            "incoming_connections": len(incoming),
            "total_packets_sent": sum(c.packet_count for c in outgoing),
            "total_packets_received": sum(c.packet_count for c in incoming),
            "total_bytes_sent": sum(c.total_bytes for c in outgoing),
            "total_bytes_received": sum(c.total_bytes for c in incoming),
        }
    
    def clear(self):
        """Clear all stored data."""
        self.packets.clear()
        self.connections.clear()
        self.unique_ips.clear()
        self.ip_first_seen.clear()
        self.ip_last_seen.clear()
    
    def get_summary(self) -> Dict:
        """Get overall traffic summary."""
        return {
            "total_packets": len(self.packets),
            "unique_ips": len(self.unique_ips),
            "total_connections": len(self.connections),
            "total_bytes": sum(p.length for p in self.packets)
        }
