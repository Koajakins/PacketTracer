"""Network graph management and visualization."""
import networkx as nx
from typing import Dict, Set, List, Tuple
from datetime import datetime
from packet_store import PacketStore


class NetworkGraph:
    """Manages network topology as a directed graph."""
    
    def __init__(self, packet_store: PacketStore):
        """
        Initialize network graph.
        
        Args:
            packet_store: PacketStore instance for data
        """
        self.packet_store = packet_store
        self.graph = nx.DiGraph()
    
    def build_graph(self):
        """Build graph from packet store connections."""
        self.graph.clear()
        
        # Add nodes for each unique IP
        for ip in self.packet_store.unique_ips:
            stats = self.packet_store.get_stats_for_ip(ip)
            self.graph.add_node(
                ip,
                first_seen=stats["first_seen"],
                last_seen=stats["last_seen"],
                outgoing=stats["outgoing_connections"],
                incoming=stats["incoming_connections"],
                packets_sent=stats["total_packets_sent"],
                packets_received=stats["total_packets_received"],
                bytes_sent=stats["total_bytes_sent"],
                bytes_received=stats["total_bytes_received"],
            )
        
        # Add edges for each connection
        for (src, dst), conn_stats in self.packet_store.connections.items():
            self.graph.add_edge(
                src,
                dst,
                weight=conn_stats.packet_count,
                bytes=conn_stats.total_bytes,
                protocols=list(conn_stats.protocols),
                ports=list(conn_stats.ports),
                last_seen=conn_stats.last_seen,
                packet_count=conn_stats.packet_count,
            )
    
    def get_nodes(self) -> List[Tuple[str, Dict]]:
        """Get list of all nodes with attributes."""
        return list(self.graph.nodes(data=True))
    
    def get_edges(self) -> List[Tuple[str, str, Dict]]:
        """Get list of all edges with attributes."""
        return list(self.graph.edges(data=True))
    
    def get_neighbors(self, ip: str) -> Dict[str, List[str]]:
        """Get incoming and outgoing neighbors of an IP."""
        return {
            "outgoing": list(self.graph.successors(ip)),
            "incoming": list(self.graph.predecessors(ip))
        }
    
    def get_degree_centrality(self) -> Dict[str, float]:
        """Get degree centrality for each node."""
        return nx.degree_centrality(self.graph)
    
    def get_high_traffic_nodes(self, top_n: int = 10) -> List[Tuple[str, int]]:
        """Get nodes with highest packet volume."""
        nodes = [
            (node, data.get("packets_sent", 0) + data.get("packets_received", 0))
            for node, data in self.graph.nodes(data=True)
        ]
        return sorted(nodes, key=lambda x: x[1], reverse=True)[:top_n]
    
    def get_high_traffic_connections(self, top_n: int = 10) -> List[Tuple[str, str, int]]:
        """Get connections with highest packet volume."""
        edges = [
            (src, dst, data.get("packet_count", 0))
            for src, dst, data in self.graph.edges(data=True)
        ]
        return sorted(edges, key=lambda x: x[2], reverse=True)[:top_n]
    
    def get_spring_positions(self, k: float = 2.5, seed: int = 42) -> Dict:
        """Return spring-layout positions keyed by node IP, values are (x, y) in [-1, 1]."""
        if not self.graph.nodes:
            return {}
        return nx.spring_layout(self.graph, k=k, seed=seed)

    def export_to_json(self) -> Dict:
        """Export graph as JSON-serializable format."""
        return nx.node_link_data(self.graph)
