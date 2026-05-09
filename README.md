# Packet Tracer

Professional network packet analysis and visualization tool with an interactive graph interface, similar to Wireshark with Armitage-like visualization.

## Features

- **Passive Packet Sniffing**: Monitor all traffic on a network interface
- **Interactive Network Graph**: Visualize IP connections in real-time
- **Subnet Scanning**: ARP-based subnet discovery
- **Route Tracing**: Traceroute functionality for path analysis
- **Detailed Packet Information**: Capture and analyze:
  - Source/Destination IPs and ports
  - Protocols (TCP, UDP, ICMP, etc.)
  - Response times and TTL
  - Frame information similar to Wireshark
- **Traffic Statistics**: View top talkers and connections
- **BPF Filtering**: Use Berkeley Packet Filter expressions for selective capture

## Getting Started

### Prerequisites
- Python 3.8+
- Administrative/root privileges for packet capture
- Windows, Linux, or macOS

### Installation

1. Create virtual environment:
```bash
python -m venv .venv
.\.venv\Scripts\Activate.ps1  # Windows
source .venv/bin/activate      # Linux/Mac
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

### Running

```bash
python main.py
```

## Architecture

- `src/packet_sniffer.py`: Passive packet capture using Scapy
- `src/packet_store.py`: In-memory storage and statistics
- `src/network_graph.py`: Network topology graph using NetworkX
- `src/subnet_scanner.py`: ARP-based subnet discovery
- `src/route_tracer.py`: Traceroute implementation
- `src/gui.py`: PyQt6 GUI with interactive visualization

## Usage

1. **Select Network Interface**: Choose from available network adapters
2. **Start Capture**: Click "Start Capture" to begin sniffing
3. **View Packets**: See real-time packet table with all details
4. **Analyze Graph**: View interactive network topology with connection intensity
5. **Scan Subnets**: Discover active hosts using ARP
6. **Trace Routes**: Analyze paths to destinations
7. **Review Statistics**: Check traffic summaries and top talkers

## BPF Filter Examples

- `tcp port 80` - HTTP traffic
- `udp port 53` - DNS queries
- `ip src 192.168.1.0/24` - Specific subnet
- `tcp[tcpflags] & tcp-syn != 0` - SYN packets only
- `not arp` - Everything except ARP

## Notes

- Requires administrative/root privileges for packet capture
- Graph visualization uses Pyvis for interactive HTML rendering
- Maximum 10,000 packets stored in memory by default
- Subnet scanning may take 30+ seconds depending on subnet size

---

> Part of my security engineering portfolio at [haggath.re](https://haggath.re)
