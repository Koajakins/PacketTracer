# Project Instructions - Packet Tracer

## Language / Runtime
Python 3.8+

## Project Overview
Network packet analysis and visualization tool combining passive sniffing (Wireshark-style) with interactive graph visualization (Armitage-style).

## Structure
- `src/` — source code
  - `gui.py` — PyQt6 main application window
  - `packet_sniffer.py` — Scapy-based packet capture
  - `packet_store.py` — In-memory packet storage and statistics
  - `network_graph.py` — NetworkX graph management with Pyvis visualization
  - `subnet_scanner.py` — ARP-based subnet discovery
  - `route_tracer.py` — Traceroute implementation
- `main.py` — application entry point
- `requirements.txt` — dependencies
- `tests/` — test files

## Key Dependencies
- `scapy` — packet manipulation and capture
- `PyQt6` — GUI framework
- `networkx` — graph data structure
- `pyvis` — interactive network visualization
- `netifaces` — network interface detection

## Running
```bash
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py
```

## Requirements
- Windows/Linux/macOS
- Administrator/root privileges for packet capture
- Python 3.8+

## Conventions
- Use a virtual environment (`.venv/`)
- Multi-threaded for UI responsiveness
- Async packet capture in separate threads
- Keep functions small and focused
