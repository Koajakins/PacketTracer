"""Entry point for Packet Tracer application."""
import sys
import os

# Add src directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from packet_sniffer import PacketSniffer, PacketInfo
from packet_store import PacketStore
from network_graph import NetworkGraph
from subnet_scanner import SubnetScanner
from route_tracer import RouteTracer
from gui import PacketTracerGUI
from PyQt6.QtWidgets import QApplication


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = PacketTracerGUI()
    window.show()
    sys.exit(app.exec())
