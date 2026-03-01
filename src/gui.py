"""Main GUI application using PyQt6."""
import sys
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QTabWidget, QLabel, QComboBox, QPushButton, QTableWidget, QTableWidgetItem,
    QTextEdit, QSplitter, QStatusBar, QMessageBox, QDialog, QLineEdit, QSpinBox
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QTimer
from PyQt6.QtGui import QFont
from PyQt6.QtWebEngineWidgets import QWebEngineView
import netifaces
from datetime import datetime
import tempfile
import os

from .packet_sniffer import PacketSniffer, PacketInfo
from .packet_store import PacketStore
from .network_graph import NetworkGraph
from .subnet_scanner import SubnetScanner
from .route_tracer import RouteTracer


class SniffWorkerThread(QThread):
    """Thread for packet sniffing."""
    packet_received = pyqtSignal(PacketInfo)
    error_occurred = pyqtSignal(str)
    
    def __init__(self, interface: str, filter_expr: str = ""):
        super().__init__()
        self.interface = interface
        self.filter_expr = filter_expr
        self.sniffer = None
    
    def run(self):
        try:
            self.sniffer = PacketSniffer(self.packet_received.emit)
            self.sniffer.start_sniffing(self.interface, filter_expr=self.filter_expr)
        except Exception as e:
            self.error_occurred.emit(str(e))
    
    def stop(self):
        if self.sniffer:
            self.sniffer.stop_sniffing()


class PacketTracerGUI(QMainWindow):
    """Main application window."""
    
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Packet Tracer")
        self.setGeometry(100, 100, 1400, 900)
        
        # Initialize data structures
        self.packet_store = PacketStore()
        self.network_graph = NetworkGraph(self.packet_store)
        self.sniff_thread: SniffWorkerThread = None
        
        # Setup UI
        self._setup_ui()
        self._setup_styling()
        self.show()
    
    def _setup_ui(self):
        """Setup user interface."""
        # Create main widget
        main_widget = QWidget()
        self.setCentralWidget(main_widget)
        main_layout = QVBoxLayout()
        
        # Create control panel
        control_panel = self._create_control_panel()
        main_layout.addWidget(control_panel)
        
        # Create tabs
        tabs = QTabWidget()
        tabs.addTab(self._create_sniffer_tab(), "Packet Capture")
        tabs.addTab(self._create_graph_tab(), "Network Graph")
        tabs.addTab(self._create_scanner_tab(), "Subnet Scanner")
        tabs.addTab(self._create_tracer_tab(), "Route Tracer")
        tabs.addTab(self._create_stats_tab(), "Statistics")
        
        main_layout.addWidget(tabs)
        main_widget.setLayout(main_layout)
        
        # Status bar
        self.statusbar = QStatusBar()
        self.setStatusBar(self.statusbar)
        self.statusbar.showMessage("Ready")
    
    def _create_control_panel(self) -> QWidget:
        """Create control panel with interface selection."""
        panel = QWidget()
        layout = QHBoxLayout()
        
        layout.addWidget(QLabel("Interface:"))
        
        self.interface_combo = QComboBox()
        interfaces = self._get_network_interfaces()
        for iface in interfaces:
            self.interface_combo.addItem(iface)
        layout.addWidget(self.interface_combo)
        
        layout.addWidget(QLabel("Filter (BPF):"))
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("e.g., tcp port 80")
        self.filter_input.setMaximumWidth(200)
        layout.addWidget(self.filter_input)
        
        self.start_btn = QPushButton("Start Capture")
        self.start_btn.clicked.connect(self._start_capture)
        layout.addWidget(self.start_btn)
        
        self.stop_btn = QPushButton("Stop Capture")
        self.stop_btn.clicked.connect(self._stop_capture)
        self.stop_btn.setEnabled(False)
        layout.addWidget(self.stop_btn)
        
        self.clear_btn = QPushButton("Clear Data")
        self.clear_btn.clicked.connect(self._clear_data)
        layout.addWidget(self.clear_btn)
        
        layout.addStretch()
        
        panel.setLayout(layout)
        return panel
    
    def _create_sniffer_tab(self) -> QWidget:
        """Create packet capture tab."""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Packet table
        self.packet_table = QTableWidget()
        self.packet_table.setColumnCount(8)
        self.packet_table.setHorizontalHeaderLabels([
            "Time", "Source IP", "Dest IP", "Protocol", "Src Port", "Dst Port", "Length", "TTL"
        ])
        self.packet_table.setAlternatingRowColors(True)
        layout.addWidget(self.packet_table)
        
        # Packet details
        layout.addWidget(QLabel("Packet Details:"))
        self.packet_details = QTextEdit()
        self.packet_details.setReadOnly(True)
        self.packet_details.setMaximumHeight(150)
        layout.addWidget(self.packet_details)
        
        widget.setLayout(layout)
        return widget
    
    def _create_graph_tab(self) -> QWidget:
        """Create network graph visualization tab."""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Graph refresh controls
        controls = QHBoxLayout()
        refresh_btn = QPushButton("Refresh Graph")
        refresh_btn.clicked.connect(self._refresh_graph)
        controls.addWidget(refresh_btn)
        controls.addStretch()
        layout.addLayout(controls)
        
        # Web view for graph
        self.graph_view = QWebEngineView()
        layout.addWidget(self.graph_view)
        
        widget.setLayout(layout)
        return widget
    
    def _create_scanner_tab(self) -> QWidget:
        """Create subnet scanner tab."""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Scanner controls
        controls = QHBoxLayout()
        controls.addWidget(QLabel("Subnet (CIDR):"))
        self.scanner_input = QLineEdit()
        self.scanner_input.setPlaceholderText("e.g., 192.168.1.0/24")
        controls.addWidget(self.scanner_input)
        
        self.scan_btn = QPushButton("Scan Subnet")
        self.scan_btn.clicked.connect(self._start_scan)
        controls.addWidget(self.scan_btn)
        controls.addStretch()
        layout.addLayout(controls)
        
        # Results
        self.scanner_results = QTableWidget()
        self.scanner_results.setColumnCount(3)
        self.scanner_results.setHorizontalHeaderLabels(["IP Address", "MAC Address", "Hostname"])
        layout.addWidget(self.scanner_results)
        
        # Status
        self.scanner_status = QTextEdit()
        self.scanner_status.setReadOnly(True)
        self.scanner_status.setMaximumHeight(100)
        layout.addWidget(self.scanner_status)
        
        widget.setLayout(layout)
        return widget
    
    def _create_tracer_tab(self) -> QWidget:
        """Create route tracer tab."""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Tracer controls
        controls = QHBoxLayout()
        controls.addWidget(QLabel("Destination:"))
        self.tracer_input = QLineEdit()
        self.tracer_input.setPlaceholderText("e.g., 8.8.8.8 or google.com")
        controls.addWidget(self.tracer_input)
        
        self.trace_btn = QPushButton("Trace Route")
        self.trace_btn.clicked.connect(self._start_trace)
        controls.addWidget(self.trace_btn)
        controls.addStretch()
        layout.addLayout(controls)
        
        # Results
        self.tracer_results = QTableWidget()
        self.tracer_results.setColumnCount(4)
        self.tracer_results.setHorizontalHeaderLabels(["Hop", "Host", "IP Address", "Response Time"])
        layout.addWidget(self.tracer_results)
        
        # Status
        self.tracer_status = QTextEdit()
        self.tracer_status.setReadOnly(True)
        self.tracer_status.setMaximumHeight(100)
        layout.addWidget(self.tracer_status)
        
        widget.setLayout(layout)
        return widget
    
    def _create_stats_tab(self) -> QWidget:
        """Create statistics tab."""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Summary stats
        self.summary_text = QTextEdit()
        self.summary_text.setReadOnly(True)
        layout.addWidget(QLabel("Network Summary:"))
        layout.addWidget(self.summary_text)
        
        # Top IPs
        layout.addWidget(QLabel("Top Hosts by Traffic:"))
        self.top_hosts_table = QTableWidget()
        self.top_hosts_table.setColumnCount(3)
        self.top_hosts_table.setHorizontalHeaderLabels(["IP Address", "Packets", "Bytes"])
        layout.addWidget(self.top_hosts_table)
        
        # Top Connections
        layout.addWidget(QLabel("Top Connections:"))
        self.top_conn_table = QTableWidget()
        self.top_conn_table.setColumnCount(4)
        self.top_conn_table.setHorizontalHeaderLabels(["Source", "Destination", "Packets", "Bytes"])
        layout.addWidget(self.top_conn_table)
        
        refresh_btn = QPushButton("Refresh Statistics")
        refresh_btn.clicked.connect(self._refresh_stats)
        layout.addWidget(refresh_btn)
        
        widget.setLayout(layout)
        return widget
    
    def _start_capture(self):
        """Start packet capture."""
        interface = self.interface_combo.currentText()
        if not interface:
            QMessageBox.warning(self, "Error", "Please select an interface")
            return
        
        filter_expr = self.filter_input.text()
        
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.interface_combo.setEnabled(False)
        
        self.sniff_thread = SniffWorkerThread(interface, filter_expr)
        self.sniff_thread.packet_received.connect(self._on_packet_received)
        self.sniff_thread.error_occurred.connect(self._on_sniff_error)
        self.sniff_thread.start()
        
        self.statusbar.showMessage(f"Capturing on {interface}...")
    
    def _stop_capture(self):
        """Stop packet capture."""
        if self.sniff_thread:
            self.sniff_thread.stop()
            self.sniff_thread.wait()
        
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.interface_combo.setEnabled(True)
        self.statusbar.showMessage("Capture stopped")
    
    def _on_packet_received(self, packet: PacketInfo):
        """Handle new packet received."""
        self.packet_store.add_packet(packet)
        self._update_packet_table(packet)
        self.statusbar.showMessage(f"Packets captured: {self.packet_store.packet_count}")
    
    def _on_sniff_error(self, error: str):
        """Handle sniffing error."""
        QMessageBox.critical(self, "Capture Error", error)
        self._stop_capture()
    
    def _update_packet_table(self, packet: PacketInfo):
        """Update packet table with new packet."""
        self.packet_table.insertRow(0)
        
        items = [
            packet.timestamp.strftime("%H:%M:%S.%f")[:-3],
            packet.src_ip,
            packet.dst_ip,
            packet.protocol,
            str(packet.src_port) if packet.src_port else "-",
            str(packet.dst_port) if packet.dst_port else "-",
            str(packet.length),
            str(packet.ttl)
        ]
        
        for col, item_text in enumerate(items):
            self.packet_table.setItem(0, col, QTableWidgetItem(item_text))
        
        # Keep only last 1000 packets in view
        while self.packet_table.rowCount() > 1000:
            self.packet_table.removeRow(self.packet_table.rowCount() - 1)
    
    def _clear_data(self):
        """Clear all captured data."""
        reply = QMessageBox.question(
            self, "Clear Data",
            "Are you sure you want to clear all captured data?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.packet_store.clear()
            self.network_graph = NetworkGraph(self.packet_store)
            self.packet_table.setRowCount(0)
            self.packet_details.clear()
            self.statusbar.showMessage("Data cleared")
    
    def _refresh_graph(self):
        """Refresh network graph visualization."""
        self.network_graph.build_graph()
        self._generate_graph_html()
    
    def _generate_graph_html(self):
        """Generate and display interactive graph."""
        try:
            from pyvis.network import Network
            
            # Create network visualization
            net = Network(height="750px", directed=True, physics=True)
            
            # Add nodes
            for node, attrs in self.network_graph.get_nodes():
                title = f"IP: {node}<br>Packets sent: {attrs.get('packets_sent', 0)}<br>Packets recv: {attrs.get('packets_received', 0)}"
                size = 10 + min(50, attrs.get('packets_sent', 0) + attrs.get('packets_received', 0)) // 2
                net.add_node(node, title=title, size=size, label=node)
            
            # Add edges
            for src, dst, attrs in self.network_graph.get_edges():
                title = f"Packets: {attrs.get('packet_count', 0)}<br>Protocols: {', '.join(attrs.get('protocols', []))}"
                net.add_edge(src, dst, title=title, value=attrs.get('packet_count', 1))
            
            # Save to temp file and display
            temp_file = os.path.join(tempfile.gettempdir(), "packet_graph.html")
            net.show(temp_file)
            self.graph_view.setUrl(f"file:///{temp_file}")
            
        except Exception as e:
            QMessageBox.warning(self, "Graph Error", f"Failed to generate graph: {e}")
    
    def _start_scan(self):
        """Start subnet scanning."""
        subnet = self.scanner_input.text()
        if not subnet:
            QMessageBox.warning(self, "Error", "Please enter a subnet (CIDR notation)")
            return
        
        self.scan_btn.setEnabled(False)
        self.scanner_results.setRowCount(0)
        self.scanner_status.clear()
        
        self.scanner = SubnetScanner(self._on_scan_progress)
        self.scanner.scan_subnet(subnet)
        
        # Update results when done
        QTimer.singleShot(30000, self._update_scan_results)
    
    def _on_scan_progress(self, message: str):
        """Handle scan progress update."""
        self.scanner_status.append(message)
    
    def _update_scan_results(self):
        """Update scan results table."""
        results = self.scanner.get_results()
        self.scanner_results.setRowCount(len(results))
        
        for row, host_info in enumerate(results):
            self.scanner_results.setItem(row, 0, QTableWidgetItem(host_info["ip"]))
            self.scanner_results.setItem(row, 1, QTableWidgetItem(host_info["mac"]))
            self.scanner_results.setItem(row, 2, QTableWidgetItem(host_info["hostname"] or ""))
        
        self.scan_btn.setEnabled(True)
    
    def _start_trace(self):
        """Start route tracing."""
        dest = self.tracer_input.text()
        if not dest:
            QMessageBox.warning(self, "Error", "Please enter a destination")
            return
        
        self.trace_btn.setEnabled(False)
        self.tracer_results.setRowCount(0)
        self.tracer_status.clear()
        
        self.tracer = RouteTracer(self._on_trace_progress)
        self.tracer.trace_route(dest)
        
        # Update results when done
        QTimer.singleShot(60000, self._update_trace_results)
    
    def _on_trace_progress(self, message: str):
        """Handle trace progress update."""
        self.tracer_status.append(message)
    
    def _update_trace_results(self):
        """Update trace results table."""
        results = self.tracer.get_results()
        self.tracer_results.setRowCount(len(results))
        
        for row, hop_info in enumerate(results):
            self.tracer_results.setItem(row, 0, QTableWidgetItem(str(hop_info["hop"])))
            self.tracer_results.setItem(row, 1, QTableWidgetItem(hop_info["host"]))
            self.tracer_results.setItem(row, 2, QTableWidgetItem(hop_info["ip"]))
            
            if isinstance(hop_info.get("rtt_ms"), list):
                rtt_str = f"{hop_info['rtt_ms'][0]}ms"
            else:
                rtt_str = f"{hop_info.get('rtt_ms', 0):.2f}ms"
            self.tracer_results.setItem(row, 3, QTableWidgetItem(rtt_str))
        
        self.trace_btn.setEnabled(True)
    
    def _refresh_stats(self):
        """Refresh statistics displays."""
        summary = self.packet_store.get_summary()
        self.summary_text.setText(
            f"Total Packets: {summary['total_packets']}\n"
            f"Unique IPs: {summary['unique_ips']}\n"
            f"Total Connections: {summary['total_connections']}\n"
            f"Total Bytes: {summary['total_bytes']:,}"
        )
        
        # Top hosts
        self.network_graph.build_graph()
        top_hosts = self.network_graph.get_high_traffic_nodes(10)
        self.top_hosts_table.setRowCount(len(top_hosts))
        
        for row, (ip, packets) in enumerate(top_hosts):
            self.top_hosts_table.setItem(row, 0, QTableWidgetItem(ip))
            self.top_hosts_table.setItem(row, 1, QTableWidgetItem(str(packets)))
            self.top_hosts_table.setItem(row, 2, QTableWidgetItem("0"))  # TODO: Calculate bytes
        
        # Top connections
        top_conns = self.network_graph.get_high_traffic_connections(10)
        self.top_conn_table.setRowCount(len(top_conns))
        
        for row, (src, dst, packets) in enumerate(top_conns):
            self.top_conn_table.setItem(row, 0, QTableWidgetItem(src))
            self.top_conn_table.setItem(row, 1, QTableWidgetItem(dst))
            self.top_conn_table.setItem(row, 2, QTableWidgetItem(str(packets)))
            self.top_conn_table.setItem(row, 3, QTableWidgetItem("0"))  # TODO: Calculate bytes
    
    def _get_network_interfaces(self):
        """Get list of available network interfaces."""
        try:
            return list(netifaces.interfaces())
        except Exception:
            return []
    
    def _setup_styling(self):
        """Setup application styling."""
        font = QFont("Segoe UI", 10)
        self.setFont(font)
    
    def closeEvent(self, event):
        """Handle window close event."""
        if self.sniff_thread:
            self._stop_capture()
        event.accept()


def main():
    """Run the application."""
    app = __import__('PyQt6.QtWidgets', fromlist=['QApplication']).QApplication(sys.argv)
    window = PacketTracerGUI()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
