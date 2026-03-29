"""Main GUI application using PyQt6."""
import sys
import webbrowser
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QTabWidget, QLabel, QComboBox, QPushButton, QTableWidget, QTableWidgetItem,
    QTextEdit, QSplitter, QStatusBar, QMessageBox, QDialog, QLineEdit, QSpinBox,
    QTreeWidget, QTreeWidgetItem,
    QGraphicsItem, QGraphicsView, QGraphicsScene,
    QFileDialog, QHeaderView, QProgressBar
)
from typing import Optional, List
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QTimer, QRectF, QPointF
from PyQt6.QtGui import QFont, QPen, QBrush, QColor, QPainter, QPainterPath, QPolygonF
import netifaces
from datetime import datetime
import tempfile
import os

from packet_sniffer import PacketSniffer, PacketInfo
from packet_store import PacketStore
from network_graph import NetworkGraph
from subnet_scanner import SubnetScanner
from route_tracer import RouteTracer
from pcap_io import PcapIO
from port_scanner import PortScanner, PortResult, COMMON_PORTS
from alert_engine import AlertEngine, Alert
from ir_timeline import IRTimeline, IREvent
from memory_analyzer import MemoryAnalyzer, FileAnalysisResult

# Protocol → row background color
PROTOCOL_COLORS = {
    "TCP": QColor(228, 255, 199),    # light green
    "UDP": QColor(218, 238, 255),     # light blue
    "ICMP": QColor(252, 224, 255),   # light purple
    "DNS": QColor(255, 247, 204),    # light yellow
}


class HostsGraphicsView(QGraphicsView):
    """QGraphicsView with scroll-wheel zoom and middle-button pan."""

    def wheelEvent(self, event):
        factor = 1.15 if event.angleDelta().y() > 0 else 1 / 1.15
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.scale(factor, factor)


class HostNode(QGraphicsItem):
    """Armitage-style host node: coloured header + monitor icon + IP + traffic."""

    W, H = 90, 68

    _COLOR_LOCAL    = QColor("#00b894")
    _COLOR_GATEWAY  = QColor("#e17055")
    _COLOR_EXTERNAL = QColor("#6c5ce7")
    _COLOR_LOOPBACK = QColor("#636e72")

    def __init__(self, ip: str, attrs: dict):
        super().__init__()
        self.ip = ip
        self.attrs = attrs
        self._edges: list = []
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsMovable)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemSendsGeometryChanges)
        self.setAcceptHoverEvents(True)
        self.setToolTip(ip)
        self._color = self._classify(ip)

    def add_edge(self, edge: 'ConnectionEdge'):
        self._edges.append(edge)

    def itemChange(self, change, value):
        if change == QGraphicsItem.GraphicsItemChange.ItemPositionHasChanged:
            for edge in self._edges:
                edge.prepareGeometryChange()
                edge.update()
        return super().itemChange(change, value)

    def _classify(self, ip: str) -> QColor:
        if ip.startswith("127.") or ip == "::1":
            return self._COLOR_LOOPBACK
        parts = ip.split(".")
        if len(parts) != 4:
            return self._COLOR_EXTERNAL
        try:
            a, b, d = int(parts[0]), int(parts[1]), int(parts[3])
        except ValueError:
            return self._COLOR_EXTERNAL
        if d in (1, 254):
            return self._COLOR_GATEWAY
        if a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168):
            return self._COLOR_LOCAL
        return self._COLOR_EXTERNAL

    def boundingRect(self) -> QRectF:
        return QRectF(-(self.W / 2) - 3, -(self.H / 2) - 3, self.W + 6, self.H + 6)

    def paint(self, painter: QPainter, _option, _widget):
        w, h = self.W, self.H
        hw, hh = w / 2, h / 2

        # Drop shadow
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QBrush(QColor(0, 0, 0, 60)))
        painter.drawRoundedRect(QRectF(-hw + 3, -hh + 3, w, h), 8, 8)

        # Body
        body_color = QColor("#2d3f5e") if self.isSelected() else QColor("#1e2d4a")
        border_color = self._color.lighter(140) if self.isSelected() else self._color
        painter.setPen(QPen(border_color, 2))
        painter.setBrush(QBrush(body_color))
        painter.drawRoundedRect(QRectF(-hw, -hh, w, h), 8, 8)

        # Coloured header strip (clipped to rounded top)
        header_h = 22
        clip = QPainterPath()
        clip.addRoundedRect(QRectF(-hw, -hh, w, h), 8, 8)
        painter.setClipPath(clip)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QBrush(self._color))
        painter.drawRect(QRectF(-hw, -hh, w, header_h))
        painter.setClipping(False)

        # Monitor icon in header (white lines)
        painter.setPen(QPen(QColor(255, 255, 255, 210), 1))
        cx, cy = -16.0, -hh + header_h / 2
        painter.drawRect(QRectF(cx - 6, cy - 5, 12, 8))   # screen
        painter.drawLine(QPointF(cx, cy + 3), QPointF(cx, cy + 6))   # stand
        painter.drawLine(QPointF(cx - 4, cy + 6), QPointF(cx + 4, cy + 6))  # base

        # IP address
        painter.setPen(QPen(QColor(210, 225, 255)))
        painter.setFont(QFont("Courier New", 8, QFont.Weight.Bold))
        painter.drawText(QRectF(-hw + 2, -hh + header_h + 3, w - 4, 16),
                         Qt.AlignmentFlag.AlignCenter, self.ip)

        # Traffic counters  ↑sent  ↓recv
        sent = self.attrs.get("packets_sent", 0)
        recv = self.attrs.get("packets_received", 0)
        painter.setPen(QPen(QColor(140, 165, 200)))
        painter.setFont(QFont("Segoe UI", 7))
        painter.drawText(QRectF(-hw + 2, -hh + header_h + 21, w - 4, 14),
                         Qt.AlignmentFlag.AlignCenter, f"\u2191{sent}  \u2193{recv}")


class ConnectionEdge(QGraphicsItem):
    """Directed edge that tracks its endpoint nodes so it redraws when they move."""

    def __init__(self, src_node: 'HostNode', dst_node: 'HostNode', packet_count: int = 1):
        super().__init__()
        self._src_node = src_node
        self._dst_node = dst_node
        self._count = packet_count
        self.setZValue(-1)
        src_node.add_edge(self)
        dst_node.add_edge(self)

    def _pts(self):
        return self._src_node.pos(), self._dst_node.pos()

    def boundingRect(self) -> QRectF:
        src, dst = self._pts()
        x0 = min(src.x(), dst.x()) - 8
        y0 = min(src.y(), dst.y()) - 8
        x1 = max(src.x(), dst.x()) + 8
        y1 = max(src.y(), dst.y()) + 8
        return QRectF(x0, y0, x1 - x0, y1 - y0)

    def paint(self, painter: QPainter, _option, _widget):
        src, dst = self._pts()
        dx = dst.x() - src.x()
        dy = dst.y() - src.y()
        length = (dx * dx + dy * dy) ** 0.5
        if length < 1:
            return

        width = min(3, 1 + self._count // 15)
        alpha = min(180, 60 + self._count * 4)
        color = QColor(160, 200, 255, alpha)

        painter.setPen(QPen(color, width))
        painter.drawLine(src, dst)

        # Arrowhead inset from destination centre
        ndx, ndy = dx / length, dy / length
        tip = QPointF(dst.x() - ndx * 48, dst.y() - ndy * 48)
        sz = 7.0
        px, py = -ndy * sz / 2, ndx * sz / 2
        poly = QPolygonF([
            tip,
            QPointF(tip.x() - ndx * sz + px, tip.y() - ndy * sz + py),
            QPointF(tip.x() - ndx * sz - px, tip.y() - ndy * sz - py),
        ])
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QBrush(color))
        painter.drawPolygon(poly)


class DnsResolverThread(QThread):
    """Resolves hostnames for web-connected IPs without blocking the UI."""
    resolved = pyqtSignal(str, list)  # (host_ip, [(remote_ip, hostname, ports_str), ...])

    def __init__(self, host_ip: str, web_conns: list):
        super().__init__()
        self._host_ip = host_ip
        self._web_conns = web_conns  # [(remote_ip, frozenset_of_ports), ...]

    def run(self):
        import socket
        results = []
        for remote_ip, ports in self._web_conns:
            try:
                hostname = socket.gethostbyaddr(remote_ip)[0]
            except Exception:
                hostname = remote_ip
            ports_str = "/".join(str(p) for p in sorted(ports))
            results.append((remote_ip, hostname, ports_str))
        self.resolved.emit(self._host_ip, results)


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


class PortScanWorkerThread(QThread):
    """Thread for port scanning."""
    progress = pyqtSignal(str)
    finished = pyqtSignal()

    def __init__(self, target: str, ports: list, timeout: float, grab_banner: bool):
        super().__init__()
        self.target = target
        self.ports = ports
        self.timeout = timeout
        self.grab_banner = grab_banner
        self.scanner: Optional[PortScanner] = None

    def run(self):
        self.scanner = PortScanner(self._emit)
        self.scanner.scan(self.target, self.ports, self.timeout, self.grab_banner)
        # wait for scanner thread to finish
        if self.scanner._thread:
            self.scanner._thread.join()
        self.finished.emit()

    def _emit(self, msg):
        self.progress.emit(msg)

    def stop(self):
        if self.scanner:
            self.scanner.stop()

    def get_results(self):
        return self.scanner.get_results() if self.scanner else []

    def get_open_ports(self):
        return self.scanner.get_open_ports() if self.scanner else []


class MemoryAnalysisThread(QThread):
    """Thread for memory/file analysis."""
    progress = pyqtSignal(str)
    finished = pyqtSignal()

    def __init__(self, filepath: str):
        super().__init__()
        self.filepath = filepath
        self.analyzer: Optional[MemoryAnalyzer] = None

    def run(self):
        self.analyzer = MemoryAnalyzer(self._emit)
        self.analyzer.analyze(self.filepath)
        if self.analyzer._thread:
            self.analyzer._thread.join()
        self.finished.emit()

    def _emit(self, msg):
        self.progress.emit(msg)

    def get_result(self) -> Optional[FileAnalysisResult]:
        return self.analyzer.result if self.analyzer else None


class PacketTracerGUI(QMainWindow):
    """Main application window."""
    
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Packet Tracer")
        self.setGeometry(100, 100, 1400, 900)
        
        # Initialize data structures
        self.packet_store = PacketStore()
        self.network_graph = NetworkGraph(self.packet_store)
        self.alert_engine = AlertEngine()
        self.ir_timeline = IRTimeline()
        self.sniff_thread: Optional[SniffWorkerThread] = None
        self._port_scan_thread: Optional[PortScanWorkerThread] = None
        self._mem_thread: Optional[MemoryAnalysisThread] = None
        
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
        tabs.addTab(self._create_hosts_tab(), "Hosts")
        tabs.addTab(self._create_port_scanner_tab(), "Port Scanner")
        tabs.addTab(self._create_alerts_tab(), "Alerts")
        tabs.addTab(self._create_timeline_tab(), "IR Timeline")
        tabs.addTab(self._create_memory_tab(), "Memory Analysis")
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
        self.interface_combo.setMinimumWidth(250)
        interfaces = self._get_network_interfaces()
        for label, name in interfaces:
            self.interface_combo.addItem(label, name)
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

        # Separator
        sep = QLabel("|")
        sep.setStyleSheet("color: #666; margin: 0 4px;")
        layout.addWidget(sep)

        load_pcap_btn = QPushButton("Load PCAP")
        load_pcap_btn.clicked.connect(self._load_pcap)
        layout.addWidget(load_pcap_btn)

        save_pcap_btn = QPushButton("Save PCAP")
        save_pcap_btn.clicked.connect(self._save_pcap)
        layout.addWidget(save_pcap_btn)

        export_csv_btn = QPushButton("Export CSV")
        export_csv_btn.clicked.connect(self._export_csv)
        layout.addWidget(export_csv_btn)

        layout.addStretch()
        
        panel.setLayout(layout)
        return panel
    
    def _create_sniffer_tab(self) -> QWidget:
        """Create packet capture tab with Wireshark-style three-pane layout."""
        widget = QWidget()
        layout = QVBoxLayout()
        layout.setContentsMargins(0, 0, 0, 0)

        # Search / filter bar
        search_bar = QHBoxLayout()
        search_bar.setContentsMargins(6, 4, 6, 4)
        search_bar.addWidget(QLabel("Filter:"))
        self.packet_search = QLineEdit()
        self.packet_search.setPlaceholderText("Search packets (IP, protocol, port, flags, summary)...")
        self.packet_search.textChanged.connect(self._filter_packets)
        search_bar.addWidget(self.packet_search)
        clear_filter_btn = QPushButton("Clear")
        clear_filter_btn.setMaximumWidth(60)
        clear_filter_btn.clicked.connect(lambda: self.packet_search.clear())
        search_bar.addWidget(clear_filter_btn)
        layout.addLayout(search_bar)

        splitter = QSplitter(Qt.Orientation.Vertical)

        # Top pane: packet list
        self.packet_table = QTableWidget()
        self.packet_table.setColumnCount(8)
        self.packet_table.setHorizontalHeaderLabels([
            "Time", "Source IP", "Dest IP", "Protocol", "Src Port", "Dst Port", "Length", "TTL"
        ])
        self.packet_table.setAlternatingRowColors(True)
        self.packet_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.packet_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.packet_table.cellClicked.connect(self._on_packet_selected)
        splitter.addWidget(self.packet_table)

        # Middle pane: protocol detail tree
        self.detail_tree = QTreeWidget()
        self.detail_tree.setHeaderHidden(True)
        self.detail_tree.setColumnCount(1)
        splitter.addWidget(self.detail_tree)

        # Bottom pane: hex dump
        self.hex_view = QTextEdit()
        self.hex_view.setReadOnly(True)
        self.hex_view.setFont(QFont("Courier New", 9))
        splitter.addWidget(self.hex_view)

        splitter.setSizes([400, 300, 200])
        layout.addWidget(splitter)
        widget.setLayout(layout)
        return widget
    
    def _create_graph_tab(self) -> QWidget:
        """Create network graph visualization tab."""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Graph refresh controls
        controls = QHBoxLayout()
        refresh_btn = QPushButton("Refresh & Open Graph in Browser")
        refresh_btn.clicked.connect(self._refresh_graph)
        controls.addWidget(refresh_btn)
        
        info_label = QLabel("Graph opens in your default web browser")
        controls.addWidget(info_label)
        controls.addStretch()
        layout.addLayout(controls)
        
        # Graph stats
        self.graph_stats = QTextEdit()
        self.graph_stats.setReadOnly(True)
        layout.addWidget(QLabel("Graph Statistics:"))
        layout.addWidget(self.graph_stats)
        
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

    def _create_hosts_tab(self) -> QWidget:
        """Armitage-style host canvas with spring-layout nodes and connection edges."""
        widget = QWidget()
        layout = QVBoxLayout()
        layout.setContentsMargins(0, 0, 0, 0)

        # Toolbar
        toolbar = QHBoxLayout()
        toolbar.setContentsMargins(6, 4, 6, 4)
        refresh_btn = QPushButton("Refresh Hosts")
        refresh_btn.clicked.connect(self._refresh_hosts_view)
        toolbar.addWidget(refresh_btn)
        legend = QLabel(
            "&nbsp;&nbsp;"
            "<font color='#00b894'>&#9632;</font> Local &nbsp;"
            "<font color='#e17055'>&#9632;</font> Gateway &nbsp;"
            "<font color='#6c5ce7'>&#9632;</font> External &nbsp;"
            "<font color='#636e72'>&#9632;</font> Loopback"
        )
        legend.setTextFormat(Qt.TextFormat.RichText)
        toolbar.addWidget(legend)
        toolbar.addStretch()
        layout.addLayout(toolbar)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        # Canvas
        self.hosts_scene = QGraphicsScene()
        self.hosts_scene.setBackgroundBrush(QBrush(QColor("#0d1117")))
        self.hosts_canvas = HostsGraphicsView(self.hosts_scene)
        self.hosts_canvas.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.hosts_canvas.setDragMode(QGraphicsView.DragMode.RubberBandDrag)
        self.hosts_scene.selectionChanged.connect(self._on_host_selected)
        splitter.addWidget(self.hosts_canvas)

        # Sidebar
        self.host_detail = QTextEdit()
        self.host_detail.setReadOnly(True)
        self.host_detail.setMaximumWidth(230)
        self.host_detail.setPlaceholderText("Click a host node to see details")
        splitter.addWidget(self.host_detail)
        splitter.setSizes([780, 230])

        layout.addWidget(splitter)
        widget.setLayout(layout)
        return widget

    # ── Port Scanner tab ────────────────────────────────────────────

    def _create_port_scanner_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout()

        controls = QHBoxLayout()
        controls.addWidget(QLabel("Target:"))
        self.portscan_target = QLineEdit()
        self.portscan_target.setPlaceholderText("IP or hostname (e.g., 192.168.1.1)")
        controls.addWidget(self.portscan_target)
        controls.addWidget(QLabel("Ports:"))
        self.portscan_ports = QLineEdit()
        self.portscan_ports.setPlaceholderText("e.g. 22,80,443 or 1-1024 (blank=common)")
        self.portscan_ports.setMaximumWidth(220)
        controls.addWidget(self.portscan_ports)
        controls.addWidget(QLabel("Timeout:"))
        self.portscan_timeout = QSpinBox()
        self.portscan_timeout.setRange(1, 30)
        self.portscan_timeout.setValue(2)
        self.portscan_timeout.setSuffix("s")
        controls.addWidget(self.portscan_timeout)
        self.portscan_btn = QPushButton("Scan")
        self.portscan_btn.clicked.connect(self._start_port_scan)
        controls.addWidget(self.portscan_btn)
        self.portscan_stop_btn = QPushButton("Stop")
        self.portscan_stop_btn.clicked.connect(self._stop_port_scan)
        self.portscan_stop_btn.setEnabled(False)
        controls.addWidget(self.portscan_stop_btn)
        controls.addStretch()
        layout.addLayout(controls)

        self.portscan_table = QTableWidget()
        self.portscan_table.setColumnCount(5)
        self.portscan_table.setHorizontalHeaderLabels(["Port", "State", "Service", "Banner", "Scan Type"])
        self.portscan_table.setAlternatingRowColors(True)
        self.portscan_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.portscan_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        layout.addWidget(self.portscan_table)

        self.portscan_log = QTextEdit()
        self.portscan_log.setReadOnly(True)
        self.portscan_log.setMaximumHeight(120)
        layout.addWidget(self.portscan_log)

        widget.setLayout(layout)
        return widget

    def _parse_port_spec(self, text: str) -> list:
        """Parse a port specification like '22,80,443' or '1-1024' into a list of ints."""
        text = text.strip()
        if not text:
            return COMMON_PORTS
        ports = []
        for part in text.split(","):
            part = part.strip()
            if "-" in part:
                lo, hi = part.split("-", 1)
                ports.extend(range(int(lo), int(hi) + 1))
            else:
                ports.append(int(part))
        return sorted(set(ports))

    def _start_port_scan(self):
        target = self.portscan_target.text().strip()
        if not target:
            QMessageBox.warning(self, "Error", "Enter a target IP or hostname")
            return
        ports = self._parse_port_spec(self.portscan_ports.text())
        timeout = self.portscan_timeout.value()
        self.portscan_btn.setEnabled(False)
        self.portscan_stop_btn.setEnabled(True)
        self.portscan_table.setRowCount(0)
        self.portscan_log.clear()

        self._port_scan_thread = PortScanWorkerThread(target, ports, timeout, True)
        self._port_scan_thread.progress.connect(self._on_portscan_progress)
        self._port_scan_thread.finished.connect(self._on_portscan_finished)
        self._port_scan_thread.start()

    def _stop_port_scan(self):
        if self._port_scan_thread:
            self._port_scan_thread.stop()

    def _on_portscan_progress(self, msg: str):
        self.portscan_log.append(msg)

    def _on_portscan_finished(self):
        results = self._port_scan_thread.get_results() if self._port_scan_thread else []
        # Show only open + filtered (skip thousands of closed)
        show = [r for r in results if r.state != "closed"]
        self.portscan_table.setRowCount(len(show))
        for row, r in enumerate(show):
            self.portscan_table.setItem(row, 0, QTableWidgetItem(str(r.port)))
            state_item = QTableWidgetItem(r.state)
            if r.state == "open":
                state_item.setBackground(QColor(200, 255, 200))
            elif r.state == "filtered":
                state_item.setBackground(QColor(255, 255, 200))
            self.portscan_table.setItem(row, 1, state_item)
            self.portscan_table.setItem(row, 2, QTableWidgetItem(r.service))
            self.portscan_table.setItem(row, 3, QTableWidgetItem(r.banner))
            self.portscan_table.setItem(row, 4, QTableWidgetItem(r.scan_type))

        # Add port scan results as IR timeline events
        open_ports = self._port_scan_thread.get_open_ports() if self._port_scan_thread else []
        if open_ports:
            target = self.portscan_target.text().strip()
            self.ir_timeline.add_event(IREvent(
                timestamp=datetime.now(), event_type="scan", severity="info",
                summary=f"Port scan on {target}: {len(open_ports)} open ports",
                detail=", ".join(f"{r.port}/{r.service}" for r in open_ports),
                dest_ip=target,
            ))

        self.portscan_btn.setEnabled(True)
        self.portscan_stop_btn.setEnabled(False)

    # ── Alerts tab ────────────────────────────────────────────────

    def _create_alerts_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout()

        controls = QHBoxLayout()
        self.alert_filter_combo = QComboBox()
        self.alert_filter_combo.addItems(["All", "critical", "high", "medium", "low", "info"])
        self.alert_filter_combo.currentTextChanged.connect(self._refresh_alerts_table)
        controls.addWidget(QLabel("Severity:"))
        controls.addWidget(self.alert_filter_combo)
        reanalyze_btn = QPushButton("Re-analyze All Packets")
        reanalyze_btn.clicked.connect(self._reanalyze_alerts)
        controls.addWidget(reanalyze_btn)
        controls.addStretch()
        layout.addLayout(controls)

        self.alerts_table = QTableWidget()
        self.alerts_table.setColumnCount(6)
        self.alerts_table.setHorizontalHeaderLabels([
            "Time", "Severity", "Category", "Source", "Destination", "Description"
        ])
        self.alerts_table.setAlternatingRowColors(True)
        self.alerts_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.alerts_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        layout.addWidget(self.alerts_table)

        self.alert_detail = QTextEdit()
        self.alert_detail.setReadOnly(True)
        self.alert_detail.setMaximumHeight(100)
        self.alert_detail.setPlaceholderText("Select an alert to see evidence details")
        layout.addWidget(self.alert_detail)
        self.alerts_table.cellClicked.connect(self._on_alert_selected)

        widget.setLayout(layout)
        return widget

    def _refresh_alerts_table(self):
        sev = self.alert_filter_combo.currentText()
        alerts = self.alert_engine.alerts
        if sev != "All":
            alerts = [a for a in alerts if a.severity == sev]
        self.alerts_table.setRowCount(len(alerts))
        severity_colors = {
            "critical": QColor(255, 180, 180),
            "high": QColor(255, 210, 180),
            "medium": QColor(255, 255, 190),
            "low": QColor(220, 240, 255),
            "info": QColor(230, 230, 230),
        }
        for row, a in enumerate(alerts):
            self.alerts_table.setItem(row, 0, QTableWidgetItem(a.timestamp.strftime("%H:%M:%S.%f")[:-3]))
            sev_item = QTableWidgetItem(a.severity.upper())
            sev_item.setBackground(severity_colors.get(a.severity, QColor(255, 255, 255)))
            self.alerts_table.setItem(row, 1, sev_item)
            self.alerts_table.setItem(row, 2, QTableWidgetItem(a.category))
            self.alerts_table.setItem(row, 3, QTableWidgetItem(a.source_ip))
            self.alerts_table.setItem(row, 4, QTableWidgetItem(a.dest_ip))
            desc_item = QTableWidgetItem(a.description)
            desc_item.setData(Qt.ItemDataRole.UserRole, a)
            self.alerts_table.setItem(row, 5, desc_item)

    def _on_alert_selected(self, row: int, _col: int):
        item = self.alerts_table.item(row, 5)
        if not item:
            return
        alert = item.data(Qt.ItemDataRole.UserRole)
        if alert:
            self.alert_detail.setPlainText(
                f"Category: {alert.category}\n"
                f"Severity: {alert.severity}\n"
                f"{alert.source_ip} → {alert.dest_ip}\n\n"
                f"Description: {alert.description}\n"
                f"Evidence: {alert.evidence}"
            )

    def _reanalyze_alerts(self):
        self.alert_engine.analyze_all(self.packet_store.packets)
        # Feed alerts into IR timeline
        for a in self.alert_engine.alerts:
            self.ir_timeline.add_alert(a)
        self._refresh_alerts_table()
        self.statusbar.showMessage(f"Alert analysis complete: {len(self.alert_engine.alerts)} alerts")

    # ── IR Timeline tab ───────────────────────────────────────────

    def _create_timeline_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout()

        controls = QHBoxLayout()
        controls.addWidget(QLabel("Filter IP:"))
        self.timeline_ip_filter = QLineEdit()
        self.timeline_ip_filter.setPlaceholderText("Filter by IP...")
        self.timeline_ip_filter.setMaximumWidth(160)
        controls.addWidget(self.timeline_ip_filter)
        self.timeline_sev_combo = QComboBox()
        self.timeline_sev_combo.addItems(["All", "critical", "high", "medium", "low", "info"])
        controls.addWidget(QLabel("Severity:"))
        controls.addWidget(self.timeline_sev_combo)
        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self._refresh_timeline)
        controls.addWidget(refresh_btn)
        add_note_btn = QPushButton("Add Note")
        add_note_btn.clicked.connect(self._add_timeline_note)
        controls.addWidget(add_note_btn)
        report_btn = QPushButton("Generate Report")
        report_btn.clicked.connect(self._export_ir_report)
        controls.addWidget(report_btn)
        controls.addStretch()
        layout.addLayout(controls)

        self.timeline_table = QTableWidget()
        self.timeline_table.setColumnCount(6)
        self.timeline_table.setHorizontalHeaderLabels([
            "Time", "Type", "Severity", "Source", "Destination", "Summary"
        ])
        self.timeline_table.setAlternatingRowColors(True)
        self.timeline_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.timeline_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        layout.addWidget(self.timeline_table)

        self.timeline_detail = QTextEdit()
        self.timeline_detail.setReadOnly(True)
        self.timeline_detail.setMaximumHeight(100)
        layout.addWidget(self.timeline_detail)
        self.timeline_table.cellClicked.connect(self._on_timeline_selected)

        widget.setLayout(layout)
        return widget

    def _refresh_timeline(self):
        sev = self.timeline_sev_combo.currentText()
        ip_filter = self.timeline_ip_filter.text().strip() or None
        events = self.ir_timeline.get_filtered(
            severity=sev if sev != "All" else None,
            ip_filter=ip_filter,
        )
        severity_colors = {
            "critical": QColor(255, 180, 180),
            "high": QColor(255, 210, 180),
            "medium": QColor(255, 255, 190),
            "low": QColor(220, 240, 255),
            "info": QColor(230, 230, 230),
        }
        self.timeline_table.setRowCount(len(events))
        for row, ev in enumerate(events):
            self.timeline_table.setItem(row, 0, QTableWidgetItem(ev.timestamp.strftime("%H:%M:%S.%f")[:-3]))
            self.timeline_table.setItem(row, 1, QTableWidgetItem(ev.event_type))
            sev_item = QTableWidgetItem(ev.severity.upper())
            sev_item.setBackground(severity_colors.get(ev.severity, QColor(255, 255, 255)))
            self.timeline_table.setItem(row, 2, sev_item)
            self.timeline_table.setItem(row, 3, QTableWidgetItem(ev.source_ip))
            self.timeline_table.setItem(row, 4, QTableWidgetItem(ev.dest_ip))
            summary_item = QTableWidgetItem(ev.summary)
            summary_item.setData(Qt.ItemDataRole.UserRole, ev)
            self.timeline_table.setItem(row, 5, summary_item)

    def _on_timeline_selected(self, row: int, _col: int):
        item = self.timeline_table.item(row, 5)
        if not item:
            return
        ev = item.data(Qt.ItemDataRole.UserRole)
        if ev:
            self.timeline_detail.setPlainText(
                f"Type: {ev.event_type}  |  Severity: {ev.severity}\n"
                f"{ev.source_ip} → {ev.dest_ip}\n\n"
                f"{ev.summary}\n"
                f"Detail: {ev.detail}"
            )

    def _add_timeline_note(self):
        from PyQt6.QtWidgets import QInputDialog
        text, ok = QInputDialog.getMultiLineText(self, "Add IR Note", "Note:")
        if ok and text.strip():
            self.ir_timeline.add_note(text.strip())
            self._refresh_timeline()

    def _export_ir_report(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save IR Report", "", "Text Files (*.txt);;All Files (*)")
        if not path:
            return
        report = self.ir_timeline.generate_report()
        with open(path, "w", encoding="utf-8") as f:
            f.write(report)
        self.statusbar.showMessage(f"IR report saved to {path}")

    # ── Memory Analysis tab ───────────────────────────────────────

    def _create_memory_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout()

        controls = QHBoxLayout()
        self.mem_filepath = QLineEdit()
        self.mem_filepath.setPlaceholderText("Path to memory dump or binary file...")
        self.mem_filepath.setReadOnly(True)
        controls.addWidget(self.mem_filepath)
        browse_btn = QPushButton("Browse...")
        browse_btn.clicked.connect(self._browse_memory_file)
        controls.addWidget(browse_btn)
        self.mem_analyze_btn = QPushButton("Analyze")
        self.mem_analyze_btn.clicked.connect(self._start_memory_analysis)
        controls.addWidget(self.mem_analyze_btn)
        controls.addStretch()
        layout.addLayout(controls)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        # Left: results tree
        self.mem_tree = QTreeWidget()
        self.mem_tree.setHeaderLabels(["Property", "Value"])
        self.mem_tree.setColumnWidth(0, 200)
        splitter.addWidget(self.mem_tree)

        # Right: strings / details
        self.mem_detail = QTextEdit()
        self.mem_detail.setReadOnly(True)
        self.mem_detail.setFont(QFont("Courier New", 9))
        splitter.addWidget(self.mem_detail)
        splitter.setSizes([400, 600])

        layout.addWidget(splitter)

        self.mem_log = QTextEdit()
        self.mem_log.setReadOnly(True)
        self.mem_log.setMaximumHeight(80)
        layout.addWidget(self.mem_log)

        widget.setLayout(layout)
        return widget

    def _browse_memory_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Open Memory Dump / Binary",
            "",
            "All Files (*);;Memory Dumps (*.dmp *.raw *.bin *.mem);;PCAP (*.pcap *.pcapng)"
        )
        if path:
            self.mem_filepath.setText(path)

    def _start_memory_analysis(self):
        path = self.mem_filepath.text().strip()
        if not path or not os.path.isfile(path):
            QMessageBox.warning(self, "Error", "Select a valid file first")
            return
        self.mem_analyze_btn.setEnabled(False)
        self.mem_tree.clear()
        self.mem_detail.clear()
        self.mem_log.clear()

        self._mem_thread = MemoryAnalysisThread(path)
        self._mem_thread.progress.connect(self._on_mem_progress)
        self._mem_thread.finished.connect(self._on_mem_finished)
        self._mem_thread.start()

    def _on_mem_progress(self, msg: str):
        self.mem_log.append(msg)

    def _on_mem_finished(self):
        res = self._mem_thread.get_result() if self._mem_thread else None
        self.mem_analyze_btn.setEnabled(True)
        if not res:
            return

        tree = self.mem_tree
        tree.clear()

        def add(parent, key, val):
            item = QTreeWidgetItem(parent)
            item.setText(0, key)
            item.setText(1, str(val))
            return item

        # File info
        info = QTreeWidgetItem(tree)
        info.setText(0, "File Info")
        info.setExpanded(True)
        add(info, "Path", res.filepath)
        add(info, "Size", f"{res.file_size:,} bytes")
        add(info, "MD5", res.md5)
        add(info, "SHA-1", res.sha1)
        add(info, "SHA-256", res.sha256)
        add(info, "Entropy", f"{res.entropy:.4f}" + (" (high — packed/encrypted)" if res.entropy > 7.0 else ""))
        if res.pe_detected:
            add(info, "Format", "Windows PE (MZ header)")
        if res.elf_detected:
            add(info, "Format", "Linux ELF")

        # IPs
        if res.ip_addresses:
            ips_node = QTreeWidgetItem(tree)
            ips_node.setText(0, f"IP Addresses ({len(res.ip_addresses)})")
            ips_node.setExpanded(True)
            for ip in res.ip_addresses[:100]:
                add(ips_node, ip, "")

        # URLs
        if res.urls:
            urls_node = QTreeWidgetItem(tree)
            urls_node.setText(0, f"URLs ({len(res.urls)})")
            urls_node.setExpanded(True)
            for url in res.urls[:100]:
                add(urls_node, url, "")

        # Emails
        if res.email_addresses:
            emails_node = QTreeWidgetItem(tree)
            emails_node.setText(0, f"Emails ({len(res.email_addresses)})")
            for email in res.email_addresses[:50]:
                add(emails_node, email, "")

        # Credential patterns
        if res.credential_patterns:
            cred_node = QTreeWidgetItem(tree)
            cred_node.setText(0, f"Credential Patterns ({len(res.credential_patterns)})")
            cred_node.setExpanded(True)
            for cred in res.credential_patterns[:50]:
                add(cred_node, cred, "")

        # Embedded PCAPs
        if res.embedded_pcap_offsets:
            pcap_node = QTreeWidgetItem(tree)
            pcap_node.setText(0, f"Embedded PCAP Magic ({len(res.embedded_pcap_offsets)})")
            for off in res.embedded_pcap_offsets[:20]:
                add(pcap_node, f"Offset 0x{off:08x}", f"{off}")

        # Strings in right pane
        if res.strings_ascii:
            self.mem_detail.setPlainText(
                f"--- ASCII Strings ({len(res.strings_ascii)}) ---\n\n"
                + "\n".join(res.strings_ascii)
            )

        # Add to IR timeline
        self.ir_timeline.add_event(IREvent(
            timestamp=datetime.now(), event_type="scan", severity="info",
            summary=f"File analyzed: {os.path.basename(res.filepath)}",
            detail=f"SHA256={res.sha256}, entropy={res.entropy:.4f}, "
                   f"{len(res.ip_addresses)} IPs, {len(res.urls)} URLs",
        ))

    def _start_capture(self):
        """Start packet capture."""
        interface = self.interface_combo.currentData()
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

        self.statusbar.showMessage(f"Capturing on {self.interface_combo.currentText()}...")
    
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
        # Real-time alert detection
        new_alerts = self.alert_engine.analyze_packet(packet)
        for a in new_alerts:
            self.ir_timeline.add_alert(a)
        self.statusbar.showMessage(f"Packets: {len(self.packet_store.packets)}  |  Alerts: {len(self.alert_engine.alerts)}")
    
    def _on_sniff_error(self, error: str):
        """Handle sniffing error."""
        QMessageBox.critical(self, "Capture Error", error)
        self._stop_capture()
    
    def _update_packet_table(self, packet: PacketInfo):
        """Update packet table with new packet."""
        self.packet_table.insertRow(0)

        texts = [
            packet.timestamp.strftime("%H:%M:%S.%f")[:-3],
            packet.src_ip,
            packet.dst_ip,
            packet.protocol,
            str(packet.src_port) if packet.src_port else "-",
            str(packet.dst_port) if packet.dst_port else "-",
            str(packet.length),
            str(packet.ttl)
        ]

        row_color = PROTOCOL_COLORS.get(packet.protocol)
        for col, text in enumerate(texts):
            item = QTableWidgetItem(text)
            if col == 0:
                item.setData(Qt.ItemDataRole.UserRole, packet)
            if row_color:
                item.setBackground(row_color)
            self.packet_table.setItem(0, col, item)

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
            self.alert_engine.clear()
            self.ir_timeline.clear()
            self.packet_table.setRowCount(0)
            self.detail_tree.clear()
            self.hex_view.clear()
            self.statusbar.showMessage("Data cleared")

    # ── PCAP load / save / export ─────────────────────────────────

    def _load_pcap(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Load PCAP", "",
            "PCAP Files (*.pcap *.pcapng *.cap);;All Files (*)"
        )
        if not path:
            return
        self.statusbar.showMessage(f"Loading {path}...")
        try:
            packets = PcapIO.load_pcap(path)
        except Exception as e:
            QMessageBox.critical(self, "Load Error", str(e))
            return
        for pkt in packets:
            self.packet_store.add_packet(pkt)
            self._update_packet_table(pkt)
        # Run alert engine over loaded packets
        self.alert_engine.analyze_all(self.packet_store.packets)
        for a in self.alert_engine.alerts:
            self.ir_timeline.add_alert(a)
        self.ir_timeline.add_event(IREvent(
            timestamp=datetime.now(), event_type="pcap_loaded", severity="info",
            summary=f"Loaded {len(packets)} packets from {os.path.basename(path)}",
        ))
        self.statusbar.showMessage(f"Loaded {len(packets)} packets from {os.path.basename(path)}  |  Alerts: {len(self.alert_engine.alerts)}")

    def _save_pcap(self):
        if not self.packet_store.packets:
            QMessageBox.information(self, "Save PCAP", "No packets to save")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save PCAP", "", "PCAP Files (*.pcap);;All Files (*)"
        )
        if not path:
            return
        try:
            PcapIO.save_pcap(path, self.packet_store.packets)
            self.statusbar.showMessage(f"Saved {len(self.packet_store.packets)} packets to {path}")
        except Exception as e:
            QMessageBox.critical(self, "Save Error", str(e))

    def _export_csv(self):
        if not self.packet_store.packets:
            QMessageBox.information(self, "Export CSV", "No packets to export")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export CSV", "", "CSV Files (*.csv);;All Files (*)"
        )
        if not path:
            return
        try:
            PcapIO.export_csv(path, self.packet_store.packets)
            self.statusbar.showMessage(f"Exported {len(self.packet_store.packets)} packets to {path}")
        except Exception as e:
            QMessageBox.critical(self, "Export Error", str(e))

    # ── Packet search / filter ────────────────────────────────────

    def _filter_packets(self, text: str):
        """Show/hide rows in the packet table based on search text."""
        text = text.strip().lower()
        for row in range(self.packet_table.rowCount()):
            if not text:
                self.packet_table.setRowHidden(row, False)
                continue
            visible = False
            for col in range(self.packet_table.columnCount()):
                item = self.packet_table.item(row, col)
                if item and text in item.text().lower():
                    visible = True
                    break
            self.packet_table.setRowHidden(row, not visible)

    def _refresh_graph(self):
        """Refresh network graph visualization."""
        self.network_graph.build_graph()
        self._generate_graph_html()
    
    def _generate_graph_html(self):
        """Generate and display interactive graph in browser."""
        try:
            from pyvis.network import Network
            
            # Create network visualization
            net = Network(height="750px", directed=True)
            
            # Add nodes
            for node, attrs in self.network_graph.get_nodes():
                title = f"IP: {node}<br>Packets sent: {attrs.get('packets_sent', 0)}<br>Packets recv: {attrs.get('packets_received', 0)}"
                size = 10 + min(50, attrs.get('packets_sent', 0) + attrs.get('packets_received', 0)) // 2
                net.add_node(node, title=title, size=size, label=node)
            
            # Add edges
            for src, dst, attrs in self.network_graph.get_edges():
                title = f"Packets: {attrs.get('packet_count', 0)}<br>Protocols: {', '.join(attrs.get('protocols', []))}"
                net.add_edge(src, dst, title=title, value=attrs.get('packet_count', 1))
            
            # Save to temp file and open in browser
            temp_file = os.path.join(tempfile.gettempdir(), "packet_graph.html")
            net.show(temp_file, notebook=False)
            
            # Update stats
            nodes = self.network_graph.get_nodes()
            edges = self.network_graph.get_edges()
            self.graph_stats.setText(
                f"Nodes (IPs): {len(nodes)}\n"
                f"Edges (Connections): {len(edges)}\n"
                f"Graph saved to: {temp_file}\n\n"
                f"Opening in browser..."
            )
            
            # Open in browser
            webbrowser.open(f"file:///{temp_file}")
            self.statusbar.showMessage(f"Graph opened in browser ({len(nodes)} nodes, {len(edges)} connections)")
            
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
    
    def _on_scan_progress(self, message: str):
        """Handle scan progress update."""
        self.scanner_status.append(message)
        if message.startswith("Scan complete") or message.startswith("Scan error"):
            QTimer.singleShot(0, self._update_scan_results)
    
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
    
    def _on_trace_progress(self, message: str):
        """Handle trace progress update."""
        self.tracer_status.append(message)
        if message.startswith("Trace complete") or message.startswith("Trace error"):
            QTimer.singleShot(0, self._update_trace_results)
    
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

    def _refresh_hosts_view(self):
        """Rebuild the Armitage-style host canvas from current packet data."""
        self.hosts_scene.clear()
        self.network_graph.build_graph()
        positions = self.network_graph.get_spring_positions()

        if not positions:
            msg = self.hosts_scene.addText("No hosts yet — run a packet capture first.")
            msg.setDefaultTextColor(QColor("#888888"))
            return

        scale = 350
        node_items: dict = {}
        for ip, (x, y) in positions.items():
            attrs = dict(self.network_graph.graph.nodes[ip])
            node = HostNode(ip, attrs)
            node.setPos(x * scale, y * scale)
            self.hosts_scene.addItem(node)
            node_items[ip] = node

        for src, dst, attrs in self.network_graph.graph.edges(data=True):
            if src in node_items and dst in node_items:
                edge = ConnectionEdge(
                    node_items[src],
                    node_items[dst],
                    attrs.get("packet_count", 1),
                )
                self.hosts_scene.addItem(edge)

        self.hosts_canvas.fitInView(
            self.hosts_scene.sceneRect().adjusted(-40, -40, 40, 40),
            Qt.AspectRatioMode.KeepAspectRatio,
        )
        self.statusbar.showMessage(f"Hosts view: {len(node_items)} hosts")

    def _on_host_selected(self):
        """Update the sidebar when a host node is clicked; resolve web hostnames in background."""
        items = [i for i in self.hosts_scene.selectedItems() if isinstance(i, HostNode)]
        if not items:
            return
        node: HostNode = items[0]
        self._selected_host_ip = node.ip

        stats = self.packet_store.get_stats_for_ip(node.ip)
        fs = stats["first_seen"].strftime("%H:%M:%S") if stats["first_seen"] else "N/A"
        ls = stats["last_seen"].strftime("%H:%M:%S") if stats["last_seen"] else "N/A"
        self._host_detail_base = (
            f"<b>{node.ip}</b><br><br>"
            f"<b>First seen:</b> {fs}<br>"
            f"<b>Last seen:</b> {ls}<br><br>"
            f"<b>Packets sent:</b> {stats['total_packets_sent']}<br>"
            f"<b>Packets received:</b> {stats['total_packets_received']}<br><br>"
            f"<b>Bytes sent:</b> {stats['total_bytes_sent']:,}<br>"
            f"<b>Bytes received:</b> {stats['total_bytes_received']:,}<br><br>"
            f"<b>Outgoing connections:</b> {stats['outgoing_connections']}<br>"
            f"<b>Incoming connections:</b> {stats['incoming_connections']}<br>"
        )

        # Find connections on port 80 or 443 involving this host
        web_conns = []
        for (src, dst), conn in self.packet_store.connections.items():
            web_ports = conn.ports & {80, 443}
            if not web_ports:
                continue
            if src == node.ip:
                web_conns.append((dst, web_ports))
            elif dst == node.ip:
                web_conns.append((src, web_ports))

        if web_conns:
            self.host_detail.setHtml(
                self._host_detail_base + "<br><i>Resolving web hosts…</i>"
            )
            self._dns_thread = DnsResolverThread(node.ip, web_conns)
            self._dns_thread.resolved.connect(self._on_dns_resolved)
            self._dns_thread.start()
        else:
            self.host_detail.setHtml(self._host_detail_base)

    def _on_dns_resolved(self, host_ip: str, results: list):
        """Append resolved web hostnames to the sidebar (only if still the selected host)."""
        if getattr(self, "_selected_host_ip", None) != host_ip:
            return
        html = self._host_detail_base
        html += "<br><b>Web Connections (HTTP/HTTPS):</b><br>"
        for remote_ip, hostname, ports_str in results:
            if hostname != remote_ip:
                html += (
                    f"&nbsp;&nbsp;<b>{hostname}</b><br>"
                    f"&nbsp;&nbsp;&nbsp;&nbsp;{remote_ip} &middot; port {ports_str}<br>"
                )
            else:
                html += f"&nbsp;&nbsp;{remote_ip} &middot; port {ports_str} (unresolved)<br>"
        self.host_detail.setHtml(html)

    def _on_packet_selected(self, row: int, _col: int):
        """Populate detail tree and hex dump when user clicks a packet row."""
        item = self.packet_table.item(row, 0)
        if not item:
            return
        packet_info = item.data(Qt.ItemDataRole.UserRole)
        if not packet_info:
            return
        self._populate_detail_tree(packet_info)
        self.hex_view.setPlainText(self._generate_hex_dump(packet_info.raw_bytes))

    def _populate_detail_tree(self, packet_info: PacketInfo):
        """Build Wireshark-style protocol layer tree for a packet."""
        self.detail_tree.clear()

        # Synthetic Frame layer
        frame_item = QTreeWidgetItem(self.detail_tree)
        frame_item.setText(0, f"Frame: {len(packet_info.raw_bytes)} bytes on wire")
        QTreeWidgetItem(frame_item).setText(0, f"Arrival Time: {packet_info.timestamp.strftime('%Y-%m-%d %H:%M:%S.%f')}")
        QTreeWidgetItem(frame_item).setText(0, f"Frame Length: {len(packet_info.raw_bytes)} bytes ({len(packet_info.raw_bytes) * 8} bits)")
        frame_item.setExpanded(True)

        if not packet_info.raw_bytes:
            return

        try:
            from scapy.all import Ether, IP
            from scapy.packet import NoPayload

            try:
                pkt = Ether(packet_info.raw_bytes)
            except Exception:
                pkt = IP(packet_info.raw_bytes)

            layer = pkt
            while layer and not isinstance(layer, NoPayload):
                layer_item = QTreeWidgetItem(self.detail_tree)
                layer_item.setText(0, layer.name)

                for fld in layer.fields_desc:
                    try:
                        val = getattr(layer, fld.name)
                        display = self._format_scapy_value(fld.name, val)
                        QTreeWidgetItem(layer_item).setText(0, f"{fld.name}: {display}")
                    except Exception:
                        pass

                layer_item.setExpanded(True)
                next_layer = layer.payload
                layer = next_layer if not isinstance(next_layer, NoPayload) else None

        except Exception as e:
            QTreeWidgetItem(self.detail_tree).setText(0, f"Parse error: {e}")

    def _format_scapy_value(self, field_name: str, val) -> str:
        """Format a Scapy field value for display."""
        if isinstance(val, bytes):
            hex_str = val.hex()
            return (hex_str[:64] + "...") if len(hex_str) > 64 else hex_str or "(empty)"
        if isinstance(val, int):
            if field_name.lower() in {'type', 'proto', 'id', 'chksum', 'cksum'}:
                return f"{val} (0x{val:04x})"
            return str(val)
        if isinstance(val, list):
            if not val:
                return "(none)"
            items = [str(v) for v in val]
            return (", ".join(items[:5]) + f" ... ({len(val)} total)") if len(val) > 5 else ", ".join(items)
        return str(val)

    def _generate_hex_dump(self, raw_bytes: bytes) -> str:
        """Format raw bytes as a Wireshark-style hex + ASCII dump."""
        if not raw_bytes:
            return ""
        lines = []
        for i in range(0, len(raw_bytes), 16):
            chunk = raw_bytes[i:i + 16]
            hex_l = " ".join(f"{b:02x}" for b in chunk[:8]).ljust(23)
            hex_r = " ".join(f"{b:02x}" for b in chunk[8:]).ljust(23)
            ascii_repr = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{i:04x}  {hex_l}  {hex_r}  {ascii_repr}")
        return "\n".join(lines)

    def _get_network_interfaces(self):
        """Get list of available network interfaces as (display_label, interface_name) tuples."""
        try:
            import socket
            import psutil
            addrs = psutil.net_if_addrs()
            stats = psutil.net_if_stats()
            result = []
            for name, addr_list in addrs.items():
                ipv4 = next((a.address for a in addr_list if a.family == socket.AF_INET), None)
                is_up = stats[name].isup if name in stats else False
                label = name
                if ipv4:
                    label += f" — {ipv4}"
                if not is_up:
                    label += " [down]"
                result.append((label, name))
            return result
        except Exception:
            return [(iface, iface) for iface in netifaces.interfaces()]
    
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
