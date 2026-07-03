import sys
import platform
import subprocess
import time
from datetime import datetime
from collections import defaultdict
import scapy.all as scapy
from scapy.layers import http
import pyqtgraph as pg
from PyQt5.QtWidgets import (QApplication, QMainWindow, QVBoxLayout, QHBoxLayout, 
                            QWidget, QLabel, QPushButton, QComboBox, QTableWidget, 
                            QTableWidgetItem, QTextEdit, QSplitter, QHeaderView, 
                            QProgressBar, QTabWidget, QFrame, QGroupBox)
from PyQt5.QtCore import Qt, QTimer, QThread, pyqtSignal
from PyQt5.QtGui import QColor, QFont, QPalette, QLinearGradient, QBrush
import numpy as np

# Optimized Cyberpunk Color Palette
CYBER_BLUE = QColor(0, 255, 255)     # Bright cyan
CYBER_PINK = QColor(255, 0, 255)     # Bright magenta
CYBER_PURPLE = QColor(180, 0, 255)   # Electric purple
DARK_BG = QColor(10, 15, 25)         # Dark blue-black background
DARK_PANEL = QColor(20, 25, 40)      # Slightly lighter panels
TEXT_COLOR = QColor(240, 240, 255)   # Nearly white text
ALERT_RED = QColor(255, 50, 50)      # Bright red for alerts

class PacketSniffer(QThread):
    # [All PacketSniffer code remains exactly the same]
    packet_received = pyqtSignal(scapy.Packet)
    stats_updated = pyqtSignal(dict)
    alert_signal = pyqtSignal(str)

    def __init__(self, interface=None, filter=None):
        super().__init__()
        self.interface = interface
        self.filter = filter
        self.running = False
        self.packet_count = 0
        self.protocol_stats = defaultdict(int)
        self.ip_stats = defaultdict(int)
        self.start_time = time.time()
        self.last_update = time.time()

    def run(self):
        self.running = True
        scapy.sniff(iface=self.interface, filter=self.filter, 
                   prn=self.process_packet, store=False)

    def process_packet(self, packet):
        if not self.running:
            return

        self.packet_count += 1
        
        if packet.haslayer(scapy.IP):
            self.protocol_stats["IP"] += 1
            ip_src = packet[scapy.IP].src
            ip_dst = packet[scapy.IP].dst
            self.ip_stats[ip_src] += 1
            self.ip_stats[ip_dst] += 1
            
            if packet.haslayer(scapy.TCP):
                self.protocol_stats["TCP"] += 1
                self.check_for_http(packet)
            elif packet.haslayer(scapy.UDP):
                self.protocol_stats["UDP"] += 1
            elif packet.haslayer(scapy.ICMP):
                self.protocol_stats["ICMP"] += 1
                self.alert_signal.emit(f"ICMP packet detected from {ip_src}")
        
        elif packet.haslayer(scapy.ARP):
            self.protocol_stats["ARP"] += 1
        
        self.packet_received.emit(packet)
        
        current_time = time.time()
        if current_time - self.last_update > 1.0:
            stats = {
                "total": self.packet_count,
                "protocols": dict(self.protocol_stats),
                "ips": dict(self.ip_stats),
                "rate": self.packet_count / (current_time - self.start_time)
            }
            self.stats_updated.emit(stats)
            self.last_update = current_time

    def check_for_http(self, packet):
        if packet.haslayer(http.HTTPRequest):
            self.protocol_stats["HTTP"] += 1
            host = packet[http.HTTPRequest].Host.decode('utf-8')
            path = packet[http.HTTPRequest].Path.decode('utf-8')
            self.alert_signal.emit(f"HTTP Request to {host}{path}")
        elif packet.haslayer(http.HTTPResponse):
            self.protocol_stats["HTTP"] += 1

    def stop(self):
        self.running = False
        self.terminate()

class NetworkGraph(QWidget):
    def __init__(self):
        super().__init__()
        self.layout = QVBoxLayout(self)
        
        # Main protocol graph
        self.plot_widget = pg.PlotWidget()
        self.plot_widget.setBackground(DARK_PANEL)
        self.plot_widget.showGrid(x=True, y=True, alpha=0.3)
        
        gradient = QLinearGradient(0, 0, 0, 400)
        gradient.setColorAt(0, QColor(0, 50, 80, 200))
        gradient.setColorAt(1, QColor(0, 20, 40, 200))
        self.plot_widget.setBackground(QBrush(gradient))
        
        self.protocols = ['TCP', 'UDP', 'HTTP', 'ICMP', 'ARP', 'IP']
        self.counts = [0] * len(self.protocols)
        
        # High-visibility protocol colors
        colors = [
            CYBER_BLUE,      # TCP
            CYBER_PINK,      # UDP
            CYBER_PURPLE,    # HTTP
            ALERT_RED,       # ICMP
            QColor(200, 100, 255),  # ARP
            QColor(100, 255, 100)   # IP
        ]
        
        self.bar_graph = pg.BarGraphItem(
            x=range(len(self.protocols)),
            height=self.counts,
            width=0.6,
            brushes=colors
        )
        
        self.plot_widget.addItem(self.bar_graph)
        self.plot_widget.getPlotItem().getAxis('bottom').setTicks([[(i, protocol) for i, protocol in enumerate(self.protocols)]])
        self.plot_widget.setTitle("PROTOCOL ACTIVITY", color=CYBER_BLUE, size='14pt')
        
        self.layout.addWidget(self.plot_widget)
        
        # Packet rate graph
        self.rate_plot = pg.PlotWidget()
        self.rate_plot.setBackground(DARK_PANEL)
        self.rate_data = np.zeros(100)
        self.rate_curve = self.rate_plot.plot(self.rate_data, pen=pg.mkPen(color=CYBER_PINK, width=3))
        self.rate_plot.setTitle("PACKET FLOW RATE", color=CYBER_PINK, size='12pt')
        self.rate_plot.showGrid(x=True, y=True, alpha=0.3)
        self.rate_plot.setYRange(0, 100)
        
        self.layout.addWidget(self.rate_plot)
    
    def update_graph(self, stats):
        if 'protocols' in stats:
            for i, protocol in enumerate(self.protocols):
                self.counts[i] = stats['protocols'].get(protocol, 0)
            self.bar_graph.setOpts(height=self.counts)
        
        self.rate_data = np.roll(self.rate_data, -1)
        self.rate_data[-1] = stats.get('rate', 0)
        self.rate_curve.setData(self.rate_data)
        
        max_rate = max(10, np.max(self.rate_data) * 1.2)
        self.rate_plot.setYRange(0, max_rate)

class IPTable(QTableWidget):
    def __init__(self):
        super().__init__()
        self.setColumnCount(3)
        self.setHorizontalHeaderLabels(["IP Address", "Packets", "Threat Level"])
        self.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.setStyleSheet(f"""
            QTableWidget {{
                background-color: {DARK_PANEL.name()};
                color: {TEXT_COLOR.name()};
                border: 2px solid {CYBER_PURPLE.name()};
                gridline-color: {CYBER_BLUE.name()};
                font-family: 'Courier New';
                font-size: 10pt;
            }}
            QHeaderView::section {{
                background-color: {CYBER_PURPLE.name()};
                color: {TEXT_COLOR.name()};
                padding: 5px;
                border: 1px solid {CYBER_PINK.name()};
                font-weight: bold;
            }}
        """)
        
        self.setAlternatingRowColors(True)
        palette = self.palette()
        palette.setColor(QPalette.AlternateBase, QColor(30, 35, 50))
        self.setPalette(palette)
        
        self.ips = {}
    
    def update_ips(self, ip_stats):
        self.setRowCount(len(ip_stats))
        
        for row, (ip, count) in enumerate(sorted(ip_stats.items(), key=lambda x: -x[1])):
            if ip not in self.ips:
                self.ips[ip] = {'count': 0, 'row': row}
            
            self.ips[ip]['count'] = count
            
            ip_item = QTableWidgetItem(ip)
            ip_item.setFlags(ip_item.flags() ^ Qt.ItemIsEditable)
            self.setItem(row, 0, ip_item)
            
            count_item = QTableWidgetItem(str(count))
            count_item.setFlags(count_item.flags() ^ Qt.ItemIsEditable)
            self.setItem(row, 1, count_item)
            
            threat = "Low"
            color = QColor(100, 255, 100)  # Green
            if count > 1000:
                threat = "Critical"
                color = ALERT_RED
            elif count > 500:
                threat = "High"
                color = QColor(255, 150, 50)  # Orange
            elif count > 100:
                threat = "Medium"
                color = QColor(255, 255, 100)  # Yellow
            
            threat_item = QTableWidgetItem(threat)
            threat_item.setFlags(threat_item.flags() ^ Qt.ItemIsEditable)
            threat_item.setForeground(color)
            self.setItem(row, 2, threat_item)

class PacketDetails(QTextEdit):
    def __init__(self):
        super().__init__()
        self.setReadOnly(True)
        self.setStyleSheet(f"""
            QTextEdit {{
                background-color: {DARK_PANEL.name()};
                color: {CYBER_BLUE.name()};
                border: 2px solid {CYBER_BLUE.name()};
                font-family: 'Courier New';
                font-size: 10pt;
                selection-background-color: {CYBER_PURPLE.name()};
            }}
        """)
    
    def display_packet(self, packet):
        text = f"[{datetime.now().strftime('%H:%M:%S.%f')[:-3]}] Packet captured\n"
        
        if packet.haslayer(scapy.Ether):
            text += f"Ethernet: {packet[scapy.Ether].src} -> {packet[scapy.Ether].dst}\n"
        
        if packet.haslayer(scapy.IP):
            text += f"IP: {packet[scapy.IP].src} -> {packet[scapy.IP].dst} (TTL: {packet[scapy.IP].ttl})\n"
        
        if packet.haslayer(scapy.TCP):
            text += f"TCP: {packet[scapy.TCP].sport} -> {packet[scapy.TCP].dport} (Flags: {packet[scapy.TCP].flags})\n"
        
        if packet.haslayer(scapy.UDP):
            text += f"UDP: {packet[scapy.UDP].sport} -> {packet[scapy.UDP].dport}\n"
        
        if packet.haslayer(http.HTTPRequest):
            text += "HTTP Request:\n"
            text += f"  Host: {packet[http.HTTPRequest].Host.decode()}\n"
            text += f"  Path: {packet[http.HTTPRequest].Path.decode()}\n"
            if packet.haslayer(scapy.Raw):
                text += f"  Payload: {packet[scapy.Raw].load[:100].decode('utf-8', 'ignore')}...\n"
        
        elif packet.haslayer(http.HTTPResponse):
            text += "HTTP Response:\n"
            text += f"  Status Code: {packet[http.HTTPResponse].Status_Code.decode()}\n"
        
        self.append(text)
        self.verticalScrollBar().setValue(self.verticalScrollBar().maximum())

class AlertPanel(QTextEdit):
    def __init__(self):
        super().__init__()
        self.setReadOnly(True)
        self.setMaximumHeight(100)
        self.setStyleSheet(f"""
            QTextEdit {{
                background-color: rgba(40, 15, 20, 220);
                color: {ALERT_RED.name()};
                border: 2px solid {ALERT_RED.name()};
                font-family: 'Courier New';
                font-size: 10pt;
                font-weight: bold;
            }}
        """)
        self.setPlaceholderText("SECURITY ALERTS WILL APPEAR HERE...")
    
    def add_alert(self, message):
        timestamp = datetime.now().strftime('%H:%M:%S')
        self.append(f"[{timestamp}] {message}")
        self.verticalScrollBar().setValue(self.verticalScrollBar().maximum())

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CYBERPUNK PACKET SNIFFER v3.0")
        self.setGeometry(100, 100, 1400, 900)
        self.setup_ui()
    
    def setup_ui(self):
        # Set cyberpunk palette with optimized contrast
        palette = QPalette()
        palette.setColor(QPalette.Window, DARK_BG)
        palette.setColor(QPalette.WindowText, TEXT_COLOR)
        palette.setColor(QPalette.Base, QColor(20, 25, 35))
        palette.setColor(QPalette.AlternateBase, QColor(30, 35, 50))
        palette.setColor(QPalette.ToolTipBase, CYBER_BLUE)
        palette.setColor(QPalette.ToolTipText, Qt.black)
        palette.setColor(QPalette.Text, TEXT_COLOR)
        palette.setColor(QPalette.Button, QColor(40, 45, 65))
        palette.setColor(QPalette.ButtonText, TEXT_COLOR)
        palette.setColor(QPalette.BrightText, CYBER_PINK)
        palette.setColor(QPalette.Highlight, CYBER_PURPLE)
        palette.setColor(QPalette.HighlightedText, Qt.white)
        self.setPalette(palette)

        # Main widget
        central_widget = QWidget()
        central_widget.setStyleSheet(f"background-color: {DARK_BG.name()};")
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        main_layout.setContentsMargins(10, 10, 10, 10)
        main_layout.setSpacing(10)

        # Header with improved contrast
        header = QLabel("✧ NETWORK VISUALIZER ✧")
        header.setAlignment(Qt.AlignCenter)
        header.setStyleSheet(f"""
            QLabel {{
                color: {CYBER_BLUE.name()};
                font-size: 28px;
                font-weight: bold;
                padding: 15px;
                border-bottom: 2px solid {CYBER_PINK.name()};
                background-color: {DARK_PANEL.name()};
                font-family: 'Courier New';
            }}
        """)
        main_layout.addWidget(header)

        # Control panel with optimized visibility
        control_panel = self.create_control_panel()
        main_layout.addWidget(control_panel)

        # Main content area
        content_splitter = QSplitter(Qt.Vertical)
        content_splitter.setStyleSheet(f"QSplitter::handle {{ background-color: {CYBER_PINK.name()}; }}")

        # Top splitter (graphs and tables)
        top_splitter = QSplitter(Qt.Horizontal)
        top_splitter.setStyleSheet(f"QSplitter::handle {{ background-color: {CYBER_BLUE.name()}; }}")

        # Network graph
        self.network_graph = NetworkGraph()
        top_splitter.addWidget(self.network_graph)

        # IP table
        self.ip_table = IPTable()
        top_splitter.addWidget(self.ip_table)
        top_splitter.setSizes([700, 300])
        content_splitter.addWidget(top_splitter)

        # Bottom splitter (packet details and alerts)
        bottom_splitter = QSplitter(Qt.Vertical)
        bottom_splitter.setStyleSheet(f"QSplitter::handle {{ background-color: {CYBER_PINK.name()}; }}")

        # Packet details
        self.packet_details = PacketDetails()
        bottom_splitter.addWidget(self.packet_details)

        # Alert panel
        self.alert_panel = AlertPanel()
        bottom_splitter.addWidget(self.alert_panel)

        content_splitter.addWidget(bottom_splitter)
        content_splitter.setSizes([500, 200])
        main_layout.addWidget(content_splitter)

        # Status bar with clear visibility
        self.status_bar = self.statusBar()
        self.status_bar.setStyleSheet(f"""
            QStatusBar {{
                background-color: {DARK_PANEL.name()};
                color: {TEXT_COLOR.name()};
                border-top: 1px solid {CYBER_PINK.name()};
                font-family: 'Courier New';
            }}
        """)
        
        self.packet_count_label = QLabel("PACKETS: 0")
        self.packet_count_label.setStyleSheet(f"color: {CYBER_BLUE.name()}; font-weight: bold;")
        self.status_bar.addPermanentWidget(self.packet_count_label)
        
        self.packet_rate_label = QLabel("RATE: 0 pkts/sec")
        self.packet_rate_label.setStyleSheet(f"color: {CYBER_PINK.name()}; font-weight: bold;")
        self.status_bar.addPermanentWidget(self.packet_rate_label)

        # Initialize
        self.sniffer = None
        self.interfaces = self.get_network_interfaces()
        self.interface_dropdown.addItems(self.interfaces)
        if len(self.interfaces) > 0:
            self.interface_dropdown.setCurrentIndex(0)

    def create_control_panel(self):
        panel = QFrame()
        panel.setFrameShape(QFrame.StyledPanel)
        panel.setStyleSheet(f"""
            QFrame {{
                background-color: {DARK_PANEL.name()};
                border: 2px solid {CYBER_BLUE.name()};
                border-radius: 5px;
            }}
        """)
        
        layout = QHBoxLayout(panel)
        layout.setSpacing(15)
        layout.setContentsMargins(10, 10, 10, 10)

        # Interface selection
        interface_group = QGroupBox("NETWORK INTERFACE")
        interface_group.setStyleSheet(f"""
            QGroupBox {{
                border: 2px solid {CYBER_PINK.name()};
                color: {CYBER_BLUE.name()};
                font-weight: bold;
            }}
        """)
        interface_layout = QVBoxLayout()
        self.interface_dropdown = QComboBox()
        self.interface_dropdown.setStyleSheet(f"""
            QComboBox {{
                background-color: {DARK_PANEL.name()};
                color: {TEXT_COLOR.name()};
                border: 1px solid {CYBER_PINK.name()};
                font-family: 'Courier New';
            }}
        """)
        interface_layout.addWidget(self.interface_dropdown)
        interface_group.setLayout(interface_layout)
        layout.addWidget(interface_group)

        # Filter options
        filter_group = QGroupBox("CAPTURE FILTER")
        filter_group.setStyleSheet(f"""
            QGroupBox {{
                border: 2px solid {CYBER_BLUE.name()};
                color: {CYBER_PINK.name()};
                font-weight: bold;
            }}
        """)
        filter_layout = QVBoxLayout()
        self.filter_dropdown = QComboBox()
        self.filter_dropdown.addItems([
            "ALL TRAFFIC",
            "TCP ONLY",
            "UDP ONLY", 
            "HTTP ONLY",
            "ARP ONLY",
            "ICMP ONLY",
            "CUSTOM..."
        ])
        self.filter_dropdown.setCurrentIndex(0)
        filter_layout.addWidget(self.filter_dropdown)
        
        self.custom_filter_input = QTextEdit()
        self.custom_filter_input.setMaximumHeight(40)
        self.custom_filter_input.setPlaceholderText("ENTER CUSTOM BPF FILTER...")
        self.custom_filter_input.hide()
        filter_layout.addWidget(self.custom_filter_input)
        
        self.filter_dropdown.currentTextChanged.connect(self.handle_filter_changed)
        filter_group.setLayout(filter_layout)
        layout.addWidget(filter_group)

        # Control buttons with clear visibility
        button_group = QGroupBox("CONTROLS")
        button_group.setStyleSheet(f"""
            QGroupBox {{
                border: 2px solid {CYBER_PURPLE.name()};
                color: {CYBER_BLUE.name()};
                font-weight: bold;
            }}
        """)
        button_layout = QHBoxLayout()
        
        self.start_button = QPushButton("▶ START")
        self.start_button.setStyleSheet(f"""
            QPushButton {{
                background-color: rgba(0, 180, 120, 200);
                color: white;
                border: 2px solid #00b478;
                font-weight: bold;
                font-family: 'Courier New';
            }}
            QPushButton:hover {{
                background-color: rgba(0, 220, 150, 200);
            }}
        """)
        self.start_button.clicked.connect(self.start_capture)
        button_layout.addWidget(self.start_button)
        
        self.stop_button = QPushButton("■ STOP")
        self.stop_button.setStyleSheet(f"""
            QPushButton {{
                background-color: rgba(200, 60, 60, 200);
                color: white;
                border: 2px solid #c83c3c;
                font-weight: bold;
                font-family: 'Courier New';
            }}
            QPushButton:hover {{
                background-color: rgba(230, 80, 80, 200);
            }}
        """)
        self.stop_button.clicked.connect(self.stop_capture)
        self.stop_button.setEnabled(False)
        button_layout.addWidget(self.stop_button)
        
        self.clear_button = QPushButton("✖ CLEAR")
        self.clear_button.setStyleSheet(f"""
            QPushButton {{
                background-color: rgba(160, 80, 200, 200);
                color: white;
                border: 2px solid #a050c8;
                font-weight: bold;
                font-family: 'Courier New';
            }}
            QPushButton:hover {{
                background-color: rgba(190, 110, 230, 200);
            }}
        """)
        self.clear_button.clicked.connect(self.clear_display)
        button_layout.addWidget(self.clear_button)
        
        button_group.setLayout(button_layout)
        layout.addWidget(button_group)

        return panel

    def handle_filter_changed(self, text):
        if text == "CUSTOM...":
            self.custom_filter_input.show()
        else:
            self.custom_filter_input.hide()
    
    def get_network_interfaces(self):
        """Get list of available network interfaces (Windows compatible)"""
        if platform.system() == "Windows":
            try:
                result = subprocess.run(['netsh', 'interface', 'show', 'interface'], 
                                      capture_output=True, text=True, shell=True)
                lines = result.stdout.split('\n')
                interfaces = []
                for line in lines:
                    if "Connected" in line or "Disconnected" in line:
                        parts = [p for p in line.split(' ') if p]
                        if len(parts) >= 4:
                            interfaces.append(parts[-1])
                return interfaces if interfaces else ["Ethernet", "Wi-Fi"]
            except:
                return ["Ethernet", "Wi-Fi"]
        else:
            try:
                output = subprocess.check_output(["ifconfig", "-a"]).decode()
                interfaces = []
                for line in output.split('\n'):
                    if not line.startswith(' '):
                        iface = line.split(':')[0]
                        if iface:
                            interfaces.append(iface)
                return interfaces
            except:
                return ["eth0", "wlan0"]
    
    def start_capture(self):
        if self.sniffer and self.sniffer.isRunning():
            return
        
        interface = self.interface_dropdown.currentText()
        
        filter_text = self.filter_dropdown.currentText()
        if filter_text == "ALL TRAFFIC":
            capture_filter = None
        elif filter_text == "TCP ONLY":
            capture_filter = "tcp"
        elif filter_text == "UDP ONLY":
            capture_filter = "udp"
        elif filter_text == "HTTP ONLY":
            capture_filter = "port 80 or port 8080"
        elif filter_text == "ARP ONLY":
            capture_filter = "arp"
        elif filter_text == "ICMP ONLY":
            capture_filter = "icmp"
        elif filter_text == "CUSTOM..." and self.custom_filter_input.toPlainText().strip():
            capture_filter = self.custom_filter_input.toPlainText().strip()
        else:
            capture_filter = None
        
        self.sniffer = PacketSniffer(interface=interface, filter=capture_filter)
        self.sniffer.packet_received.connect(self.display_packet)
        self.sniffer.stats_updated.connect(self.update_stats)
        self.sniffer.alert_signal.connect(self.alert_panel.add_alert)
        self.sniffer.start()
        
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.status_bar.showMessage(f"Capturing on {interface} with filter: {capture_filter if capture_filter else 'none'}")
    
    def stop_capture(self):
        if self.sniffer:
            self.sniffer.stop()
            self.sniffer = None
        
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.status_bar.showMessage("Capture stopped")
    
    def clear_display(self):
        self.packet_details.clear()
        self.alert_panel.clear()
        self.ip_table.setRowCount(0)
        self.ip_table.ips = {}
        self.network_graph.counts = [0] * len(self.network_graph.protocols)
        self.network_graph.bar_graph.setOpts(height=self.network_graph.counts)
        self.network_graph.rate_data = np.zeros(100)
        self.network_graph.rate_curve.setData(self.network_graph.rate_data)
        self.packet_count_label.setText("PACKETS: 0")
        self.packet_rate_label.setText("RATE: 0 pkts/sec")
    
    def display_packet(self, packet):
        self.packet_details.display_packet(packet)
    
    def update_stats(self, stats):
        self.packet_count_label.setText(f"PACKETS: {stats['total']}")
        self.packet_rate_label.setText(f"RATE: {stats['rate']:.1f} pkts/sec")
        self.network_graph.update_graph(stats)
        if 'ips' in stats:
            self.ip_table.update_ips(stats['ips'])
        
        stats_text = []
        if 'protocols' in stats:
            for proto, count in stats['protocols'].items():
                stats_text.append(f"{proto}: {count}")
        self.stats_label.setText(" | ".join(stats_text))

if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle('Fusion')
    window = MainWindow()
    window.show()
    sys.exit(app.exec_())