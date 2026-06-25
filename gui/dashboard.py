import sys
import threading
import psutil
import subprocess
import webbrowser
import os
from PyQt5.QtWidgets import (
    QApplication,
    QWidget,
    QLabel,
    QPushButton,
    QListWidget,
    QVBoxLayout,
    QHBoxLayout,
    QMessageBox,
    QTextEdit,
    QComboBox,
    QLineEdit,
    QInputDialog,
    QDialog,
    QTableWidget,
    QTableWidgetItem
)

from datetime import datetime

from PyQt5.QtGui import QPixmap
from PyQt5.QtCore import Qt

from sniffer import PacketSniffer
from alerts import detect_intrusion

class LogsWindow(QDialog):

    def __init__(self):
        super().__init__()

        self.setWindowTitle("Packet Logs")
        self.resize(1000, 600)

        layout = QVBoxLayout()

        self.table = QTableWidget()

        self.table.setColumnCount(4)

        self.table.setHorizontalHeaderLabels([
            "Timestamp",
            "Source IP",
            "Destination IP",
            "Protocol"
        ])

        layout.addWidget(self.table)

        self.setLayout(layout)

        self.load_logs()

    def load_logs(self):

        try:

            with open("data/packets.txt", "r") as file:

                lines = file.readlines()

            timestamp = ""
            src = ""
            dst = ""
            protocol = ""

            row = 0

            for line in lines:

                if "Timestamp" in line:
                    timestamp = line.split(":", 1)[1].strip()

                elif "Source IP" in line:
                    src = line.split(":", 1)[1].strip()

                elif "Destination IP" in line:
                    dst = line.split(":", 1)[1].strip()

                elif "Protocol" in line:

                    protocol = line.split(":", 1)[1].strip()

                    self.table.insertRow(row)

                    self.table.setItem(
                        row, 0,
                        QTableWidgetItem(timestamp)
                    )

                    self.table.setItem(
                        row, 1,
                        QTableWidgetItem(src)
                    )

                    self.table.setItem(
                        row, 2,
                        QTableWidgetItem(dst)
                    )

                    self.table.setItem(
                        row, 3,
                        QTableWidgetItem(protocol)
                    )

                    row += 1

        except Exception as e:

            print("Log Error:", e)

class PacketDashboard(QWidget):

    def __init__(self):
        super().__init__()

        self.setWindowTitle("Network Packet Sniffer")
        self.setGeometry(200, 100, 750, 850)
        self.security_passcode = "112233"
        self.sniffer = PacketSniffer(self.display_packet)
        self.total_packets = 0
        self.tcp_packets = 0
        self.udp_packets = 0
        self.icmp_packets = 0
        self.dns_packets = 0
        self.other_packets = 0
        self.setup_ui()

    def authenticate_user(self):

        passcode, ok = QInputDialog.getText(
            self,
            "Security Authentication",
            "Enter 6-digit Passcode:",
            QLineEdit.Password
        )

        if not ok:
            return False

        if passcode == self.security_passcode:
            return True

        QMessageBox.critical(
            self,
            "Access Denied",
            "Incorrect Passcode!"
        )

        return False

    def setup_ui(self):

        self.setStyleSheet("""
            QWidget {
                background-color: #050816;
                color: white;
                font-family: Arial;
            }

            QPushButton {
                background-color: #ff0000;
                color: white;
                font-size: 15px;
                font-weight: bold;
                padding: 10px;
                border: 2px solid white;
                border-radius: 8px;
            }

            QPushButton:hover {
                background-color: #b30000;
            }

            QListWidget {
                background-color: white;
                color: black;
                font-size: 14px;
                border-radius: 5px;
            }

            QTextEdit {
                background-color: #111111;
                color: #00ff66;
                font-size: 12px;
                border: 2px solid #333;
            }

            QComboBox {
                background-color: white;
                color: black;
                padding: 5px;
                border-radius: 5px;
            }
        """)

        main_layout = QVBoxLayout()

        # PROJECT INFO BUTTON
        self.project_button = QPushButton("Project Info")

        self.project_button.clicked.connect(
            self.show_project_info
        )

        self.project_button.setFixedWidth(160)

        main_layout.addWidget(
            self.project_button,
            alignment=Qt.AlignCenter
        )

        # TITLE
        title = QLabel("Network Packet Sniffer")

        title.setAlignment(Qt.AlignCenter)

        title.setStyleSheet("""
            font-size: 28px;
            font-weight: bold;
            margin-top: 15px;
            margin-bottom: 15px;
            color: cyan;
        """)

        main_layout.addWidget(title)

        # IMAGE
        self.image_label = QLabel()

        pixmap = QPixmap("sniffer.png")

        self.image_label.setPixmap(
            pixmap.scaled(
                260,
                260,
                Qt.KeepAspectRatio,
                Qt.SmoothTransformation
            )
        )

        self.image_label.setAlignment(Qt.AlignCenter)

        main_layout.addWidget(self.image_label)

        # INTERFACE SELECTOR
        self.interface_selector = QComboBox()

        interfaces = psutil.net_if_addrs().keys()

        for interface in interfaces:
            self.interface_selector.addItem(interface)

        self.interface_selector.setFixedWidth(200)

        main_layout.addWidget(
            self.interface_selector,
            alignment=Qt.AlignCenter
        )

        # FILTER TITLE
        filter_title = QLabel("Select Packet Filters")

        filter_title.setAlignment(Qt.AlignCenter)

        filter_title.setStyleSheet("""
            font-size: 16px;
            font-weight: bold;
            margin-top: 10px;
        """)

        main_layout.addWidget(filter_title)

        # FILTER LIST
        self.filter_listbox = QListWidget()

        self.filter_listbox.setSelectionMode(
            QListWidget.MultiSelection
        )

        filters = [
            "All",
            "tcp",
            "udp",
            "icmp",
            "tcp port 80",
            "tcp port 443",
            "port 53"
        ]

        for item in filters:
            self.filter_listbox.addItem(item)

        self.filter_listbox.setFixedSize(180, 150)

        main_layout.addWidget(
            self.filter_listbox,
            alignment=Qt.AlignCenter
        )

        # BUTTON SECTION
        button_layout = QHBoxLayout()

        # VIEW LOGS BUTTON
        self.logs_button = QPushButton("View Logs")
        self.session_button = QPushButton("Session Logs")

        self.session_button.clicked.connect(
            self.view_session_logs
        )
        self.logs_button.clicked.connect(
            self.view_logs
        )

        # START BUTTON
        self.start_button = QPushButton("Start Sniffing")

        self.start_button.clicked.connect(
            self.start_sniffing
        )

        # STOP BUTTON
        self.stop_button = QPushButton("Stop Sniffing")

        self.stop_button.clicked.connect(
            self.stop_sniffing
        )

        # CAPTURED DATA BUTTON
        self.data_button = QPushButton("Captured Data")

        self.data_button.clicked.connect(
            self.show_data
        )

        center_buttons = QVBoxLayout()

        center_buttons.addWidget(self.start_button)
        center_buttons.addWidget(self.stop_button)

        button_layout.addWidget(self.logs_button)

        button_layout.addLayout(center_buttons)

        button_layout.addWidget(self.data_button)

        main_layout.addSpacing(20)

        main_layout.addLayout(button_layout)

        # STATUS LABEL
        self.status_label = QLabel(
            "SYSTEM STATUS : READY"
        )

        self.status_label.setAlignment(Qt.AlignCenter)

        self.status_label.setStyleSheet("""
            background-color: #1e293b;
            color: #00ff66;
            padding: 12px;
            font-size: 16px;
            font-weight: bold;
            border-radius: 8px;
            margin-top: 15px;
        """)

        main_layout.addWidget(self.status_label)

        # OUTPUT AREA
        self.output_area = QTextEdit()

        self.output_area.setReadOnly(True)

        main_layout.addWidget(self.output_area)

        self.setLayout(main_layout)

    # PROJECT INFO
    def show_project_info(self):
        file_path = os.path.realpath("gui/project_info.htm")
        webbrowser.open(f"file://{file_path}")
    #session logs
    def view_session_logs(self):

        try:

            with open(
                "data/session_log.txt",
                "r"
            ) as file:

                content = file.read()

            QMessageBox.information(
                self,
                "Session Logs",
                content
            )

        except:

            QMessageBox.warning(
                self,
                "Error",
                "No session logs found."
            )

    # START SNIFFING
    def start_sniffing(self):

        if not self.authenticate_user():
            return

        if self.sniffer.running:

            QMessageBox.warning(
                self,
                "Warning",
                "Sniffer already running"
            )

            return

        selected_items = self.filter_listbox.selectedItems()

        filters = [item.text().strip().lower()
                for item in selected_items]

        filter_expr = ""

        if filters and "all" not in filters:

            filter_expr = " or ".join(filters)

        else:

            filter_expr = ""

        interface = self.interface_selector.currentText()

        self.status_label.setText(
            "SYSTEM STATUS : SNIFFING STARTED"
        )

        start_time = datetime.now()

        os.makedirs("data", exist_ok=True)

        with open("data/session_log.txt", "a") as file:

            file.write(
                f"\n[STARTED] {start_time.strftime('%Y-%m-%d %H:%M:%S')}\n"
            )

        self.output_area.append(
            "[+] Packet sniffing started...\n"
        )

        sniffing_thread = threading.Thread(
            target=self.sniffer.start_sniffing,
            args=(interface, filter_expr)
        )
        print("INTERFACE:", interface)
        sniffing_thread.daemon = True

        sniffing_thread.start()

    # STOP SNIFFING
    def stop_sniffing(self):

        if not self.authenticate_user():
            return
        
        self.sniffer.stop_sniffing()
        stop_time = datetime.now()

        with open("data/session_log.txt", "a") as file:

            file.write(
                f"[STOPPED] {stop_time.strftime('%Y-%m-%d %H:%M:%S')}\n"
            )

        self.status_label.setText(
            "SYSTEM STATUS : SNIFFING STOPPED"
        )

        self.output_area.append(
            "[!] Packet sniffing stopped.\n"
        )

    # DISPLAY PACKETS
    def display_packet(self, packet_data):

        self.total_packets += 1

        protocol = packet_data["protocol"]

        if protocol == "TCP":
            self.tcp_packets += 1

        elif protocol == "UDP":
            self.udp_packets += 1

        elif protocol == "ICMP":
            self.icmp_packets += 1

        elif protocol == "DNS":
            self.dns_packets += 1

        else:
            self.other_packets += 1

        packet_text = f'''
    ==================================================
    TIME : {packet_data["time"]}

    SOURCE IP : {packet_data["source_ip"]}
    DESTINATION IP : {packet_data["destination_ip"]}

    PROTOCOL : {packet_data["protocol"]}

    SOURCE PORT : {packet_data["source_port"]}
    DESTINATION PORT : {packet_data["destination_port"]}

    ==================================================
    '''

        self.output_area.append(packet_text)

        alerts = detect_intrusion(packet_data)

        for alert in alerts:

            self.output_area.append(
                f'<span style="color:red;">{alert}</span>'
            )

            self.status_label.setText(alert)

    # VIEW LOGS
    def view_logs(self):

        if not self.authenticate_user():
            return

        self.logs_window = LogsWindow()

        self.logs_window.exec_()

    # CAPTURED DATA
    def show_data(self):

        QMessageBox.information(
            self,
            "Captured Packet Statistics",

            f"""
    ====================================

    TOTAL PACKETS :
    {self.total_packets}

    ------------------------------------

    TCP PACKETS :
    {self.tcp_packets}

    ------------------------------------

    UDP PACKETS :
    {self.udp_packets}

    ------------------------------------

    ICMP PACKETS :
    {self.icmp_packets}

    ------------------------------------

    DNS PACKETS :
    {self.dns_packets}

    ------------------------------------

    OTHER PACKETS :
    {self.other_packets}

    ====================================
            """
        )


def start_dashboard():

    app = QApplication(sys.argv)

    dashboard = PacketDashboard()

    dashboard.show()

    sys.exit(app.exec_())