from collections import defaultdict
import time
import os


packet_counter = defaultdict(int)
port_scan_counter = defaultdict(set)
ssh_attempt_counter = defaultdict(int)

THRESHOLD_PACKETS = 50
THRESHOLD_PORT_SCAN = 3
THRESHOLD_SSH_ATTEMPTS = 2


def save_alert(alert_message):

    os.makedirs("logs", exist_ok=True)

    timestamp = time.strftime(
        "%Y-%m-%d %H:%M:%S",
        time.localtime()
    )

    with open("logs/alerts.txt", "a") as file:

        file.write(f'''
==================================================
TIME : {timestamp}

ALERT : {alert_message}
==================================================

''')


def detect_intrusion(packet_data):

    alerts = []

    src_ip = packet_data["source_ip"]

    dst_port = packet_data["destination_port"]

    try:
        dst_port = int(dst_port)
    except:
        dst_port = -1

    # =========================================
    # FLOOD ATTACK DETECTION
    # =========================================

    packet_counter[src_ip] += 1

    if packet_counter[src_ip] > THRESHOLD_PACKETS:

        alert = (
            f"[ALERT] Possible Flood Attack "
            f"from {src_ip}"
        )

        alerts.append(alert)

        save_alert(alert)

    # =========================================
    # PORT SCAN DETECTION
    # =========================================

    if dst_port != -1:

        port_scan_counter[src_ip].add(dst_port)

        if len(port_scan_counter[src_ip]) > THRESHOLD_PORT_SCAN:

            alert = (
                f"[ALERT] Possible Port Scan "
                f"from {src_ip}"
            )

            alerts.append(alert)

            save_alert(alert)

    # =========================================
    # SUSPICIOUS PORT DETECTION
    # =========================================

    suspicious_ports = [21, 23, 137, 445, 3389]
    if dst_port in suspicious_ports:

        alert = (
            f"[WARNING] Suspicious Port Access "
            f"Detected on Port {dst_port}"
        )

        alerts.append(alert)

        save_alert(alert)

    # =========================================
    # SSH BRUTE FORCE DETECTION
    # =========================================

    if dst_port == 22:

        ssh_attempt_counter[src_ip] += 1

        if ssh_attempt_counter[src_ip] > THRESHOLD_SSH_ATTEMPTS:

            alert = (
                f"[CRITICAL] Possible SSH "
                f"Brute Force Attack from {src_ip}"
            )

            alerts.append(alert)

            save_alert(alert)

    return alerts