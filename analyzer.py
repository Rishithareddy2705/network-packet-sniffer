from scapy.all import IP, TCP, UDP, ICMP
from datetime import datetime


def analyze_packet(packet):

    try:
        packet_info = {
            "time": datetime.now().strftime("%H:%M:%S"),
            "source_ip": "N/A",
            "destination_ip": "N/A",
            "protocol": "OTHER",
            "source_port": "-",
            "destination_port": "-",
            "length": len(packet)
        }

        if packet.haslayer(IP):
            packet_info["source_ip"] = packet[IP].src
            packet_info["destination_ip"] = packet[IP].dst

        if packet.haslayer(TCP):
            packet_info["protocol"] = "TCP"
            packet_info["source_port"] = packet[TCP].sport
            packet_info["destination_port"] = packet[TCP].dport

        elif packet.haslayer(UDP):
            packet_info["protocol"] = "UDP"
            packet_info["source_port"] = packet[UDP].sport
            packet_info["destination_port"] = packet[UDP].dport

        elif packet.haslayer(ICMP):
            packet_info["protocol"] = "ICMP"

        return packet_info

    except Exception as e:
        print("Packet Analysis Error:", e)
        return None