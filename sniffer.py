from scapy import packet
from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP
import socket
import time
import os
from scapy.layers.dns import DNS, DNSQR

protocol_names = {
    1: "ICMP",
    6: "TCP",
    17: "UDP"
}




def get_domain_name(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return "Unknown"


class PacketSniffer:

    def __init__(self, callback):

        self.callback = callback
        self.running = False

    def packet_sniffer(self, packet):

        if not self.running:
            return True

        if packet.haslayer(IP):

            src_ip = packet[IP].src
            dst_ip = packet[IP].dst

            protocol = packet[IP].proto
            protocol_name = protocol_names.get(protocol, "Unknown")

            timestamp = time.strftime(
                "%Y-%m-%d %H:%M:%S",
                time.localtime()
            )

            src_domain = get_domain_name(src_ip)
            dst_domain = get_domain_name(dst_ip)

            packet_data = {
                "time": timestamp,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_domain": src_domain,
                "destination_domain": dst_domain,
                "protocol": protocol_name,
                "source_port": "-",
                "destination_port": "-",
                "length": len(packet)
            }

            if packet.haslayer(DNS):
                packet_data["protocol"] = "DNS"

            if packet.haslayer(DNSQR):
                print(packet[DNSQR].qname)

            if packet.haslayer(TCP):
                packet_data["source_port"] = packet[TCP].sport
                packet_data["destination_port"] = packet[TCP].dport

            elif packet.haslayer(UDP):
                packet_data["source_port"] = packet[UDP].sport
                packet_data["destination_port"] = packet[UDP].dport

            self.callback(packet_data)

            self.save_packet(packet_data)

    def save_packet(self, packet_data):

        os.makedirs("data", exist_ok=True)

        with open("data/packets.txt", "a") as file:

            file.write(f'''
=================================================
Timestamp : {packet_data["time"]}
Source IP : {packet_data["source_ip"]}
Destination IP : {packet_data["destination_ip"]}
Protocol : {packet_data["protocol"]}
=================================================

''')

    def stop_filter(self, packet):

        return not self.running

    def start_sniffing(self, interface, filter_expr=""):

        self.running = True
        try:
            sniff(
                iface=interface,
                prn=self.packet_sniffer,
                filter=filter_expr,
                store=False,
                stop_filter=self.stop_filter
            )
        except Exception as e:
            print("Sniffing Error:", e)

    def stop_sniffing(self):

        self.running = False
