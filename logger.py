import csv
import os

LOG_FILE = "logs/packets.csv"


def initialize_logger():

    if not os.path.exists("logs"):
        os.makedirs("logs")

    if not os.path.isfile(LOG_FILE):
        with open(LOG_FILE, "w", newline="") as file:
            writer = csv.writer(file)

            writer.writerow([
                "Time",
                "Source IP",
                "Destination IP",
                "Protocol",
                "Source Port",
                "Destination Port",
                "Length"
            ])


def log_packet(packet_data):

    with open(LOG_FILE, "a", newline="") as file:
        writer = csv.writer(file)

        writer.writerow([
            packet_data["time"],
            packet_data["source_ip"],
            packet_data["destination_ip"],
            packet_data["protocol"],
            packet_data["source_port"],
            packet_data["destination_port"],
            packet_data["length"]
        ])