import sqlite3

DB_NAME = "database/packets.db"


def initialize_database():

    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    cursor.execute('''
    CREATE TABLE IF NOT EXISTS packets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        time TEXT,
        source_ip TEXT,
        destination_ip TEXT,
        protocol TEXT,
        source_port TEXT,
        destination_port TEXT,
        length INTEGER
    )
    ''')

    connection.commit()
    connection.close()


def insert_packet(packet_data):

    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    cursor.execute('''
    INSERT INTO packets (
        time,
        source_ip,
        destination_ip,
        protocol,
        source_port,
        destination_port,
        length
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', (
        packet_data["time"],
        packet_data["source_ip"],
        packet_data["destination_ip"],
        packet_data["protocol"],
        packet_data["source_port"],
        packet_data["destination_port"],
        packet_data["length"]
    ))

    connection.commit()
    connection.close()