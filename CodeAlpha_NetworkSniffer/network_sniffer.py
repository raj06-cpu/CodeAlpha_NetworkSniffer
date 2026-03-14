from scapy.all import sniff, IP, TCP, UDP, Raw
from datetime import datetime

packet_count = 0

def process_packet(packet):
    global packet_count
    packet_count += 1

    print("\n==============================")
    print("Packet Number:", packet_count)
    print("Time:", datetime.now())

    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        print("Source IP:", src_ip)
        print("Destination IP:", dst_ip)

    if packet.haslayer(TCP):
        print("Protocol: TCP")
        print("Source Port:", packet[TCP].sport)
        print("Destination Port:", packet[TCP].dport)

    elif packet.haslayer(UDP):
        print("Protocol: UDP")
        print("Source Port:", packet[UDP].sport)
        print("Destination Port:", packet[UDP].dport)

    if packet.haslayer(Raw):
        payload = packet[Raw].load
        print("Payload Preview:", payload[:50])

    print("==============================")

print("Starting Advanced Network Sniffer...")
print("Capturing packets...\n")

sniff(prn=process_packet, store=False)