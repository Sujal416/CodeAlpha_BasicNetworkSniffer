from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime

packet_count = 0


def process_packet(packet):
    global packet_count

    if packet.haslayer(IP):
        packet_count += 1

        print("\n" + "=" * 80)
        print(f"Packet Number : {packet_count}")
        print(f"Captured Time : {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}")
        print("-" * 80)

        print(f"Source IP      : {packet[IP].src}")
        print(f"Destination IP : {packet[IP].dst}")

        if packet.haslayer(TCP):
            print("Protocol       : TCP")
            print(f"Source Port    : {packet[TCP].sport}")
            print(f"Destination Port: {packet[TCP].dport}")

        elif packet.haslayer(UDP):
            print("Protocol       : UDP")
            print(f"Source Port    : {packet[UDP].sport}")
            print(f"Destination Port: {packet[UDP].dport}")

        elif packet.haslayer(ICMP):
            print("Protocol       : ICMP")

        else:
            print("Protocol       : Other")

        print(f"Packet Length  : {len(packet)} Bytes")
        print("=" * 80)


print("=" * 80)
print("          BASIC NETWORK SNIFFER")
print("=" * 80)
print("Capturing Network Packets...")
print("Press CTRL + C to Stop")
print("=" * 80)

try:
    sniff(prn=process_packet, store=False)
except KeyboardInterrupt:
    print("\nSniffing Stopped Successfully!")