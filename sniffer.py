from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime

def process_packet(packet):
    if IP in packet:
        ip = packet[IP]
        time = datetime.now().strftime("%H:%M:%S")
        proto = "OTHER"
        if TCP in packet:
            proto = "TCP"
        elif UDP in packet:
            proto = "UDP"
        elif ICMP in packet:
            proto = "ICMP"

        print(f"\n[{time}] {proto} | {ip.src} -> {ip.dst} | Len: {len(packet)}")

        if Raw in packet:
            try:
                payload = packet[Raw].load[:100]
                print(f"Payload: {payload}")
            except:
                pass

print("=== CodeAlpha - Basic Network Sniffer ===")
print("Sniffing started... Press Ctrl+C to stop\n")
sniff(prn=process_packet, store=False)
