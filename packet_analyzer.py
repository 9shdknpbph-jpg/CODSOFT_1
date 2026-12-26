from scapy.all import sniff, IP, TCP, UDP, Raw

def analyze_packet(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = "Other"

        if packet.haslayer(TCP):
            protocol = "TCP"
        elif packet.haslayer(UDP):
            protocol = "UDP"

        payload = ""
        if packet.haslayer(Raw):
            payload = packet[Raw].load[:50]

        print(f"Source: {src_ip} | Destination: {dst_ip} | Protocol: {protocol} | Data: {payload}")

print("Starting packet capture... Browse any website in Safari.")
sniff(prn=analyze_packet, count=20, store=False)
