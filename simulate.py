from scapy.all import ARP, DNS, DNSQR, IP, TCP, UDP, Ether, RandShort, send, sendp

TARGET = "192.0.2.10"

print("Port scan")
send(IP(dst=TARGET) / TCP(sport=40000, dport=(1, 30), flags="S"), verbose=False)

print("SYN flood")
send(IP(dst=TARGET) / TCP(sport=RandShort(), dport=80, flags="S"), count=150, verbose=False)

print("ARP spoofing")
for mac in ["02:00:00:00:00:01", "02:00:00:00:00:02"]:
    packet = Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc="192.0.2.1", hwsrc=mac, pdst="192.0.2.1")
    sendp(packet, verbose=False)

print("Suspicious DNS")
name = "a1b2c3d4e5" * 6 + ".example.com"
send(IP(dst=TARGET) / UDP(sport=40000, dport=53) / DNS(qd=DNSQR(qname=name)), verbose=False)
