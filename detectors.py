import time
from collections import Counter, defaultdict

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP

SCAN_PORTS = 15
SCAN_SECONDS = 10
FLOOD_PACKETS = 100
FLOOD_SECONDS = 5
DNS_LABEL_LENGTH = 50
ALERT_COOLDOWN = 60

alerts = []
protocols = Counter()
top_ips = Counter()

arp_table = {}
scans = defaultdict(list)
floods = defaultdict(list)
last_alert = {}


def add_alert(name, source, details):
    now = time.time()
    if now - last_alert.get((name, source), 0) < ALERT_COOLDOWN:
        return
    last_alert[(name, source)] = now

    alert = {
        "time": time.strftime("%H:%M:%S"),
        "name": name,
        "source": source,
        "details": details,
    }
    alerts.append(alert)
    print(f"[{alert['time']}] {name} | {source} | {details}", flush=True)


def check_port_scan(source, target, port):
    now = time.time()
    key = (source, target)
    scans[key] = [(t, p) for t, p in scans[key] if now - t < SCAN_SECONDS]
    scans[key].append((now, port))

    ports = {p for t, p in scans[key]}
    if len(ports) >= SCAN_PORTS:
        add_alert("Port scan", source, f"{len(ports)} ports tried on {target}")
        scans[key] = []


def check_syn_flood(target, port):
    now = time.time()
    key = (target, port)
    floods[key] = [t for t in floods[key] if now - t < FLOOD_SECONDS]
    floods[key].append(now)

    if len(floods[key]) >= FLOOD_PACKETS:
        add_alert("SYN flood", "many", f"{len(floods[key])} SYN packets to {target}:{port}")
        floods[key] = []


def check_arp(ip, mac):
    if ip == "0.0.0.0":
        return
    old_mac = arp_table.get(ip)
    if old_mac and old_mac != mac:
        add_alert("ARP spoofing", ip, f"MAC changed from {old_mac} to {mac}")
    arp_table[ip] = mac


def check_dns(source, name):
    longest = max(len(label) for label in name.split("."))
    if longest >= DNS_LABEL_LENGTH:
        add_alert("Suspicious DNS", source, f"Very long name: {name[:30]!r}...")


def handle_packet(packet):
    if packet.haslayer(ARP):
        protocols["ARP"] += 1
        check_arp(packet[ARP].psrc, packet[ARP].hwsrc)
        return

    if not packet.haslayer(IP):
        protocols["Other"] += 1
        return

    source = packet[IP].src
    target = packet[IP].dst
    top_ips[source] += 1

    if packet.haslayer(TCP):
        protocols["TCP"] += 1
        if packet[TCP].flags == "S":
            check_port_scan(source, target, packet[TCP].dport)
            check_syn_flood(target, packet[TCP].dport)
    elif packet.haslayer(UDP):
        protocols["UDP"] += 1
    elif packet.haslayer(ICMP):
        protocols["ICMP"] += 1
    else:
        protocols["Other"] += 1

    if packet.haslayer(DNSQR) and packet[DNS].qr == 0:
        name = packet[DNSQR].qname.decode(errors="replace")
        check_dns(source, name)
