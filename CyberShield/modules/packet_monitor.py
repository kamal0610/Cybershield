from collections import defaultdict, deque
from datetime import datetime
import os
from time import monotonic

from scapy.all import ICMP, IP, TCP, UDP, sniff

alerts = []
PORT_SCAN_WINDOW_SECONDS = 10
PORT_SCAN_PORT_THRESHOLD = 8
FLOOD_WINDOW_SECONDS = 10
SYN_FLOOD_THRESHOLD = 25
ICMP_FLOOD_THRESHOLD = 30
MAX_ALERTS = 500
# Capture on the physical Wi-Fi adapter rather than a loopback, VPN, or
# VirtualBox adapter. Set IDS_INTERFACE to override this on another machine.
CAPTURE_INTERFACE = os.getenv('IDS_INTERFACE', 'Wi-Fi')
recent_connection_ports = defaultdict(deque)
recent_udp_ports = defaultdict(deque)
recent_syn_packets = defaultdict(deque)
recent_icmp_packets = defaultdict(deque)


def is_tcp_connection_attempt(packet):
    """Return true for a TCP SYN packet that starts a connection."""
    if not packet.haslayer(TCP):
        return False

    flags = int(packet[TCP].flags)
    syn = flags & 0x02
    ack = flags & 0x10
    return bool(syn and not ack)


def trim_history(history, now, window_seconds):
    while history and now - history[0] > window_seconds:
        history.popleft()


def detect_threat(packet, src_ip):
    """Return a critical detection message, if the packet matches an IDS rule."""
    now = monotonic()

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        flags = int(tcp.flags)

        # NULL and XMAS scans are commonly used for reconnaissance.
        if flags == 0:
            return 'Critical: TCP NULL scan detected'
        if flags & 0x29 == 0x29:
            return 'Critical: TCP XMAS scan detected'

        if is_tcp_connection_attempt(packet):
            port_history = recent_connection_ports[src_ip]
            port_history.append((now, tcp.dport))
            while port_history and now - port_history[0][0] > PORT_SCAN_WINDOW_SECONDS:
                port_history.popleft()

            if len({port for _, port in port_history}) >= PORT_SCAN_PORT_THRESHOLD:
                return 'Critical: suspicious TCP port scan detected'

            syn_history = recent_syn_packets[src_ip]
            syn_history.append(now)
            trim_history(syn_history, now, FLOOD_WINDOW_SECONDS)
            if len(syn_history) >= SYN_FLOOD_THRESHOLD:
                return 'Critical: possible TCP SYN flood detected'

    if packet.haslayer(UDP):
        udp = packet[UDP]
        udp_port_history = recent_udp_ports[src_ip]
        udp_port_history.append((now, udp.dport))
        while udp_port_history and now - udp_port_history[0][0] > PORT_SCAN_WINDOW_SECONDS:
            udp_port_history.popleft()

        if len({port for _, port in udp_port_history}) >= PORT_SCAN_PORT_THRESHOLD:
            return 'Critical: suspicious UDP port scan detected'

    if packet.haslayer(ICMP):
        icmp_history = recent_icmp_packets[src_ip]
        icmp_history.append(now)
        trim_history(icmp_history, now, FLOOD_WINDOW_SECONDS)
        if len(icmp_history) >= ICMP_FLOOD_THRESHOLD:
            return 'Critical: possible ICMP flood detected'
        if int(packet[ICMP].type) == 8:
            return 'Warning: ICMP echo request (ping) detected'

    return None

def process_packet(packet):

    if packet.haslayer(IP):

        src_ip = packet[IP].src

        print(f"[+] Packet from {src_ip}")  # Debug

        detection = detect_threat(packet, src_ip)
        # Normal network traffic is not an IDS alert. Only retain packets that
        # match a detection rule, with their captured source IP address.
        if not detection:
            return

        severity = 'warning' if detection.startswith('Warning:') else 'critical'
        alerts.insert(0,{
            "time": datetime.now().strftime("%H:%M:%S"),
            "ip": src_ip,
            "message": detection,
            "severity": severity
        })

        if len(alerts) > MAX_ALERTS:
            alerts.pop()

def start_monitor():
    print(f"IDS Started on interface: {CAPTURE_INTERFACE}")
    sniff(
        iface=CAPTURE_INTERFACE,
        prn=process_packet,
        store=False
    )
