#!/usr/bin/env python3
"""
CodeAlpha - Task 1 : Basic Network Sniffer

Objectifs couverts :
  1. Capturer des paquets reseau (Scapy)
  2. Analyser leur structure (couches) et leur contenu (payload)
  3. Comprendre le flux des donnees et les protocoles (services, DNS, conversations)
  4. Utiliser la bibliotheque scapy
  5. Afficher IP source/destination, protocoles et payloads

Usage (terminal lance en Administrateur) :
    python network_sniffer.py                   # 20 paquets
    python network_sniffer.py -c 0              # temps reel, Ctrl+C pour arreter
    python network_sniffer.py -v                # mode detaille (structure du paquet)
    python network_sniffer.py -f "tcp port 443" # filtre BPF
    python network_sniffer.py -o capture.pcap   # export pour Wireshark

A utiliser uniquement sur son propre reseau ou avec autorisation.
"""

import argparse
from collections import Counter
from datetime import datetime

from scapy.all import sniff, wrpcap, conf
from scapy.layers.dns import DNSQR
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether, ARP
from scapy.packet import Raw

PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}

SERVICES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 143: "IMAP", 443: "HTTPS", 445: "SMB", 3389: "RDP",
}

HTTP_START = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"HTTP/")

captured = []
proto_count = Counter()
ip_count = Counter()
flows = Counter()
total_bytes = 0


def layer_chain(packet):
    """Retourne la structure du paquet, ex : Ethernet / IP / TCP / Raw."""
    names = []
    layer = packet
    while layer.name != "NoPayload":
        names.append(layer.name)
        layer = layer.payload
    return " / ".join(names)


def payload_preview(packet, max_len=60):
    """Affiche un extrait lisible du contenu (payload) du paquet."""
    if not packet.haslayer(Raw):
        print("    Payload : aucun")
        return
    raw = bytes(packet[Raw].load)
    printable = "".join(chr(b) if 32 <= b < 127 else "." for b in raw[:max_len])
    print(f"    Payload ({len(raw)} octets) : {printable}")
    if raw.startswith(HTTP_START):
        first_line = raw.split(b"\r\n")[0].decode(errors="replace")
        print(f"    >> HTTP non chiffre detecte : {first_line}")


def service_name(sport, dport):
    return SERVICES.get(dport) or SERVICES.get(sport)


def show_verbose(packet):
    """Structure du paquet et champs d'en-tete (mode -v)."""
    print(f"    Structure : {layer_chain(packet)}")
    if packet.haslayer(IP):
        ip = packet[IP]
        print(f"    En-tete IP : version={ip.version} longueur={ip.len} id={ip.id} "
              f"ttl={ip.ttl} checksum={ip.chksum}")
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        print(f"    En-tete TCP : seq={tcp.seq} ack={tcp.ack} fenetre={tcp.window}")


def process_packet(packet, verbose=False):
    global total_bytes
    captured.append(packet)
    total_bytes += len(packet)
    now = datetime.now().strftime("%H:%M:%S")
    print(f"\n[{len(captured)}] {now} | {len(packet)} octets")

    if packet.haslayer(Ether):
        eth = packet[Ether]
        print(f"    MAC  : {eth.src} -> {eth.dst}")

    if packet.haslayer(ARP):
        arp = packet[ARP]
        proto_count["ARP"] += 1
        action = "demande" if arp.op == 1 else "reponse"
        print(f"    ARP  ({action}) : {arp.psrc} ({arp.hwsrc}) -> {arp.pdst}")
        if verbose:
            print(f"    Structure : {layer_chain(packet)}")
        return

    if packet.haslayer(IP):
        ip = packet[IP]
        proto = PROTOCOLS.get(ip.proto, f"Autre ({ip.proto})")
        proto_count[proto] += 1
        ip_count[ip.src] += 1
        ip_count[ip.dst] += 1
        print(f"    IP   : {ip.src} -> {ip.dst} | Protocole : {proto} | TTL : {ip.ttl}")
        src, dst = ip.src, ip.dst
    elif packet.haslayer(IPv6):
        ip6 = packet[IPv6]
        proto_count["IPv6"] += 1
        print(f"    IPv6 : {ip6.src} -> {ip6.dst}")
        if verbose:
            print(f"    Structure : {layer_chain(packet)}")
        return
    else:
        proto_count["Autre"] += 1
        return

    sport = dport = None
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        sport, dport = tcp.sport, tcp.dport
        svc = service_name(sport, dport)
        print(f"    TCP  : port {sport} -> {dport} | Flags : {tcp.flags}"
              + (f" | Service : {svc}" if svc else ""))
        flows[("TCP", src, sport, dst, dport)] += 1
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        sport, dport = udp.sport, udp.dport
        svc = service_name(sport, dport)
        print(f"    UDP  : port {sport} -> {dport}" + (f" | Service : {svc}" if svc else ""))
        flows[("UDP", src, sport, dst, dport)] += 1
        if packet.haslayer(DNSQR):
            qname = packet[DNSQR].qname.decode(errors="replace")
            print(f"    >> Requete DNS pour : {qname}")
    elif packet.haslayer(ICMP):
        icmp = packet[ICMP]
        kind = {0: "echo reply", 8: "echo request (ping)"}.get(icmp.type, "autre")
        print(f"    ICMP : type {icmp.type} ({kind})")
        flows[("ICMP", src, None, dst, None)] += 1

    if verbose:
        show_verbose(packet)
    payload_preview(packet)


def print_summary():
    print("\n" + "=" * 60)
    print("RESUME DE LA CAPTURE")
    print("=" * 60)
    print(f"Paquets captures : {len(captured)} | Volume : {total_bytes} octets")

    print("\nProtocoles :")
    for proto, n in proto_count.most_common():
        print(f"  {proto:<10} {n}")

    print("\nAdresses IP les plus actives :")
    for addr, n in ip_count.most_common(5):
        print(f"  {addr:<40} {n} paquets")

    print("\nConversations principales (flux de donnees) :")
    for (proto, src, sport, dst, dport), n in flows.most_common(5):
        left = f"{src}:{sport}" if sport else src
        right = f"{dst}:{dport}" if dport else dst
        print(f"  {proto:<5} {left} -> {right}  ({n} paquets)")


def main():
    parser = argparse.ArgumentParser(description="Basic Network Sniffer (CodeAlpha Task 1)")
    parser.add_argument("-c", "--count", type=int, default=20,
                        help="Nombre de paquets (0 = illimite, temps reel)")
    parser.add_argument("-f", "--filter", default="", help="Filtre BPF, ex: 'tcp port 80'")
    parser.add_argument("-i", "--iface", default=None, help="Interface reseau")
    parser.add_argument("-o", "--output", default=None, help="Fichier .pcap de sortie")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Affiche la structure du paquet et les champs d'en-tete")
    args = parser.parse_args()

    print("=== Network Sniffer - CodeAlpha ===")
    print(f"Interface : {args.iface or conf.iface}")
    print(f"Filtre    : {args.filter or 'aucun'}")
    print("Ctrl+C pour arreter.\n")

    try:
        sniff(iface=args.iface, filter=args.filter or None, count=args.count,
              store=False, prn=lambda p: process_packet(p, args.verbose))
    except KeyboardInterrupt:
        print("\nCapture interrompue.")
    except PermissionError:
        print("Erreur : lance le terminal en Administrateur.")
        return

    print_summary()

    if args.output and captured:
        wrpcap(args.output, captured)
        print(f"\nCapture sauvegardee dans {args.output}")


if __name__ == "__main__":
    main()