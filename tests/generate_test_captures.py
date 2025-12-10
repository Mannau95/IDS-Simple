#!/usr/bin/env python3
"""
Générateur de captures PCAP pour tester l'IDS
"""

from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, wrpcap, RandIP, RandShort
import random
import time
import os

def create_syn_flood_pcap():
    """Crée une capture avec une attaque SYN Flood"""
    print("Création de syn_flood.pcap...")
    
    packets = []
    target_ip = "192.168.1.100"
    target_port = 80
    
    # 1. Trafic normal d'abord
    for i in range(8):
        ip = IP(src=f"192.168.1.{random.randint(2, 50)}", dst=target_ip)
        tcp = TCP(sport=random.randint(1024, 65535), dport=target_port, flags="S")
        packets.append(ip/tcp)
        
        ip_reply = IP(src=target_ip, dst=ip.src)
        tcp_reply = TCP(sport=target_port, dport=tcp.sport, flags="SA")
        packets.append(ip_reply/tcp_reply)
    
    # 2. Attaque SYN Flood
    print("  Simulation SYN Flood...")
    for i in range(100):
        ip = IP(src=RandIP(), dst=target_ip)
        tcp = TCP(sport=RandShort(), dport=target_port, flags="S")
        packets.append(ip/tcp)
    
    # 3. Trafic normal supplémentaire
    for i in range(5):
        ip = IP(src=f"192.168.1.{random.randint(51, 100)}", dst=target_ip)
        tcp = TCP(sport=random.randint(1024, 65535), dport=443, flags="S")
        packets.append(ip/tcp)
    
    wrpcap("syn_flood.pcap", packets)
    print(f"  ✅ Fichier créé: syn_flood.pcap ({len(packets)} paquets)")

def create_port_scan_pcap():
    """Crée une capture avec un scan de ports"""
    print("Création de port_scan.pcap...")
    
    packets = []
    target_ip = "192.168.1.50"
    attacker_ip = "10.0.1.100"
    
    ports_to_scan = [21, 22, 23, 25, 53, 80, 443, 8080, 3306, 3389]
    
    for port in ports_to_scan:
        ip = IP(src=attacker_ip, dst=target_ip)
        tcp = TCP(sport=RandShort(), dport=port, flags="S")
        packets.append(ip/tcp)
        
        ip_reply = IP(src=target_ip, dst=attacker_ip)
        tcp_reply = TCP(sport=port, dport=tcp.sport, flags="R")
        packets.append(ip_reply/tcp_reply)
    
    wrpcap("port_scan.pcap", packets)
    print(f"  ✅ Fichier créé: port_scan.pcap ({len(packets)} paquets)")

def create_normal_traffic_pcap():
    """Crée une capture avec du trafic normal"""
    print("Création de normal_traffic.pcap...")
    
    packets = []
    
    # Trafic HTTP normal
    for i in range(20):
        ip = IP(src=f"192.168.1.{random.randint(10, 50)}", dst="93.184.216.34")
        tcp = TCP(sport=random.randint(49152, 65535), dport=80, flags="S")
        packets.append(ip/tcp)
        
        ip_reply = IP(src="93.184.216.34", dst=ip.src)
        tcp_reply = TCP(sport=80, dport=tcp.sport, flags="SA")
        packets.append(ip_reply/tcp_reply)
    
    # Trafic DNS
    for i in range(10):
        ip = IP(src=f"192.168.1.{random.randint(10, 50)}", dst="8.8.8.8")
        udp = UDP(sport=random.randint(1024, 65535), dport=53)
        dns = DNS(rd=1, qd=DNSQR(qname="google.com"))
        packets.append(ip/udp/dns)
    
    # Pings normaux
    for i in range(5):
        ip = IP(src="192.168.1.10", dst="192.168.1.1")
        icmp = ICMP(type=8, code=0)
        packets.append(ip/icmp)
        
        ip_reply = IP(src="192.168.1.1", dst="192.168.1.10")
        icmp_reply = ICMP(type=0, code=0)
        packets.append(ip_reply/icmp_reply)
    
    wrpcap("normal_traffic.pcap", packets)
    print(f"  ✅ Fichier créé: normal_traffic.pcap ({len(packets)} paquets)")

def main():
    """Fonction principale"""
    print("=" * 60)
    print("Générateur de captures PCAP de test")
    print("=" * 60)
    
    # Crée les captures
    create_syn_flood_pcap()
    print()
    
    create_port_scan_pcap()
    print()
    
    create_normal_traffic_pcap()
    print()
    
    print("=" * 60)
    print("✅ Toutes les captures ont été créées")
    print("=" * 60)
    
    # Vérifie
    print("\n📁 Fichiers créés:")
    for f in ["syn_flood.pcap", "port_scan.pcap", "normal_traffic.pcap"]:
        if os.path.exists(f):
            size = os.path.getsize(f)
            print(f"  ✅ {f} ({size} octets)")
        else:
            print(f"  ❌ {f} - NON TROUVÉ")

if __name__ == "__main__":
    main()