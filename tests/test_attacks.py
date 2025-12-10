#!/usr/bin/env python3
"""
Script pour tester l'IDS en simulant des attaques
"""

from scapy.all import * 
from scapy.all import  IP, TCP
import threading
import time

def syn_flood_test(target_ip="192.168.1.100", target_port=80, duration=5):
    """Teste la détection de SYN flood"""
    print(f"Simulation SYN Flood vers {target_ip}:{target_port} pendant {duration}s")
    
    end_time = time.time() + duration
    packet_count = 0
    
    while time.time() < end_time:
        # Crée un paquet SYN avec IP source aléatoire
        ip = IP(src=RandIP(), dst=target_ip)
        tcp = TCP(sport=RandShort(), dport=target_port, flags="S")
        send(ip/tcp, verbose=0)
        packet_count += 1
        
        if packet_count % 10 == 0:
            print(f"  {packet_count} SYN envoyés...")
    
    print(f"SYN Flood terminé: {packet_count} paquets envoyés")

def port_scan_test(target_ip="192.168.1.100", duration=10):
    """Teste la détection de scan de ports"""
    print(f"Simulation Port Scan sur {target_ip} pendant {duration}s")
    
    ports = [21, 22, 23, 25, 53, 80, 443, 3306, 8080]
    end_time = time.time() + duration
    
    while time.time() < end_time:
        for port in ports:
            ip = IP(src="192.168.1.50", dst=target_ip)
            tcp = TCP(sport=RandShort(), dport=port, flags="S")
            send(ip/tcp, verbose=0)
            time.sleep(0.1)  # Petit délai entre chaque port
    
    print("Port Scan terminé")

if __name__ == "__main__":
    print("=== Test de l'IDS ===")
    print("Lance d'abord l'IDS dans un autre terminal:")
    print("  python3 ids_scapy.py -i eth0")
    print()
    
    # Demande confirmation
    input("Appuie sur Entrée quand l'IDS est lancé...")
    
    # Lance les tests
    target = input("Adresse IP cible [192.168.1.100]: ") or "192.168.1.100"
    
    print("\n1. Test SYN Flood...")
    syn_flood_test(target, duration=3)
    
    time.sleep(2)
    
    print("\n2. Test Port Scan...")
    port_scan_test(target, duration=5)
    
    print("\n=== Tests terminés ===")
    print("Vérifie les alertes dans l'autre terminal!")