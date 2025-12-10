#!/usr/bin/env python3
"""
IDS Simple avec Scapy
Auteur: [Ton Nom]
Date: [Date]
Description: Système de détection d'intrusion basique
"""

import argparse
import logging
import json
import time
import sys
from datetime import datetime
from collections import defaultdict
import colorama
from colorama import Fore, Style

# Initialisation de colorama pour les couleurs
colorama.init()

# Configuration du logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('ids.log'),
        logging.StreamHandler()
    ]
)

class SimpleIDS:
    def __init__(self, interface=None, rules_file="rules/default_rules.json"):
        """
        Initialise l'IDS
        
        Args:
            interface: Interface réseau à surveiller (ex: eth0, wlan0)
            rules_file: Fichier JSON contenant les règles
        """
        self.interface = interface
        self.rules_file = rules_file
        self.rules = self.load_rules()
        self.alerts = []
        self.packet_count = 0
        
        # Compteurs pour détection d'attaques
        self.syn_counter = defaultdict(int)
        self.port_scan_counter = defaultdict(int)
        self.icmp_counter = defaultdict(int)
        
        # Seuils de détection (ajustables)
        self.THRESHOLDS = {
            "syn_flood": 10,      # 10 SYN/s = possible SYN flood
            "port_scan": 5,       # 5 ports différents/min = scan
            "icmp_flood": 20,     # 20 ICMP/s = possible flood
        }
        
        # Timers pour les compteurs
        self.last_syn_check = time.time()
        self.last_port_scan_check = time.time()
        self.last_icmp_check = time.time()
        
        # Ports connus pour malwares (à compléter)
        self.malware_ports = [6667, 31337, 12345, 4444, 1337, 5555, 9999]
        
        # IPs réservées/anormales
        self.reserved_ips = ["0.0.0.0", "127.0.0.1", "255.255.255.255", 
                           "224.0.0.0", "224.0.0.1", "239.255.255.250"]
        
        logging.info(f"IDS initialisé sur l'interface: {interface or 'toutes'}")
    
    def load_rules(self):
        """Charge les règles depuis un fichier JSON"""
        default_rules = {
            "syn_flood": {
                "enabled": True,
                "description": "Détection d'attaque SYN flood",
                "threshold": 10
            },
            "port_scan": {
                "enabled": True,
                "description": "Détection de scan de ports",
                "threshold": 5
            },
            "ping_flood": {
                "enabled": True,
                "description": "Détection de ping flood (ICMP)",
                "threshold": 20
            },
            "suspicious_ports": {
                "enabled": True,
                "description": "Connexions sur ports suspects",
                "ports": [23, 4444, 31337, 6667]  # Telnet, Metasploit, Back Orifice, IRC
            },
            "arp_spoofing": {
                "enabled": True,
                "description": "Détection ARP spoofing"
            },
            "large_packets": {
                "enabled": True,
                "description": "Détection de paquets volumineux",
                "threshold": 1500  # MTU standard
            }
        }
        
        try:
            with open(self.rules_file, 'r') as f:
                rules = json.load(f)
                logging.info(f"Règles chargées depuis {self.rules_file}")
                return rules
        except FileNotFoundError:
            logging.warning(f"Fichier de règles {self.rules_file} non trouvé, utilisation des règles par défaut")
            return default_rules
    
    def packet_callback(self, packet):
        """
        Callback appelé pour chaque paquet capturé
        
        Args:
            packet: Paquet réseau capturé par Scapy
        """
        self.packet_count += 1
        
        # Affiche un point pour montrer l'activité
        if self.packet_count % 100 == 0:
            print(f"{Fore.CYAN}[{self.packet_count} paquets analysés]{Style.RESET_ALL}")
        
        # Analyse le paquet
        self.analyze_packet(packet)
    
    def analyze_packet(self, packet):
        """Analyse un paquet et cherche des signes d'attaque"""
        
        # Vérifie si c'est un paquet IP (sinon on ignore)
        if not packet.haslayer('IP'):
            # Mais on peut analyser ARP même sans IP
            if packet.haslayer('ARP'):
                self.analyze_arp(packet)
            return
        
        ip_src = packet['IP'].src
        ip_dst = packet['IP'].dst
        current_time = time.time()
        
        # === DÉTECTIONS PRINCIPALES ===
        
        # Détection SYN Flood
        if packet.haslayer('TCP') and packet['TCP'].flags == 2:  # SYN flag (2 = SYN)
            self.syn_counter[ip_src] += 1
            
            # Réinitialise le compteur toutes les secondes
            if current_time - self.last_syn_check > 1:
                for src in list(self.syn_counter.keys()):
                    if self.syn_counter[src] > self.THRESHOLDS["syn_flood"]:
                        self.alert("SYN Flood", f"{src} a envoyé {self.syn_counter[src]} SYN/s")
                    self.syn_counter[src] = 0
                self.last_syn_check = current_time
        
        # Détection de scan de ports
        if packet.haslayer('TCP'):
            src_key = f"{ip_src}:{ip_dst}"
            self.port_scan_counter[src_key] += 1
            
            # Réinitialise toutes les minutes
            if current_time - self.last_port_scan_check > 60:
                for key in list(self.port_scan_counter.keys()):
                    if self.port_scan_counter[key] > self.THRESHOLDS["port_scan"]:
                        src, dst = key.split(":")
                        self.alert("Port Scan", f"{src} scanne {dst} ({self.port_scan_counter[key]} ports)")
                        self.port_scan_counter[key] = 0
                self.last_port_scan_check = current_time
        
        # Détection ICMP Flood (Ping flood)
        if packet.haslayer('ICMP'):
            self.icmp_counter[ip_src] += 1
            
            if current_time - self.last_icmp_check > 1:
                for src in list(self.icmp_counter.keys()):
                    if self.icmp_counter[src] > self.THRESHOLDS["icmp_flood"]:
                        self.alert("ICMP Flood", f"{src} envoie trop de pings ({self.icmp_counter[src]}/s)")
                        self.icmp_counter[src] = 0
                self.last_icmp_check = current_time
        
        # Vérification des ports suspects
        if packet.haslayer('TCP'):
            dport = packet['TCP'].dport
            if dport in self.rules.get("suspicious_ports", {}).get("ports", []):
                sport = packet['TCP'].sport
                self.alert("Port Suspect", 
                          f"Connexion de {ip_src}:{sport} vers {ip_dst}:{dport} sur port suspect")
        
        # === NOUVELLES DÉTECTIONS ===
        
        # Détection de trafic sur ports connus de malware
        if packet.haslayer('TCP') and packet['TCP'].dport in self.malware_ports:
            self.alert("Port de malware", 
                      f"Connexion sur port {packet['TCP'].dport} connu pour des malwares")
        
        # Détection de paquets trop gros (possible DoS)
        packet_size = len(packet)
        if self.rules.get("large_packets", {}).get("enabled", True):
            threshold = self.rules.get("large_packets", {}).get("threshold", 1500)
            if packet_size > threshold:
                self.alert("Paquet volumineux", 
                          f"Paquet de {packet_size} octets de {ip_src} vers {ip_dst}")
        
        # Détection de trafic depuis des IPs réservées (anomalie)
        if ip_src in self.reserved_ips:
            self.alert("IP Source réservée", 
                      f"Trafic depuis IP réservée: {ip_src}")
        
        # Détection de trafic UDP suspect
        if packet.haslayer('UDP'):
            udp_size = len(packet['UDP'].payload) if packet['UDP'].payload else 0
            if udp_size > 512:  # Paquet UDP volumineux
                self.alert("Paquet UDP volumineux", 
                          f"Paquet UDP de {udp_size} octets sur port {packet['UDP'].dport}")
    
    def analyze_arp(self, packet):
        """Analyse les paquets ARP"""
        if not packet.haslayer('ARP'):
            return
        
        if self.rules.get("arp_spoofing", {}).get("enabled", True):
            arp_op = packet['ARP'].op  # 1=request, 2=reply
            arp_src_ip = packet['ARP'].psrc
            arp_src_mac = packet['ARP'].hwsrc
            
            # Logique basique de détection ARP spoofing
            # Dans un vrai IDS, on maintiendrait une table ARP pour vérifier
            if arp_op == 2:  # ARP Reply
                self.alert("ARP Response", 
                          f"ARP Reply: {arp_src_ip} is at {arp_src_mac}")
                
                # Détection simple: ARP reply pour une IP locale depuis l'extérieur
                if arp_src_ip.startswith("192.168.") and arp_src_mac.startswith("00:00:"):
                    self.alert("Possible ARP Spoofing", 
                              f"Adresse MAC suspecte {arp_src_mac} pour IP {arp_src_ip}")
    
    def alert(self, alert_type, message):
        """
        Génère une alerte
        
        Args:
            alert_type: Type d'alerte (SYN Flood, Port Scan, etc.)
            message: Message détaillé
        """
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        alert_msg = f"[{timestamp}] ALERT: {alert_type} - {message}"
        
        # Ajoute aux alertes
        self.alerts.append({
            "timestamp": timestamp,
            "type": alert_type,
            "message": message
        })
        
        # Log avec couleur
        logging.warning(alert_msg)
        print(f"{Fore.RED}⚠ {alert_msg}{Style.RESET_ALL}")
        
        # Sauvegarde dans un fichier
        with open("alerts.log", "a") as f:
            f.write(alert_msg + "\n")
    
    def start(self):
        """Démarre la surveillance réseau en direct"""
        print(f"{Fore.GREEN}=== Démarrage de l'IDS ==={Style.RESET_ALL}")
        print(f"Interface: {self.interface or 'toutes'}")
        print(f"Règles chargées: {len(self.rules)}")
        print(f"Détections actives: SYN Flood, Port Scan, ICMP Flood, ARP, Malware Ports")
        print(f"{Fore.YELLOW}Appuyez sur Ctrl+C pour arrêter{Style.RESET_ALL}\n")
        
        try:
            from scapy.all import sniff
            
            # Commence à sniffer
            sniff(iface=self.interface if self.interface else None, 
                  prn=self.packet_callback,
                  store=False,
                  stop_filter=lambda x: False)  # Ne s'arrête jamais sauf Ctrl+C
                  
        except KeyboardInterrupt:
            print(f"\n{Fore.GREEN}=== Arrêt de l'IDS ==={Style.RESET_ALL}")
            self.generate_report()
        except Exception as e:
            logging.error(f"Erreur: {e}")
            print(f"{Fore.RED}Erreur lors du sniffing: {e}{Style.RESET_ALL}")
    
    def analyze_pcap_file(self, pcap_file):
        """
        Analyse un fichier PCAP offline
        
        Args:
            pcap_file: Chemin vers le fichier PCAP
        """
        print(f"{Fore.GREEN}=== Analyse PCAP: {pcap_file} ==={Style.RESET_ALL}")
        
        try:
            from scapy.all import rdpcap
            
            # Lit le fichier PCAP
            print(f"{Fore.CYAN}Chargement du fichier...{Style.RESET_ALL}")
            packets = rdpcap(pcap_file)
            
            print(f"{Fore.CYAN}Nombre total de paquets: {len(packets)}{Style.RESET_ALL}")
            print(f"{Fore.CYAN}Début de l'analyse...{Style.RESET_ALL}\n")
            
            # Réinitialise les compteurs pour une analyse propre
            self.packet_count = 0
            self.alerts = []
            
            # Réinitialise les compteurs temporels
            self.syn_counter.clear()
            self.port_scan_counter.clear()
            self.icmp_counter.clear()
            
            # Analyse chaque paquet
            start_time = time.time()
            
            for i, packet in enumerate(packets):
                self.packet_count += 1
                self.analyze_packet(packet)
                
                # Affiche la progression
                if (i + 1) % 50 == 0:
                    elapsed = time.time() - start_time
                    speed = (i + 1) / elapsed if elapsed > 0 else 0
                    print(f"{Fore.CYAN}[Progression] {i+1}/{len(packets)} paquets "
                          f"({speed:.1f} paquets/s){Style.RESET_ALL}")
            
            elapsed = time.time() - start_time
            print(f"\n{Fore.GREEN}=== Analyse terminée ==={Style.RESET_ALL}")
            print(f"{Fore.CYAN}Temps d'analyse: {elapsed:.2f} secondes{Style.RESET_ALL}")
            print(f"{Fore.CYAN}Paquets analysés: {self.packet_count}{Style.RESET_ALL}")
            
            # Génère le rapport final
            self.generate_report()
            
        except FileNotFoundError:
            print(f"{Fore.RED}Erreur: Fichier {pcap_file} non trouvé{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}Vérifie le chemin et réessaie{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}Erreur lors de l'analyse du PCAP: {e}{Style.RESET_ALL}")
    
    def generate_report(self):
        """Génère un rapport des détections"""
        print(f"\n{Fore.CYAN}=== RAPPORT FINAL ==={Style.RESET_ALL}")
        print(f"Paquets analysés: {self.packet_count}")
        print(f"Alertes générées: {len(self.alerts)}")
        
        # Statistiques par type d'alerte
        alert_types = {}
        for alert in self.alerts:
            alert_type = alert['type']
            alert_types[alert_type] = alert_types.get(alert_type, 0) + 1
        
        if alert_types:
            print(f"\n{Fore.YELLOW}Répartition des alertes:{Style.RESET_ALL}")
            for alert_type, count in alert_types.items():
                print(f"  {alert_type}: {count}")
        
        if self.alerts:
            print(f"\n{Fore.YELLOW}Détails des alertes (10 dernières):{Style.RESET_ALL}")
            for alert in self.alerts[-10:]:
                print(f"  [{alert['timestamp']}] {alert['type']}: {alert['message']}")
        
        # Sauvegarde le rapport
        with open("ids_report.txt", "w") as f:
            f.write(f"Rapport IDS - {datetime.now()}\n")
            f.write(f"Paquets analysés: {self.packet_count}\n")
            f.write(f"Alertes générées: {len(self.alerts)}\n\n")
            
            if alert_types:
                f.write("Répartition des alertes:\n")
                for alert_type, count in alert_types.items():
                    f.write(f"  {alert_type}: {count}\n")
            
            if self.alerts:
                f.write("\nDernières alertes (20):\n")
                for alert in self.alerts[-20:]:
                    f.write(f"  [{alert['timestamp']}] {alert['type']}: {alert['message']}\n")

def main():
    """Fonction principale"""
    parser = argparse.ArgumentParser(
        description="IDS Simple avec Scapy - Détection d'intrusions réseau",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples d'utilisation:
  %(prog)s -i eth0                    # Surveillance en direct sur eth0
  %(prog)s --pcap capture.pcap        # Analyse d'un fichier PCAP
  %(prog)s -i wlan0 -r custom_rules.json  # Avec règles personnalisées
  
Pour lister les interfaces disponibles:
  python -c "from scapy.all import *; print(conf.ifaces)"
        """
    )
    
    parser.add_argument("-i", "--interface", 
                       help="Interface réseau à surveiller (ex: eth0, wlan0)")
    parser.add_argument("-r", "--rules", default="rules/default_rules.json", 
                       help="Fichier de règles JSON (défaut: rules/default_rules.json)")
    parser.add_argument("-p", "--pcap", 
                       help="Analyser un fichier PCAP au lieu de surveiller en direct")
    
    args = parser.parse_args()
    
    # Validation des arguments
    if args.pcap and args.interface:
        print(f"{Fore.YELLOW}Attention: --pcap et --interface spécifiés, priorité à --pcap{Style.RESET_ALL}")
    
    # Crée l'objet IDS
    try:
        ids = SimpleIDS(interface=args.interface, rules_file=args.rules)
    except Exception as e:
        print(f"{Fore.RED}Erreur lors de l'initialisation: {e}{Style.RESET_ALL}")
        sys.exit(1)
    
    # Vérifie le mode d'opération
    try:
        if args.pcap:
            # Mode PCAP (offline)
            ids.analyze_pcap_file(args.pcap)
        else:
            # Mode live
            ids.start()
    except KeyboardInterrupt:
        print(f"\n{Fore.GREEN}Programme interrompu par l'utilisateur{Style.RESET_ALL}")
        sys.exit(0)
    except Exception as e:
        print(f"{Fore.RED}Erreur lors de l'exécution: {e}{Style.RESET_ALL}")
        sys.exit(1)

if __name__ == "__main__":
    main()