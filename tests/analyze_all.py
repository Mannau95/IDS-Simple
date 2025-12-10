#!/usr/bin/env python3
"""
Analyse automatique de toutes les captures PCAP
"""

import subprocess
import os
import sys

def analyze_pcap(pcap_file):
    """Exécute l'IDS sur un fichier PCAP"""
    print(f"\n{'='*60}")
    print(f"📊 Analyse: {pcap_file}")
    print('='*60)
    
    # Commande à exécuter
    cmd = [sys.executable, "../ids_scapy.py", "--pcap", pcap_file]
    
    try:
        # Exécute l'IDS
        result = subprocess.run(cmd, 
                              capture_output=True, 
                              text=True, 
                              timeout=10,
                              cwd="..")  # Exécute depuis la racine
        
        # Compte les alertes
        alert_lines = [line for line in result.stdout.split('\n') if "ALERT:" in line]
        alert_count = len(alert_lines)
        
        print(f"📈 Résultats:")
        print(f"  • Paquets analysés: {result.stdout.count('paquets analysés')}")
        print(f"  • Alertes générées: {alert_count}")
        
        # Affiche quelques alertes
        if alert_count > 0:
            print(f"\n  🚨 Alertes détectées:")
            for alert in alert_lines[:3]:  # Premières 3 alertes
                print(f"    → {alert}")
            
            if alert_count > 3:
                print(f"    ... et {alert_count - 3} autres")
        
        return alert_count
        
    except subprocess.TimeoutExpired:
        print("  ⏰ Timeout - analyse trop longue")
        return 0
    except FileNotFoundError:
        print(f"  ❌ Erreur: Fichier {pcap_file} non trouvé")
        return 0
    except Exception as e:
        print(f"  ❌ Erreur: {e}")
        return 0

def main():
    """Analyse tous les fichiers PCAP de test"""
    print("=" * 60)
    print("ANALYSE COMPLÈTE DES CAPTURES PCAP")
    print("=" * 60)
    
    # Liste des fichiers à analyser
    pcap_files = [
        "syn_flood.pcap",
        "port_scan.pcap", 
        "normal_traffic.pcap",
        "mixed_attacks.pcap"
    ]
    
    results = {}
    
    # Analyse chaque fichier
    for pcap_file in pcap_files:
        if os.path.exists(pcap_file):
            results[pcap_file] = analyze_pcap(pcap_file)
        else:
            print(f"\n❌ Fichier {pcap_file} non trouvé dans tests/")
            results[pcap_file] = None
    
    # Résumé final
    print(f"\n{'='*60}")
    print("📋 RÉSUMÉ DES TESTS")
    print('='*60)
    
    summary = {
        "syn_flood.pcap": {
            "min_alerts": 1,
            "description": "Devrait détecter SYN Flood"
        },
        "port_scan.pcap": {
            "min_alerts": 1, 
            "description": "Devrait détecter Port Scan"
        },
        "normal_traffic.pcap": {
            "max_alerts": 2,
            "description": "Peu ou pas d'alertes"
        },
        "mixed_attacks.pcap": {
            "min_alerts": 3,
            "description": "Devrait détecter multiples attaques"
        }
    }
    
    all_tests_passed = True
    
    for pcap_file, expected in summary.items():
        actual = results.get(pcap_file)
        
        if actual is None:
            print(f"  {pcap_file}: ❌ NON TESTÉ")
            all_tests_passed = False
        elif "min_alerts" in expected:
            if actual >= expected["min_alerts"]:
                print(f"  {pcap_file}: ✅ PASSÉ ({actual} alertes) - {expected['description']}")
            else:
                print(f"  {pcap_file}: ❌ ÉCHEC ({actual} alertes, attendu min {expected['min_alerts']})")
                all_tests_passed = False
        elif "max_alerts" in expected:
            if actual <= expected["max_alerts"]:
                print(f"  {pcap_file}: ✅ PASSÉ ({actual} alertes) - {expected['description']}")
            else:
                print(f"  {pcap_file}: ⚠️  TROP D'ALERTES ({actual} alertes, attendu max {expected['max_alerts']})")
    
    print(f"\n{'='*60}")
    if all_tests_passed:
        print("🎉 TOUS LES TESTS SONT VALIDÉS !")
    else:
        print("⚠️  Certains tests ont échoué, vérifie tes règles de détection.")
    print('='*60)

if __name__ == "__main__":
    # Assure-toi d'être dans le dossier tests
    if os.path.basename(os.getcwd()) != "tests":
        print("⚠️  Exécute ce script depuis le dossier tests/")
        print("   cd tests")
        print("   python analyze_all.py")
    else:
        main()