#!/usr/bin/env python3
"""
Démonstration du Smart Security Scanner avec interface CLI améliorée
"""

import subprocess
import sys
import os

def demo_smart_scanner():
    """Démontre les fonctionnalités du Smart Scanner"""
    
    print("=" * 60)
    print("🚀 DÉMO DU SMART SECURITY SCANNER")
    print("=" * 60)
    
    # Exemple 1: Mode interactif (simulé)
    print("\n1️⃣  MODE INTERACTIF:")
    print("   • python smart_scanner.py")
    print("   • Interface Rich avec bannière et tables")
    print("   • Configuration guidée pas à pas")
    print("   • Confirmation avant lancement")
    
    # Exemple 2: Mode CLI avec options
    print("\n2️⃣  MODE CLI AVEC OPTIONS:")
    cmd = "python smart_scanner.py --target https://httpbin.org --verbose --timeout-discovery 3"
    print(f"   • {cmd}")
    print("   • Barres de progression pour chaque phase")
    print("   • Logs colorés avec Rich")
    
    # Exemple 3: Rapports générés
    print("\n3️⃣  RAPPORTS GÉNÉRÉS:")
    print("   • JSON: smart_<scan_id>_<timestamp>.json")
    print("   • HTML: smart_<scan_id>_<timestamp>.html")
    print("   • Sauvegarde automatique dans orchestrator_results/")
    print("   • Rapports HTML professionnels avec style dark")
    
    # Exemple 4: Fonctionnalités
    print("\n4️⃣  FONCTIONNALITÉS:")
    print("   • 🔍 Phase 1: Découverte (crawler, sitemap, OpenAPI, JS)")
    print("   • ✅ Phase 2: Validation des endpoints")
    print("   • 🚨 Phase 3: Scan sécurité (headers, rate limiting, SSTI, auth)")
    print("   • 📊 Score de risque calculé")
    print("   • 🎨 Interface Rich moderne")
    
    print("\n" + "=" * 60)
    print("✅ DÉMO TERMINÉE - Le Smart Scanner est prêt!")
    print("=" * 60)

if __name__ == "__main__":
    demo_smart_scanner()
