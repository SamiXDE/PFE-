#!/usr/bin/env python3
"""
Script de test rapide pour le Hybrid Security Scanner
"""

import sys
from pathlib import Path

# Ajouter le dossier parent au path
sys.path.insert(0, str(Path(__file__).parent.parent))

def test_hybrid_scanner():
    """Test le scanner hybride avec une URL par défaut"""
    
    try:
        from hybrid_security_scanner import HybridSecurityScanner
        
        # Créer le scanner
        scanner = HybridSecurityScanner()
        
        # Configuration de test
        target = "https://httpbin.org"
        smart_options = {
            "ignore_robots": False,
            "verbose": True,
            "timeout_discovery": 3,
            "timeout_scan": 10,
            "max_pages": 20,
            "max_js_files": 10,
            "quiet": False,
        }
        simple_engines = ["all"]  # Tester tous les moteurs
        
        print(f"🚀 Test du Hybrid Security Scanner sur {target}")
        print("=" * 60)
        
        # Phase 1: Smart Discovery
        print("📊 Phase 1: Smart Discovery...")
        smart_report, urls_file = scanner.run_smart_discovery(target, smart_options)
        
        # Phase 2: Simple Scan
        print("\n📊 Phase 2: Simple Scan...")
        simple_report = scanner.run_simple_scan_phase(target, simple_engines, urls_file)
        
        # Rapport final
        print("\n📊 Génération du rapport hybride...")
        hybrid_report_file = scanner.generate_hybrid_report(target, smart_report, simple_report)
        
        # Résumé
        scanner.print_final_summary(target, smart_report, simple_report, hybrid_report_file)
        
        print(f"\n✅ Test terminé avec succès !")
        print(f"📁 Fichiers générés dans: {scanner.data_dir}")
        
        return 0
        
    except Exception as e:
        print(f"❌ Erreur lors du test: {e}")
        import traceback
        traceback.print_exc()
        return 1

if __name__ == "__main__":
    sys.exit(test_hybrid_scanner())
