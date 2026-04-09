import sys
import os
from pathlib import Path

# Fix path to find the orchestrator
sys.path.insert(0, str(Path(__file__).parent.parent))

from orchestrator import ScanOrchestrator
from orchestrator.models import ScanStatus

def test_sequence():
    """Vérifie que les moteurs peuvent s'exécuter en séquence sans collision d'import."""
    orch = ScanOrchestrator()
    target = "http://localhost:3000"
    
    engines_to_test = ["broken_access", "integrity", "logging", "misconfiguration"]
    
    print(f"--- Démarrage du test d'isolation sur {len(engines_to_test)} moteurs ---")
    
    for engine_name in engines_to_test:
        print(f"\n[TEST] Exécution de : {engine_name}...")
        try:
            # On lance un seul module bidon ou juste le scan complet (sans cible réelle)
            # Les erreurs d'import arriveront au début du run_scan
            result = orch.run_engine(engine_name, target, modules=[]) 
            
            if result.status == ScanStatus.FAILED:
                print(f"  ❌ ÉCHEC : {result.errors}")
            else:
                print(f"  ✅ SUCCÈS : {len(result.modules_run)} modules simulés, {len(result.findings)} findings.")
                if result.errors:
                    print(f"     (Note: {len(result.errors)} erreurs d'exécution, mais l'import a réussi)")
        except Exception as e:
            print(f"  💥 CRASH : {str(e)}")

    print("\n--- Test terminé ---")

if __name__ == "__main__":
    test_sequence()
