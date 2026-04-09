#!/usr/bin/env python3
"""
Lanceur facile pour le Hybrid Security Scanner
"""

import sys
import subprocess
from pathlib import Path

def main():
    """Lance le scanner hybride"""
    
    print("🚀 Lancement du Hybrid Security Scanner...")
    print("=" * 50)
    
    # Vérifier que le script hybride existe
    hybrid_script = Path(__file__).parent / "hybrid_security_scanner.py"
    if not hybrid_script.exists():
        print(f"❌ Script hybride introuvable: {hybrid_script}")
        return 1
    
    # Lancer le scanner hybride
    try:
        result = subprocess.run([sys.executable, str(hybrid_script)], 
                              cwd=Path(__file__).parent,
                              check=True)
        return result.returncode
    except subprocess.CalledProcessError as e:
        print(f"❌ Erreur lors de l'exécution: {e}")
        return e.returncode
    except KeyboardInterrupt:
        print("\n❌ Scan interrompu par l'utilisateur")
        return 1

if __name__ == "__main__":
    sys.exit(main())
