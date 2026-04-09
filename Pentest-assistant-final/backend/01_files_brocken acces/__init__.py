# ============================================================
# BAC-Lab Engine — Registre des Modules
# Fichier: engine/modules/__init__.py
# Description: Enregistre tous les modules disponibles.
#              Permet à main.py de les découvrir dynamiquement.
# ============================================================

from modules.idor_scanner    import IDORScanner
from modules.privesc_prober  import PrivEscProber
from modules.jwt_analyzer    import JWTAnalyzer
from modules.cors_tester     import CORSTester
from modules.force_browser   import ForceBrowser
from modules.csrf_detector   import CSRFDetector


# ─── Registre central ────────────────────────────────────────
# Ajouter ici tout nouveau module pour qu'il soit
# automatiquement disponible dans le CLI.

MODULE_REGISTRY: dict[str, type] = {
    IDORScanner.NAME:    IDORScanner,
    PrivEscProber.NAME:  PrivEscProber,
    JWTAnalyzer.NAME:    JWTAnalyzer,
    CORSTester.NAME:     CORSTester,
    ForceBrowser.NAME:   ForceBrowser,
    CSRFDetector.NAME:   CSRFDetector,
}

# Alias pratiques pour le CLI
MODULE_ALIASES: dict[str, str] = {
    "idor":     IDORScanner.NAME,
    "privesc":  PrivEscProber.NAME,
    "priv":     PrivEscProber.NAME,
    "jwt":      JWTAnalyzer.NAME,
    "cors":     CORSTester.NAME,
    "force":    ForceBrowser.NAME,
    "fbrowser": ForceBrowser.NAME,
    "csrf":     CSRFDetector.NAME,
}


def get_module_class(name: str) -> type | None:
    """
    Retourne la classe d'un module par son nom ou alias.

    Args:
        name: Nom ou alias du module (ex: 'idor', 'idor_scanner')

    Returns:
        Classe du module ou None si non trouvé
    """
    # Résoudre l'alias si besoin
    resolved = MODULE_ALIASES.get(name.lower(), name.lower())
    return MODULE_REGISTRY.get(resolved)


def list_modules() -> list[dict[str, str]]:
    """
    Retourne la liste de tous les modules avec leurs métadonnées.

    Returns:
        Liste de dicts {name, display_name, description}
    """
    return [
        {
            "name": name,
            "display_name": cls.DISPLAY_NAME,
            "description": cls.DESCRIPTION,
            "aliases": [
                alias for alias, target in MODULE_ALIASES.items()
                if target == name
            ],
        }
        for name, cls in MODULE_REGISTRY.items()
    ]


__all__ = [
    "IDORScanner",
    "PrivEscProber",
    "JWTAnalyzer",
    "CORSTester",
    "ForceBrowser",
    "CSRFDetector",
    "MODULE_REGISTRY",
    "MODULE_ALIASES",
    "get_module_class",
    "list_modules",
]
