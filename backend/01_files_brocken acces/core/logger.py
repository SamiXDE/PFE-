# ============================================================
# BAC-Lab Engine — Logger Centralisé
# Fichier: engine/core/logger.py
# Description: Configuration globale du logging avec loguru.
#              Tous les modules importent get_logger() depuis ici.
# ============================================================

import sys
from pathlib import Path
from loguru import logger


def setup_logger(
    log_level: str = "INFO",
    log_file: str | None = None,
    verbose: bool = False
) -> None:
    """
    Configure le logger global loguru pour toute l'application.

    Args:
        log_level: Niveau de log (DEBUG, INFO, WARNING, ERROR)
        log_file:  Chemin vers le fichier de log (optionnel)
        verbose:   Si True, affiche les traces complètes des exceptions
    """
    # Supprimer le handler par défaut de loguru
    logger.remove()

    # ─── Format console (coloré, lisible) ───────────────────
    console_format = (
        "<green>{time:HH:mm:ss}</green> | "
        "<level>{level: <8}</level> | "
        "<cyan>{name}</cyan>:<cyan>{line}</cyan> | "
        "<level>{message}</level>"
    )

    # Handler console
    logger.add(
        sys.stderr,
        format=console_format,
        level=log_level if not verbose else "DEBUG",
        colorize=True,
        backtrace=verbose,
        diagnose=verbose,
    )

    # ─── Handler fichier (si spécifié) ──────────────────────
    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        # Format fichier (JSON structuré pour parsing facile)
        file_format = (
            "{time:YYYY-MM-DD HH:mm:ss} | "
            "{level: <8} | "
            "{name}:{line} | "
            "{message}"
        )

        logger.add(
            log_file,
            format=file_format,
            level="DEBUG",           # On logue tout dans le fichier
            rotation="10 MB",        # Rotation à 10 MB
            retention="7 days",      # Garde 7 jours d'historique
            compression="zip",       # Compresse les anciens logs
            encoding="utf-8",
            backtrace=True,
            diagnose=True,
        )

    logger.debug(f"Logger initialisé — Niveau: {log_level} | Fichier: {log_file or 'Aucun'}")


def get_logger(name: str):
    """
    Retourne un logger bindé avec le nom du module appelant.

    Usage dans chaque module:
        from core.logger import get_logger
        log = get_logger(__name__)
        log.info("Démarrage du scan...")

    Args:
        name: Nom du module (utiliser __name__)

    Returns:
        Logger loguru bindé
    """
    return logger.bind(name=name)


# ─── Logger global (accessible directement) ─────────────────
log = get_logger("baclab.engine")
