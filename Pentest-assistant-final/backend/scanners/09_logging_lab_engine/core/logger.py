"""
logger.py — Logging centralisé et structuré pour BAC-Lab Engine
Utilise structlog avec rendu coloré en console et JSON pour les fichiers.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Optional

import structlog


# ─────────────────────────────────────────────
# CONFIGURATION STRUCTLOG
# ─────────────────────────────────────────────

def setup_logging(
    level: str = "INFO",
    log_file: Optional[str] = None,
    json_output: bool = False,
) -> None:
    """
    Configure structlog + logging standard.

    Args:
        level:       Niveau de log (DEBUG, INFO, WARNING, ERROR)
        log_file:    Chemin vers fichier de log (optionnel)
        json_output: Si True, sort du JSON pur (pour agrégateurs)
    """
    log_level = getattr(logging, level.upper(), logging.INFO)

    # Handlers
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]

    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        handlers.append(file_handler)

    logging.basicConfig(
        format="%(message)s",
        level=log_level,
        handlers=handlers,
    )

    # Processeurs structlog communs
    shared_processors: list = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.UnicodeDecoder(),
    ]

    if json_output:
        # Sortie JSON pour ELK / Wazuh
        renderer = structlog.processors.JSONRenderer()
    else:
        # Sortie colorée pour la console
        renderer = structlog.dev.ConsoleRenderer(
            colors=True,
            exception_formatter=structlog.dev.plain_traceback,
        )

    structlog.configure(
        processors=shared_processors + [
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    formatter = structlog.stdlib.ProcessorFormatter(
        processor=renderer,
        foreign_pre_chain=shared_processors,
    )

    for handler in handlers:
        handler.setFormatter(formatter)


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    """
    Retourne un logger nommé pour un module donné.

    Usage:
        log = get_logger(__name__)
        log.info("scan_started", target="http://...", module="idor")
    """
    return structlog.get_logger(name)


# ─────────────────────────────────────────────
# HELPERS DE LOG MÉTIER
# ─────────────────────────────────────────────

class ScanLogger:
    """
    Logger spécialisé pour les scans avec contexte automatique.
    """

    def __init__(self, module_name: str, scan_id: str, target: str):
        self._log = get_logger(module_name).bind(
            scan_id=scan_id,
            target=target,
            module=module_name,
        )

    def start(self, **kwargs) -> None:
        self._log.info("module_started", **kwargs)

    def finding(self, severity: str, title: str, endpoint: str, **kwargs) -> None:
        self._log.warning(
            "finding_detected",
            severity=severity,
            title=title,
            endpoint=endpoint,
            **kwargs,
        )

    def progress(self, current: int, total: int, detail: str = "") -> None:
        pct = round((current / total) * 100) if total else 0
        self._log.debug(
            "progress",
            current=current,
            total=total,
            percent=pct,
            detail=detail,
        )

    def success(self, message: str, **kwargs) -> None:
        self._log.info("step_success", message=message, **kwargs)

    def warning(self, message: str, **kwargs) -> None:
        self._log.warning("step_warning", message=message, **kwargs)

    def error(self, message: str, **kwargs) -> None:
        self._log.error("step_error", message=message, **kwargs)

    def done(self, findings_count: int, duration_ms: int) -> None:
        self._log.info(
            "module_completed",
            findings_count=findings_count,
            duration_ms=duration_ms,
        )
