#!/usr/bin/env python3
"""
🔍 logger.py - Système de logging robuste pour le scanner SQLi
Logs structurés, niveaux de verbosité, fichiers de trace
"""

import logging
import sys
from pathlib import Path
from datetime import datetime
from typing import Optional
from colorama import Fore, Style, init

init(autoreset=True)


class ColoredFormatter(logging.Formatter):
    """Formatteur avec couleurs pour la console"""

    COLORS = {
        'DEBUG': Fore.CYAN,
        'INFO': Fore.GREEN,
        'WARNING': Fore.YELLOW,
        'ERROR': Fore.RED,
        'CRITICAL': Fore.RED + Style.BRIGHT,
    }

    def format(self, record):
        levelname = record.levelname
        color = self.COLORS.get(levelname, '')
        record.levelname = f"{color}[{levelname}]{Style.RESET_ALL}"
        return super().format(record)


class SQLiLogger:
    """Logger centralisé pour le scanner SQLi"""

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(SQLiLogger, cls).__new__(cls)
        return cls._instance

    def __init__(self):
        if hasattr(self, '_initialized') and self._initialized:
            return

        self.logger = logging.getLogger('SQLiScanner')
        self.logger.setLevel(logging.DEBUG)
        self.logger.handlers.clear()

        # Format
        console_format = '%(asctime)s - %(levelname)s - %(message)s'
        file_format = '%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s'

        # Handler Console
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(logging.INFO)
        console_formatter = ColoredFormatter(console_format)
        console_handler.setFormatter(console_formatter)
        self.logger.addHandler(console_handler)

        # Handler Fichier
        log_dir = Path(__file__).parent / 'logs'
        log_dir.mkdir(exist_ok=True)
        log_file = log_dir / f'sqli_scan_{datetime.now().strftime("%Y%m%d_%H%M%S")}.log'

        try:
            file_handler = logging.FileHandler(log_file, encoding='utf-8')
            file_handler.setLevel(logging.DEBUG)
            file_formatter = logging.Formatter(file_format)
            file_handler.setFormatter(file_formatter)
            self.logger.addHandler(file_handler)
            self.log_file = log_file
        except Exception as e:
            self.log_file = None

        self._initialized = True

    def set_level(self, level: str):
        """Configure le niveau de verbosité"""
        level_map = {
            'debug': logging.DEBUG,
            'info': logging.INFO,
            'warning': logging.WARNING,
            'error': logging.ERROR,
            'critical': logging.CRITICAL,
        }
        self.logger.setLevel(level_map.get(level.lower(), logging.INFO))
        for handler in self.logger.handlers:
            if isinstance(handler, logging.StreamHandler) and not isinstance(handler, logging.FileHandler):
                handler.setLevel(level_map.get(level.lower(), logging.INFO))

    def debug(self, msg: str, *args, **kwargs):
        """Log debug"""
        self.logger.debug(msg, *args, **kwargs)

    def info(self, msg: str, *args, **kwargs):
        """Log info"""
        self.logger.info(msg, *args, **kwargs)

    def warning(self, msg: str, *args, **kwargs):
        """Log warning"""
        self.logger.warning(msg, *args, **kwargs)

    def error(self, msg: str, *args, **kwargs):
        """Log error"""
        self.logger.error(msg, *args, **kwargs)

    def critical(self, msg: str, *args, **kwargs):
        """Log critical"""
        self.logger.critical(msg, *args, **kwargs)

    def log_request(self, method: str, url: str, param: str, payload: str,
                   status_code: Optional[int] = None, response_time: Optional[float] = None):
        """Log une requête HTTP"""
        msg = f"[{method}] {url} | param={param}"
        if status_code:
            msg += f" | status={status_code}"
        if response_time:
            msg += f" | time={response_time:.2f}s"
        self.debug(msg)

    def log_vulnerability(self, param: str, vuln_type: str, confidence: str, backend: Optional[str] = None):
        """Log une vulnérabilité détectée"""
        msg = f"🔴 VULN FOUND: {vuln_type.upper()} | param={param} | confidence={confidence}"
        if backend:
            msg += f" | backend={backend}"
        self.info(msg)

    def log_scan_summary(self, total_requests: int, vulns_found: int, duration: float):
        """Log le résumé du scan"""
        msg = f"Scan terminé: {total_requests} requêtes | {vulns_found} vulnérabilités | {duration:.2f}s"
        self.info(msg)


def get_logger() -> SQLiLogger:
    """Récupère l'instance du logger"""
    return SQLiLogger()

