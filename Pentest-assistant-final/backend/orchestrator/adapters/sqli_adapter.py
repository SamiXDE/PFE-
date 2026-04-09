"""
Orchestrator — Adapter pour A05_sql_injection (A03:2025 Injection)

Ce moteur utilise le scanner SQLi autonome avec sa propre structure.
L'adaptateur convertit les résultats du scanner SQLi vers UnifiedFinding.
"""

from __future__ import annotations

import sys
import time
import traceback
from typing import Optional
from pathlib import Path

from .base_adapter import BaseEngineAdapter
from ..config import OrchestratorConfig, get_engine_path
from ..models import (
    EngineResult, UnifiedFinding, Severity, ScanStatus,
)


class SQLiAdapter(BaseEngineAdapter):
    """Adaptateur pour le moteur SQL Injection."""

    ENGINE_NAME    = "sqli"
    OWASP_CATEGORY = "A03:2025"
    ENGINE_DISPLAY = "SQL Injection Scanner"

    def __init__(self, config: OrchestratorConfig):
        super().__init__(config)
        self._engine_path = get_engine_path(config, self.ENGINE_NAME)

    def _ensure_path(self) -> None:
        """Ajoute le dossier du moteur au sys.path."""
        path_str = str(self._engine_path)
        if path_str not in sys.path:
            sys.path.insert(0, path_str)

    def list_available_modules(self) -> dict[str, dict]:
        """Liste les modules du moteur SQLi."""
        return {
            "error_based": {
                "name": "Error-Based SQLi",
                "description": "Détection d'injections SQL basées sur les erreurs de base de données",
                "cwe": "CWE-89",
            },
            "boolean_based": {
                "name": "Boolean-Based SQLi",
                "description": "Détection d'injections SQL basées sur les conditions vraies/fausses",
                "cwe": "CWE-89",
            },
            "time_based": {
                "name": "Time-Based SQLi",
                "description": "Détection d'injections SQL basées sur les délais de réponse",
                "cwe": "CWE-89",
            },
            "union_based": {
                "name": "Union-Based SQLi",
                "description": "Détection d'injections SQL utilisant la clause UNION",
                "cwe": "CWE-89",
            },
            "stacked_queries": {
                "name": "Stacked Queries SQLi",
                "description": "Détection d'injections SQL avec requêtes empilées",
                "cwe": "CWE-89",
            },
            "out_of_band": {
                "name": "Out-of-Band SQLi",
                "description": "Détection d'injections SQL avec exfiltration externe",
                "cwe": "CWE-89",
            },
        }

    def run_scan(
        self,
        target_url: str,
        modules: Optional[list[str]] = None,
    ) -> EngineResult:
        """
        Exécute le scanner SQLi et convertit les résultats.
        """
        result = self._create_engine_result()
        start = time.perf_counter()

        # ── Isolation Snapshot ──────────────────────────────
        original_path = sys.path.copy()
        original_modules = set(sys.modules.keys())

        # Nettoyage préventif des modules partagés
        for m in list(sys.modules.keys()):
            if m.startswith(("sqli", "config", "logger")):
                del sys.modules[m]

        self._ensure_path()
        if str(self._engine_path) not in sys.path:
            sys.path.insert(0, str(self._engine_path))

        try:
            # ── Import du moteur SQLi ─────────────────────────
            from main import HTTPEngine
            from sqli_scanner import SQLiScanner

            # ── Configuration du moteur HTTP ──────────────────
            http_engine = HTTPEngine(
                base_url=target_url,
                request_method="GET",
                cookies="",
                extra_params={},
            )

            # ── Configuration du scanner SQLi ─────────────────
            scanner = SQLiScanner(
                engine=http_engine,
                aggressive=True,
                exploit=True,
                parallel=True
            )

            # ── Exécution du scan ─────────────────────────────
            # Fournir des paramètres de test par défaut si aucun n'est détecté
            params_to_test = None  # Laisser le scanner détecter automatiquement
            
            # Si l'URL n'a pas de paramètres, ajouter des paramètres de test courants
            from urllib.parse import urlparse, parse_qs
            parsed = urlparse(target_url)
            if not parse_qs(parsed.query):
                # Paramètres de test réduits pour plus de rapidité - seulement 3 paramètres
                params_to_test = ['id', 'search', 'q']
                print(f"[INFO] Aucun paramètre détecté dans l'URL, test des paramètres par défaut: {params_to_test}")
            
            vulnerabilities = scanner.scan(params=params_to_test)

            # ── Conversion des résultats ──────────────────────
            for vuln in vulnerabilities:
                # Déterminer la sévérité basée sur la confiance
                confidence = vuln.get('confidence', 'LOW').upper()
                if confidence == 'HIGH':
                    severity = Severity.CRITICAL
                elif confidence == 'MEDIUM':
                    severity = Severity.HIGH
                else:
                    severity = Severity.MEDIUM

                # Créer le finding unifié
                unified = UnifiedFinding(
                    module_name=vuln.get('type', 'sqli'),
                    engine_name=self.ENGINE_NAME,
                    severity=severity,
                    title=vuln.get('title', f"SQL Injection detected - {vuln.get('technique', 'Unknown')}"),
                    description=vuln.get('description', f"SQL injection vulnerability found using {vuln.get('technique', 'unknown technique')}"),
                    endpoint=vuln.get('url', target_url),
                    method=vuln.get('method', 'GET'),
                    parameter=vuln.get('parameter'),
                    evidence=vuln.get('payload'),
                    request_sample=vuln.get('request'),
                    response_sample=vuln.get('response'),
                    remediation=vuln.get('remediation', "Implement proper input validation and parameterized queries"),
                    cwe_id="CWE-89",
                    cvss_score=9.8 if severity == Severity.CRITICAL else 8.6,
                    owasp_category=self.OWASP_CATEGORY,
                )
                result.findings.append(unified)

            # Marquer les modules utilisés
            if modules:
                result.modules_run.extend(modules)
            else:
                result.modules_run = list(self.list_available_modules().keys())

        except ImportError as e:
            result.status = ScanStatus.FAILED
            result.errors.append(f"Import impossible : {str(e)}")
        except Exception as e:
            result.status = ScanStatus.FAILED
            result.errors.append(f"Erreur moteur SQLi : {str(e)}")
            traceback.print_exc()
        finally:
            # ── Nettoyage Isolation ──────────────────────────
            new_modules = set(sys.modules.keys()) - original_modules
            for mod_name in new_modules:
                if mod_name.startswith(("sqli", "config", "logger")):
                    del sys.modules[mod_name]
            
            # Restaurer sys.path original
            sys.path = original_path

        # ── Finalisation ──────────────────────────────────
        result.duration_ms = int((time.perf_counter() - start) * 1000)
        if result.status != ScanStatus.FAILED:
            result.status = ScanStatus.COMPLETED
        from datetime import datetime, timezone
        result.completed_at = datetime.now(timezone.utc).isoformat()

        return result
