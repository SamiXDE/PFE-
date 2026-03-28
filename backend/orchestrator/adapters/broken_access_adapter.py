"""
Orchestrator — Adapter pour files_brocken acces (A01:2025 Broken Access Control)

Ce moteur utilise Pydantic + méthode run() → ScanResult.
L'adaptateur convertit ScanResult/Finding Pydantic vers UnifiedFinding.
"""

from __future__ import annotations

import sys
import time
import traceback
from typing import Optional

from .base_adapter import BaseEngineAdapter
from ..config import OrchestratorConfig, get_engine_path
from ..models import (
    EngineResult, UnifiedFinding, Severity, ScanStatus,
)


class BrokenAccessAdapter(BaseEngineAdapter):
    """Adaptateur pour le moteur Broken Access Control."""

    ENGINE_NAME    = "broken_access"
    OWASP_CATEGORY = "A01:2025"
    ENGINE_DISPLAY = "Broken Access Control Scanner"

    def __init__(self, config: OrchestratorConfig):
        super().__init__(config)
        self._engine_path = get_engine_path(config, self.ENGINE_NAME)

    def _ensure_path(self) -> None:
        """Ajoute le dossier du moteur au sys.path."""
        path_str = str(self._engine_path)
        if path_str not in sys.path:
            sys.path.insert(0, path_str)

    def _get_registry(self):
        """Importe dynamiquement le registre du moteur."""
        self._ensure_path()
        # Import dynamique pour éviter les conflits de noms
        import importlib
        spec = importlib.util.spec_from_file_location(
            "bac_modules",
            str(self._engine_path / "modules" / "__init__.py"),
        )
        mod = importlib.util.module_from_spec(spec)
        
        # On doit aussi rendre les sous-modules accessibles
        original_path = sys.path.copy()
        sys.path.insert(0, str(self._engine_path))
        try:
            spec.loader.exec_module(mod)
        finally:
            sys.path = original_path
            sys.path.insert(0, str(self._engine_path))
        
        return mod.MODULE_REGISTRY, getattr(mod, 'MODULE_ALIASES', {})

    def list_available_modules(self) -> dict[str, dict]:
        """Liste les modules du moteur BAC."""
        # Métadonnées statiques pour éviter l'import
        return {
            "idor": {
                "name": "IDOR Scanner",
                "description": "Insecure Direct Object Reference — accès à des ressources d'autres utilisateurs",
                "cwe": "CWE-639",
            },
            "privesc": {
                "name": "Privilege Escalation Prober",
                "description": "Escalade de privilèges — accès admin depuis un compte utilisateur",
                "cwe": "CWE-285",
            },
            "jwt": {
                "name": "JWT Analyzer",
                "description": "Analyse des tokens JWT — alg:none, secrets faibles, expiration",
                "cwe": "CWE-347",
            },
            "cors": {
                "name": "CORS Tester",
                "description": "Cross-Origin Resource Sharing — origines non vérifiées",
                "cwe": "CWE-346",
            },
            "force_browser": {
                "name": "Forced Browsing",
                "description": "Accès direct à des ressources protégées sans authentification",
                "cwe": "CWE-425",
            },
            "csrf": {
                "name": "CSRF Detector",
                "description": "Cross-Site Request Forgery — actions non protégées par token",
                "cwe": "CWE-352",
            },
        }

    def run_scan(
        self,
        target_url: str,
        modules: Optional[list[str]] = None,
    ) -> EngineResult:
        """
        Exécute les modules BAC et convertit les résultats avec isolation.
        """
        result = self._create_engine_result()
        start = time.perf_counter()

        # ── Isolation Snapshot ──────────────────────────────
        original_path = sys.path.copy()
        original_modules = set(sys.modules.keys())

        # Nettoyage préventif des modules partagés
        for m in list(sys.modules.keys()):
            if m.startswith(("core", "modules")):
                del sys.modules[m]

        self._ensure_path()
        if str(self._engine_path) not in sys.path:
            sys.path.insert(0, str(self._engine_path))

        try:
            # ── Import du moteur ──────────────────────────────
            from core.config_loader import EngineConfig as BACConfig
            from modules import MODULE_REGISTRY, MODULE_ALIASES

            # ── Créer la config du moteur ─────────────────────
            engine_config = BACConfig()
            engine_config._set_nested(["target", "base_url"], target_url.rstrip("/"))

            # ── Résoudre les modules demandés ─────────────────
            selected = []
            if modules:
                for m in modules:
                    alias = MODULE_ALIASES.get(m.lower(), m.lower())
                    if alias in MODULE_REGISTRY:
                        selected.append(alias)
                    elif m.lower() in MODULE_REGISTRY:
                        selected.append(m.lower())
            else:
                selected = list(MODULE_REGISTRY.keys())

            # ── Exécuter chaque module ────────────────────────
            for module_name in selected:
                module_class = MODULE_REGISTRY.get(module_name)
                if not module_class:
                    result.errors.append(f"Module inconnu : {module_name}")
                    continue

                result.modules_run.append(module_name)

                try:
                    instance = module_class(config=engine_config)
                    scan_result = instance.run()

                    # ── Convertir les findings ────────────────
                    for finding in scan_result.findings:
                        unified = UnifiedFinding(
                            module_name=finding.module_name,
                            engine_name=self.ENGINE_NAME,
                            severity=Severity(finding.severity.value),
                            title=finding.title,
                            description=finding.description,
                            endpoint=finding.endpoint,
                            method=getattr(finding, "method", "GET"),
                            parameter=getattr(finding, "parameter", None),
                            evidence=getattr(finding, "evidence", None),
                            request_sample=getattr(finding, "request_sample", None),
                            response_sample=getattr(finding, "response_sample", None),
                            remediation=getattr(finding, "remediation", None),
                            cwe_id=getattr(finding, "cwe_id", None),
                            cvss_score=getattr(finding, "cvss_score", None),
                            owasp_category=self.OWASP_CATEGORY,
                        )
                        result.findings.append(unified)

                except Exception as e:
                    err = f"[{module_name}] {str(e)}"
                    result.errors.append(err)
                    traceback.print_exc()

        except ImportError as e:
            result.status = ScanStatus.FAILED
            result.errors.append(f"Import impossible : {str(e)}")
        except Exception as e:
            result.status = ScanStatus.FAILED
            result.errors.append(f"Erreur moteur : {str(e)}")
        finally:
            # ── Nettoyage Isolation ──────────────────────────
            new_modules = set(sys.modules.keys()) - original_modules
            for mod_name in new_modules:
                if mod_name.startswith(("core", "modules")):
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
