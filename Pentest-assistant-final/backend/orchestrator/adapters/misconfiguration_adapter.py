"""
Orchestrator — Adapter pour 02_misConfiguration (A02:2025 Security Misconfiguration)

Ce moteur utilise dataclasses + méthode run(target) → ScanResult.
L'adaptateur convertit les ScanResult/Finding dataclasses vers UnifiedFinding.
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


# ─── Mapping severity du moteur misconfig → Severity orchestrateur ───
_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH":     Severity.HIGH,
    "MEDIUM":   Severity.MEDIUM,
    "LOW":      Severity.LOW,
    "INFO":     Severity.INFO,
}


def _map_severity(raw: str) -> Severity:
    """Convertit une severity A02 (UPPER) vers l'enum Severity (lower)."""
    return _SEVERITY_MAP.get((raw or "INFO").strip().upper(), Severity.INFO)


class MisconfigurationAdapter(BaseEngineAdapter):
    """Adaptateur pour le moteur Security Misconfiguration (A02:2025)."""

    ENGINE_NAME    = "misconfiguration"
    OWASP_CATEGORY = "A02:2025"
    ENGINE_DISPLAY = "Security Misconfiguration Scanner"

    def __init__(self, config: OrchestratorConfig):
        super().__init__(config)
        self._engine_path = get_engine_path(config, self.ENGINE_NAME)

    def _ensure_path(self) -> None:
        """Ajoute le dossier du moteur au sys.path."""
        path_str = str(self._engine_path)
        if path_str not in sys.path:
            sys.path.insert(0, path_str)

    # ═══════════════════════════════════════════════════════════
    # LISTE DES MODULES
    # ═══════════════════════════════════════════════════════════

    def list_available_modules(self) -> dict[str, dict]:
        """Liste les 16 checks du moteur Misconfiguration."""
        return {
            # ── Network ──────────────────────────────────────
            "port_scanner_aggressive": {
                "name": "Port Scanner Aggressive",
                "description": "Scan de ports agressif — détection de services ouverts",
                "cwe": "CWE-16",
            },
            "default_services_detection": {
                "name": "Default Services Detection",
                "description": "Détection de services avec configuration par défaut",
                "cwe": "CWE-16",
            },
            "open_services_exposure": {
                "name": "Open Services Exposure",
                "description": "Exposition de services ouverts non sécurisés",
                "cwe": "CWE-16",
            },
            "banner_analysis": {
                "name": "Banner Analysis",
                "description": "Analyse des bannières de services — fuite d'informations",
                "cwe": "CWE-200",
            },
            "smb_ftp_etc_detection": {
                "name": "SMB/FTP/etc Detection",
                "description": "Détection de protocoles non sécurisés (SMB, FTP, Telnet...)",
                "cwe": "CWE-16",
            },
            # ── Web — Headers & Cookies ──────────────────────
            "headers_security_check": {
                "name": "Headers Security Check",
                "description": "Vérification des en-têtes de sécurité HTTP (CSP, HSTS, X-Frame...)",
                "cwe": "CWE-614 / CWE-942",
            },
            "cookie_flags_aggressive": {
                "name": "Cookie Flags Aggressive",
                "description": "Vérification flags cookies (Secure, HttpOnly, SameSite)",
                "cwe": "CWE-1004 / CWE-315",
            },
            # ── Web — Configuration HTTP ─────────────────────
            "http_methods_aggressive": {
                "name": "HTTP Methods Aggressive",
                "description": "Détection de méthodes HTTP dangereuses activées (PUT, DELETE, TRACE)",
                "cwe": "CWE-16",
            },
            "directory_listing_detection": {
                "name": "Directory Listing Detection",
                "description": "Détection du listing de répertoires activé",
                "cwe": "CWE-548",
            },
            # ── Web — Erreurs & Information Disclosure ───────
            "verbose_error_detection": {
                "name": "Verbose Error Detection",
                "description": "Détection de messages d'erreur verbeux / stack traces",
                "cwe": "CWE-537 / CWE-756",
            },
            "sensitive_files_probing": {
                "name": "Sensitive Files Probing",
                "description": "Recherche de fichiers sensibles exposés (.env, .git, backup...)",
                "cwe": "CWE-260 / CWE-526",
            },
            "common_directories_fuzzing": {
                "name": "Common Directories Fuzzing",
                "description": "Fuzzing de répertoires courants (admin, backup, config...)",
                "cwe": "CWE-538",
            },
            # ── Web — XML ────────────────────────────────────
            "xxe_probing": {
                "name": "XXE Probing",
                "description": "Test d'injection XML External Entity (XXE)",
                "cwe": "CWE-611 / CWE-776",
            },
            # ── OWASP A02:2025 — Nouveaux CWEs ──────────────
            "active_debug_detection": {
                "name": "Active Debug Detection",
                "description": "Détection de mode debug actif en production",
                "cwe": "CWE-489 / CWE-11",
            },
            "cloud_storage_permissions": {
                "name": "Cloud Storage Permissions",
                "description": "Vérification des permissions de stockage cloud (S3, GCS, Azure Blob)",
                "cwe": "CWE-16 / CWE-15",
            },
            "unencrypted_transmission": {
                "name": "Unencrypted Transmission",
                "description": "Détection de transmissions non chiffrées (HTTP, FTP non-TLS)",
                "cwe": "CWE-5",
            },
        }

    # ═══════════════════════════════════════════════════════════
    # EXÉCUTION DU SCAN
    # ═══════════════════════════════════════════════════════════

    def run_scan(
        self,
        target_url: str,
        modules: Optional[list[str]] = None,
    ) -> EngineResult:
        """
        Exécute les checks Misconfiguration avec isolation et support des imports relatifs.
        """
        result = self._create_engine_result()
        start = time.perf_counter()

        # ── Isolation Snapshot ──────────────────────────────
        original_path = sys.path.copy()
        original_modules = set(sys.modules.keys())

        # Nettoyage préventif des modules partagés (utilisés par d'autres moteurs)
        for m in list(sys.modules.keys()):
            if m.startswith(("core", "modules", "network", "web", "runner", "reporting", "database")):
                del sys.modules[m]

        self._ensure_path()
        if str(self._engine_path) not in sys.path:
            sys.path.insert(0, str(self._engine_path))

        try:
            # ── Chargement du moteur comme PACKAGE ──────────
            # Cela permet de supporter les 'from .core import ...' (imports relatifs)
            import importlib
            import importlib.util
            
            engine_pkg_name = "engine_a02"
            
            # Créer le module racine du package (même si __init__.py est vide)
            init_path = self._engine_path / "__init__.py"
            spec = importlib.util.spec_from_file_location(engine_pkg_name, str(init_path))
            pkg_mod = importlib.util.module_from_spec(spec)
            sys.modules[engine_pkg_name] = pkg_mod
            spec.loader.exec_module(pkg_mod)

            # Importer le registry et la config via le package fictif
            registry_mod = importlib.import_module(f"{engine_pkg_name}.registry")
            base_check_mod = importlib.import_module(f"{engine_pkg_name}.core.base_check")
            
            CHECKS = registry_mod.CHECKS
            CheckConfig = base_check_mod.CheckConfig

            # ── Configuration du moteur ───────────────────────
            cfg = CheckConfig(
                connect_timeout=min(self.config.timeout, 3.0),
                read_timeout=float(self.config.timeout),
            )

            # ── Résoudre les modules demandés ─────────────────
            selected = {}
            if modules:
                for name in modules:
                    if name in CHECKS:
                        selected[name] = CHECKS[name]
            else:
                selected = dict(CHECKS)

            # ── Exécuter chaque check ─────────────────────────
            for check_name, check_class in selected.items():
                result.modules_run.append(check_name)

                try:
                    instance = check_class(cfg)
                    scan_result = instance.run(target_url.rstrip("/"))

                    # ── Convertir les findings ────────────────
                    for finding in scan_result.findings:
                        unified = UnifiedFinding(
                            module_name=scan_result.scan_type,
                            engine_name=self.ENGINE_NAME,
                            severity=_map_severity(finding.severity),
                            title=finding.title,
                            description=finding.risk or "",
                            endpoint=target_url,
                            method="GET",
                            evidence=finding.evidence or None,
                            remediation=finding.recommendation or None,
                            owasp_category=self.OWASP_CATEGORY,
                            extra={
                                "confidence": finding.confidence,
                                "confidence_reason": finding.confidence_reason or "",
                                "scan_status": scan_result.status,
                            },
                        )
                        result.findings.append(unified)

                    if scan_result.status == "error":
                        result.errors.append(
                            f"[{check_name}] Scan terminé avec status 'error': "
                            f"{scan_result.evidence or 'pas de détails'}"
                        )

                except Exception as e:
                    err = f"[{check_name}] {type(e).__name__}: {e}"
                    result.errors.append(err)
                    traceback.print_exc()

        except ImportError as e:
            result.status = ScanStatus.FAILED
            result.errors.append(f"Import impossible : {str(e)}")
            traceback.print_exc()
        except Exception as e:
            result.status = ScanStatus.FAILED
            result.errors.append(f"Erreur moteur : {type(e).__name__}: {e}")
            traceback.print_exc()
        finally:
            # ── Nettoyage Isolation ──────────────────────────
            new_modules = set(sys.modules.keys()) - original_modules
            for mod_name in new_modules:
                # Supprimer tout ce qui a été chargé (y compris 'engine_a02.*')
                if mod_name.startswith((engine_pkg_name, "core", "modules", "network", "web", "runner")):
                    try:
                        del sys.modules[mod_name]
                    except KeyError:
                        pass
            
            # Restaurer l'état original
            sys.path = original_path

        # ── Finalisation ──────────────────────────────────
        result.duration_ms = int((time.perf_counter() - start) * 1000)
        if result.status != ScanStatus.FAILED:
            result.status = ScanStatus.COMPLETED
        from datetime import datetime, timezone
        result.completed_at = datetime.now(timezone.utc).isoformat()

        return result
