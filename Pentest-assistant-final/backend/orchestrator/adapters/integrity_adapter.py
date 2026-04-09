"""
Orchestrator — Adapter pour 08_integrity-lab-engine (A08:2025 Software & Data Integrity)

Utilise importlib avec pré-enregistrement sys.modules (Python 3.13 compatible).
"""

from __future__ import annotations

import sys
import types
import time
import traceback
from typing import Optional

from .base_adapter import BaseEngineAdapter
from ..config import OrchestratorConfig, get_engine_path
from ..models import (
    EngineResult, UnifiedFinding, Severity, ScanStatus,
)


class IntegrityAdapter(BaseEngineAdapter):
    """Adaptateur pour le moteur Integrity Lab."""

    ENGINE_NAME    = "integrity"
    OWASP_CATEGORY = "A08:2025"
    ENGINE_DISPLAY = "Software & Data Integrity Scanner"

    def __init__(self, config: OrchestratorConfig):
        super().__init__(config)
        self._engine_path = get_engine_path(config, self.ENGINE_NAME)

    def _ensure_path(self) -> None:
        path_str = str(self._engine_path)
        if path_str not in sys.path:
            sys.path.insert(0, path_str)

    def _load_module_safe(self, name: str, path) -> types.ModuleType:
        """Charge un .py via importlib en pré-enregistrant dans sys.modules (Python 3.13 safe)."""
        import importlib.util
        spec = importlib.util.spec_from_file_location(name, str(path))
        mod = importlib.util.module_from_spec(spec)
        mod.__name__ = name
        mod.__package__ = name.rsplit(".", 1)[0] if "." in name else name
        sys.modules[name] = mod   # DOIT être avant exec_module
        spec.loader.exec_module(mod)
        return mod

    def list_available_modules(self) -> dict[str, dict]:
        return {
            "deserial": {
                "name": "Deserialization Scanner",
                "description": "Insecure Deserialization (Pickle, Java, PHP, YAML)",
                "cwe": "CWE-502",
            },
            "supply_chain": {
                "name": "Supply Chain Auditor",
                "description": "Dépendances vulnérables, typosquats, SRI manquant",
                "cwe": "CWE-829 / CWE-494",
            },
            "mass_assign": {
                "name": "Mass Assignment Prober",
                "description": "Injection de champs admin/financiers via API",
                "cwe": "CWE-915",
            },
            "integrity": {
                "name": "Integrity Checker",
                "description": "Tokens non signés, upload sans validation, cookies",
                "cwe": "CWE-345 / CWE-353",
            },
            "cicd": {
                "name": "CI/CD Auditor",
                "description": "Pipeline exposé, secrets, webhooks, GitHub Actions",
                "cwe": "CWE-506 / CWE-829",
            },
            "cookie": {
                "name": "Cookie Integrity Tester",
                "description": "Cookies de décision de sécurité, session fixation",
                "cwe": "CWE-565 / CWE-784",
            },
        }

    def run_scan(
        self,
        target_url: str,
        modules: Optional[list[str]] = None,
    ) -> EngineResult:
        """Exécute les modules Integrity avec isolation complète (Python 3.13 safe)."""
        result = self._create_engine_result()
        start = time.perf_counter()

        original_path = sys.path.copy()
        original_modules = set(sys.modules.keys())

        # ── Nettoyage préventif ──────────────────────────────
        for m in list(sys.modules.keys()):
            if m.startswith(("core", "modules")):
                del sys.modules[m]

        self._ensure_path()
        if str(self._engine_path) not in sys.path:
            sys.path.insert(0, str(self._engine_path))

        try:
            ep = self._engine_path

            # ── Créer le package 'core' sans passer par __init__.py cassé ──
            core_pkg = types.ModuleType("core")
            core_pkg.__path__ = [str(ep / "core")]
            core_pkg.__package__ = "core"
            sys.modules["core"] = core_pkg

            # Charger les sous-modules dont on a besoin
            self._load_module_safe("core.config_loader", ep / "core" / "config_loader.py")
            self._load_module_safe("core.logger",        ep / "core" / "logger.py")
            self._load_module_safe("core.result_models", ep / "core" / "result_models.py")
            self._load_module_safe("core.http_client",   ep / "core" / "http_client.py")
            self._load_module_safe("core.base_module",   ep / "core" / "base_module.py")

            integrity_get_config = sys.modules["core.config_loader"].load_config

            # ── Créer le package 'modules' ────────────────────
            modules_pkg = types.ModuleType("modules")
            modules_pkg.__path__ = [str(ep / "modules")]
            modules_pkg.__package__ = "modules"
            sys.modules["modules"] = modules_pkg

            # Charger chaque module file individuellement
            for fname in sorted((ep / "modules").glob("*.py")):
                if fname.name.startswith("_"):
                    continue
                mname = f"modules.{fname.stem}"
                self._load_module_safe(mname, fname)

            # Charger __init__.py qui contient MODULE_REGISTRY
            self._load_module_safe("modules.__init__", ep / "modules" / "__init__.py")
            MODULE_REGISTRY = sys.modules["modules.__init__"].MODULE_REGISTRY

            # ── Config ────────────────────────────────────────
            config_path = str(ep / "config" / "config.yaml")
            engine_config = integrity_get_config(config_path=config_path, force_reload=True)
            engine_config.target.base_url = target_url.rstrip("/")

            # ── Résoudre les modules ──────────────────────────
            selected = (
                [m for m in modules if m in MODULE_REGISTRY]
                if modules else list(MODULE_REGISTRY.keys())
            )

            import uuid
            scan_id = str(uuid.uuid4())[:8]

            for module_key in selected:
                module_class = MODULE_REGISTRY.get(module_key)
                if not module_class:
                    result.errors.append(f"Module inconnu : {module_key}")
                    continue
                result.modules_run.append(module_key)
                try:
                    instance = module_class(config=engine_config, scan_id=scan_id)
                    module_result = instance.execute()
                    for finding in module_result.findings:
                        result.findings.append(UnifiedFinding(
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
                        ))
                except Exception as e:
                    result.errors.append(f"[{module_key}] {str(e)}")
                    traceback.print_exc()

        except ImportError as e:
            result.status = ScanStatus.FAILED
            result.errors.append(f"Import impossible : {str(e)}")
            traceback.print_exc()
        except Exception as e:
            result.status = ScanStatus.FAILED
            result.errors.append(f"Erreur moteur : {str(e)}")
            traceback.print_exc()
        finally:
            # ── Nettoyage complet ─────────────────────────────
            new_mods = set(sys.modules.keys()) - original_modules
            for m in new_mods:
                try:
                    del sys.modules[m]
                except KeyError:
                    pass
            sys.path = original_path

        result.duration_ms = int((time.perf_counter() - start) * 1000)
        if result.status != ScanStatus.FAILED:
            result.status = ScanStatus.COMPLETED
        from datetime import datetime, timezone
        result.completed_at = datetime.now(timezone.utc).isoformat()
        return result
