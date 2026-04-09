"""
╔══════════════════════════════════════════════════════════════════╗
║   Orchestrator — Moteur d'Orchestration Principal                ║
║   Coordonne tous les moteurs de scan de sécurité                 ║
╚══════════════════════════════════════════════════════════════════╝
"""

from __future__ import annotations

import uuid
import time
from datetime import datetime, timezone
from typing import Callable, Optional

from .config import OrchestratorConfig, load_orchestrator_config
from .models import (
    OrchestratorReport, EngineResult, ScanStatus,
)
from .adapters import ADAPTER_REGISTRY, get_adapter


class ScanOrchestrator:
    """
    Classe principale d'orchestration. Gère l'exécution coordonnée
    de tous les moteurs de scan de sécurité.

    Usage simple :
        orch = ScanOrchestrator()
        report = orch.run_all_scans("http://localhost:3000")
        print(report.to_json())

    Usage avancé :
        orch = ScanOrchestrator(config=my_config)
        result = orch.run_engine("integrity", "http://target:3000",
                                 modules=["deserial", "cookie"])
    """

    def __init__(self, config: Optional[OrchestratorConfig] = None):
        """
        Args:
            config: Configuration de l'orchestrateur.
                    Si None, charge depuis orchestrator_config.yaml ou utilise les défauts.
        """
        self.config = config or load_orchestrator_config()
        self._adapters: dict[str, object] = {}

        # Pré-instancier tous les adaptateurs activés
        for engine_name in self.config.engines_enabled:
            if engine_name in ADAPTER_REGISTRY:
                adapter_cls = ADAPTER_REGISTRY[engine_name]
                self._adapters[engine_name] = adapter_cls(self.config)

    # ═══════════════════════════════════════════════════════════
    # MÉTHODES PUBLIQUES
    # ═══════════════════════════════════════════════════════════

    def run_all_scans(
        self,
        target_url: Optional[str] = None,
    ) -> OrchestratorReport:
        """
        Exécute TOUS les moteurs activés avec TOUS leurs modules.

        Args:
            target_url: URL cible (utilise la config si None)

        Returns:
            OrchestratorReport avec les résultats de tous les moteurs
        """
        target = target_url or self.config.target_url
        scan_id = str(uuid.uuid4())[:8]

        report = OrchestratorReport(
            scan_id=scan_id,
            target_url=target,
        )

        for engine_name, adapter in self._adapters.items():
            engine_result = adapter._safe_run(target)
            report.engine_results.append(engine_result)

        report.status = ScanStatus.COMPLETED
        report.completed_at = datetime.now(timezone.utc).isoformat()

        return report

    def run_engine(
        self,
        engine_name: str,
        target_url: Optional[str] = None,
        modules: Optional[list[str]] = None,
    ) -> EngineResult:
        """
        Exécute un moteur spécifique.

        Args:
            engine_name: Nom du moteur ("broken_access", "integrity", "logging")
            target_url:  URL cible (utilise la config si None)
            modules:     Liste de modules à exécuter (None = tous)

        Returns:
            EngineResult du moteur exécuté
        """
        target = target_url or self.config.target_url

        adapter = self._adapters.get(engine_name)
        if not adapter:
            # Essayer de l'instancier à la volée
            adapter_cls = get_adapter(engine_name)
            adapter = adapter_cls(self.config)

        return adapter._safe_run(target, modules)

    def run_engines(
        self,
        engine_names: list[str],
        target_url: Optional[str] = None,
        modules_per_engine: Optional[dict[str, list[str]]] = None,
        progress_callback: Optional[Callable[[int, str], None]] = None,
    ) -> OrchestratorReport:
        """
        Exécute une sélection de moteurs.

        Args:
            engine_names:       Liste de moteurs à exécuter
            target_url:         URL cible
            modules_per_engine: Dict {engine_name: [modules]} (optionnel)

        Returns:
            OrchestratorReport
        """
        target = target_url or self.config.target_url
        scan_id = str(uuid.uuid4())[:8]

        report = OrchestratorReport(
            scan_id=scan_id,
            target_url=target,
        )

        total = max(len(engine_names), 1)
        for index, engine_name in enumerate(engine_names, start=1):
            if progress_callback:
                # Phase active pour le moteur courant (avant exécution)
                progress_callback(max(5, int(((index - 1) / total) * 100)), engine_name)
            modules = None
            if modules_per_engine:
                modules = modules_per_engine.get(engine_name)

            try:
                result = self.run_engine(engine_name, target, modules)
                report.engine_results.append(result)
            except Exception as e:
                err_result = EngineResult(
                    engine_name=engine_name,
                    owasp_category="N/A",
                    status=ScanStatus.FAILED,
                    errors=[str(e)],
                )
                report.engine_results.append(err_result)
            finally:
                if progress_callback:
                    progress_callback(int((index / total) * 100), engine_name)

        report.status = ScanStatus.COMPLETED
        report.completed_at = datetime.now(timezone.utc).isoformat()

        return report

    # ═══════════════════════════════════════════════════════════
    # INFORMATIONS
    # ═══════════════════════════════════════════════════════════

    def list_all_engines(self) -> dict[str, dict]:
        """
        Liste tous les moteurs et leurs modules.

        Returns:
            Dict {engine_name: {"display": ..., "owasp": ..., "modules": {id: meta}}}
        """
        result = {}
        for engine_name, adapter in self._adapters.items():
            result[engine_name] = {
                "display_name": adapter.ENGINE_DISPLAY,
                "owasp_category": adapter.OWASP_CATEGORY,
                "modules": adapter.list_available_modules(),
            }
        return result

    def list_all_modules(self) -> list[dict]:
        """
        Liste TOUS les modules de TOUS les moteurs en format plat.

        Returns:
            Liste de dicts avec engine_name, module_id, name, description, cwe
        """
        all_modules = []
        for engine_name, adapter in self._adapters.items():
            for mod_id, meta in adapter.list_available_modules().items():
                all_modules.append({
                    "engine":      engine_name,
                    "owasp":       adapter.OWASP_CATEGORY,
                    "module_id":   mod_id,
                    "name":        meta["name"],
                    "description": meta["description"],
                    "cwe":         meta.get("cwe", "N/A"),
                })
        return all_modules

    @property
    def available_engines(self) -> list[str]:
        """Noms des moteurs disponibles."""
        return list(self._adapters.keys())

    @property
    def total_modules(self) -> int:
        """Nombre total de modules disponibles."""
        return sum(
            len(a.list_available_modules())
            for a in self._adapters.values()
        )
