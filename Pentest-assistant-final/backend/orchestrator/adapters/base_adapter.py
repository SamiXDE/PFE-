"""
Orchestrator — Base Engine Adapter (Classe Abstraite)
Chaque moteur implémente cet adaptateur pour uniformiser l'interface.
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import Optional

from ..config import OrchestratorConfig
from ..models import EngineResult, UnifiedFinding, ScanStatus


class BaseEngineAdapter(ABC):
    """
    Classe abstraite pour les adaptateurs de moteurs.

    Chaque adaptateur doit :
    1. Définir ENGINE_NAME et OWASP_CATEGORY
    2. Implémenter list_available_modules()
    3. Implémenter run_scan()

    L'adaptateur se charge de :
    - Configurer le sys.path pour le moteur
    - Importer les modules du moteur
    - Convertir les résultats vers le format unifié
    """

    ENGINE_NAME:      str = "base"
    OWASP_CATEGORY:   str = "A00:2025"
    ENGINE_DISPLAY:   str = "Base Engine"

    def __init__(self, config: OrchestratorConfig):
        self.config = config

    @abstractmethod
    def list_available_modules(self) -> dict[str, dict]:
        """
        Liste les modules disponibles dans ce moteur.

        Returns:
            Dict {module_id: {"name": ..., "description": ..., "cwe": ...}}
        """
        ...

    @abstractmethod
    def run_scan(
        self,
        target_url: str,
        modules: Optional[list[str]] = None,
    ) -> EngineResult:
        """
        Exécute les modules demandés et retourne les résultats unifiés.

        Args:
            target_url: URL de la cible
            modules:    Liste de modules à exécuter (None = tous)

        Returns:
            EngineResult avec tous les findings convertis
        """
        ...

    def _create_engine_result(self) -> EngineResult:
        """Helper pour créer un EngineResult pré-rempli."""
        return EngineResult(
            engine_name=self.ENGINE_NAME,
            owasp_category=self.OWASP_CATEGORY,
            status=ScanStatus.RUNNING,
        )

    def _safe_run(
        self,
        target_url: str,
        modules: Optional[list[str]] = None,
    ) -> EngineResult:
        """
        Wrapper sécurisé autour de run_scan.
        Capture les exceptions et retourne un résultat même en cas d'erreur.
        """
        start = time.perf_counter()
        try:
            result = self.run_scan(target_url, modules)
            return result
        except Exception as e:
            result = self._create_engine_result()
            result.status = ScanStatus.FAILED
            result.errors.append(f"Erreur fatale du moteur {self.ENGINE_NAME}: {str(e)}")
            result.duration_ms = int((time.perf_counter() - start) * 1000)
            return result
