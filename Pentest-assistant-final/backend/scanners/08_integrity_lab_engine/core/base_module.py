"""
base_module.py — Classe abstraite pour tous les modules d'attaque.
Chaque module hérite de BaseModule et implémente run().
"""

from __future__ import annotations

import time
import uuid
import traceback
from abc import ABC, abstractmethod
from typing import Optional, Callable

from core.config_loader import EngineConfig
from core.http_client import HttpClient, Authenticator
from core.logger import ScanLogger
from core.result_models import Finding, ModuleResult, ScanStatus


# ─────────────────────────────────────────────
# BASE MODULE
# ─────────────────────────────────────────────

class BaseModule(ABC):
    """
    Classe de base pour tous les modules de sécurité.

    Chaque module doit :
    1. Hériter de BaseModule
    2. Définir : NAME, DESCRIPTION, CWE_ID, SEVERITY
    3. Implémenter la méthode : run() → list[Finding]

    Le framework gère automatiquement :
    - La mesure du temps d'exécution
    - La gestion des exceptions non catchées
    - Le logging structuré
    - L'encapsulation dans ModuleResult
    - Le callback de progression (pour WebSocket)
    """

    # À surcharger dans chaque module
    NAME:        str = "base_module"
    DESCRIPTION: str = "Module de base"
    CWE_ID:      str = "CWE-000"
    VERSION:     str = "1.0.0"

    def __init__(
        self,
        config: EngineConfig,
        scan_id: Optional[str] = None,
        progress_callback: Optional[Callable[[str, int, int], None]] = None,
    ):
        """
        Args:
            config:            Configuration de l'engine
            scan_id:           ID du scan (pour les logs)
            progress_callback: Fonction appelée pour reporter la progression
                               Signature: (message, current, total) → None
        """
        self.config    = config
        self.scan_id   = scan_id or str(uuid.uuid4())
        self._callback = progress_callback
        self._findings: list[Finding] = []

        # Logger spécialisé
        self.log = ScanLogger(
            module_name=self.NAME,
            scan_id=self.scan_id,
            target=config.target.base_url,
        )

        # Clients HTTP et auth
        self.auth      = Authenticator(config)
        self._client:  Optional[HttpClient] = None

    # ─── Interface publique ────────────────────

    def execute(self) -> ModuleResult:
        """
        Point d'entrée principal. Appelle run() et encapsule le résultat.
        NE PAS surcharger cette méthode, surcharger run() à la place.
        """
        self.log.start(version=self.VERSION, cwe=self.CWE_ID)
        start_time = time.perf_counter()
        status = ScanStatus.COMPLETED

        try:
            findings = self.run()
            self._findings.extend(findings)
        except KeyboardInterrupt:
            status = ScanStatus.CANCELLED
            self.log.warning("module_cancelled_by_user")
        except Exception as e:
            status = ScanStatus.FAILED
            error_detail = traceback.format_exc()
            self.log.error("module_crashed", error=str(e), traceback=error_detail)

            return ModuleResult(
                module_name=self.NAME,
                status=status,
                findings=[],
                error_message=str(e),
                duration_ms=int((time.perf_counter() - start_time) * 1000),
            )

        duration_ms = int((time.perf_counter() - start_time) * 1000)
        self.log.done(findings_count=len(self._findings), duration_ms=duration_ms)

        return ModuleResult(
            module_name=self.NAME,
            status=status,
            findings=self._findings,
            duration_ms=duration_ms,
            metadata={
                "version": self.VERSION,
                "cwe_id":  self.CWE_ID,
                "target":  self.config.target.base_url,
            }
        )

    @abstractmethod
    def run(self) -> list[Finding]:
        """
        Logique principale du module. À implémenter dans chaque sous-classe.

        Returns:
            Liste de findings détectés (peut être vide si aucune vulnérabilité)
        """
        ...

    # ─── Helpers pour les sous-classes ────────

    def get_client(self, token: Optional[str] = None) -> HttpClient:
        """Retourne un HttpClient configuré."""
        return HttpClient(self.config, token=token)

    def add_finding(self, finding: Finding) -> None:
        """Ajoute un finding et log l'événement."""
        self._findings.append(finding)
        self.log.finding(
            severity=finding.severity.value,
            title=finding.title,
            endpoint=finding.endpoint,
        )
        if self._callback:
            self._callback(
                f"[{finding.severity.value.upper()}] {finding.title}",
                len(self._findings),
                -1,  # Total inconnu
            )

    def report_progress(self, current: int, total: int, detail: str = "") -> None:
        """Reporte la progression au callback."""
        self.log.progress(current, total, detail)
        if self._callback:
            self._callback(detail or f"{current}/{total}", current, total)

    def login_user(self, username: str, password: str) -> Optional[str]:
        """Authentifie un utilisateur et retourne son token."""
        return self.auth.login(username, password)

    def login_all_users(self) -> dict[str, Optional[str]]:
        """Authentifie tous les utilisateurs de la config."""
        return self.auth.login_all()

    @property
    def base_url(self) -> str:
        return self.config.target.base_url

    def url(self, path: str) -> str:
        """Construit une URL complète depuis un chemin relatif."""
        return f"{self.base_url}{path}"
