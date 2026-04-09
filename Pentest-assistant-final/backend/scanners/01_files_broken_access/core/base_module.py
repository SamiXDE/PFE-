# ============================================================
# BAC-Lab Engine — BaseModule (Classe Abstraite)
# Fichier: engine/core/base_module.py
# Description: Classe parente de TOUS les modules d'attaque.
#              Définit le contrat que chaque module doit respecter.
#              Fournit les méthodes utilitaires communes.
# ============================================================

from __future__ import annotations

import time
import uuid
from abc import ABC, abstractmethod
from typing import Any

from core.config_loader import EngineConfig, get_config
from core.http_client import HTTPClient
from core.logger import get_logger
from core.result_models import Finding, ScanResult, Severity

log = get_logger(__name__)


class BaseModule(ABC):
    """
    Classe abstraite dont héritent tous les modules d'attaque.

    Chaque module doit implémenter :
      - NAME        (str) : identifiant unique ex: "idor_scanner"
      - DISPLAY_NAME (str) : nom lisible ex: "IDOR Scanner"
      - DESCRIPTION  (str) : description courte
      - run()       : logique principale du scan

    Chaque module hérite automatiquement de :
      - self.config  : configuration du lab
      - self.client  : client HTTP authentifié (user normal)
      - self.result  : objet ScanResult à remplir
      - self.add_finding() : ajouter une vulnérabilité trouvée
      - self.log_info/warning/error() : logging unifié
    """

    # ─── À définir dans chaque sous-classe ──────────────────
    NAME: str = "base_module"
    DISPLAY_NAME: str = "Base Module"
    DESCRIPTION: str = "Module de base (ne pas utiliser directement)"

    # ─── Constructeur ────────────────────────────────────────
    def __init__(
        self,
        config: EngineConfig | None = None,
        target_url: str | None = None,
    ):
        """
        Initialise le module avec la config et crée le client HTTP.

        Args:
            config: Configuration du lab (None = auto-chargé)
            target_url: Override de la cible (None = depuis config)
        """
        self.config = config or get_config()
        self.target_url = target_url or self.config.target_base_url

        # Client HTTP partagé pour ce module
        self.client = HTTPClient(self.config)

        # Résultat qui sera rempli pendant le run()
        self.result = ScanResult(
            scan_id=str(uuid.uuid4()),
            module_name=self.NAME,
            target_url=self.target_url,
        )

        # Logger bindé avec le nom du module
        self.log = get_logger(f"baclab.{self.NAME}")

        # Timestamp de début
        self._start_time: float = 0.0

    # ─── Méthodes abstraites (OBLIGATOIRES) ──────────────────

    @abstractmethod
    def run(self) -> ScanResult:
        """
        Méthode principale du module.
        Contient toute la logique de scan.
        Doit retourner self.result à la fin.

        Pattern attendu :
            def run(self) -> ScanResult:
                self._start()
                try:
                    self._setup()     # Ex: s'authentifier
                    self._scan()      # Ex: tester les endpoints
                except Exception as e:
                    self.result.add_error(str(e))
                    self.result.status = "failed"
                finally:
                    return self._finish()
        """
        ...

    # ─── Méthodes utilitaires (HÉRITÉES) ─────────────────────

    def _start(self) -> None:
        """À appeler en début de run() pour initialiser le timer."""
        self._start_time = time.time()
        self.result.started_at = __import__("datetime").datetime.now().isoformat()
        self.log.info(
            f"{'─'*50}\n"
            f"  🚀 Démarrage: {self.DISPLAY_NAME}\n"
            f"  🎯 Cible: {self.target_url}\n"
            f"{'─'*50}"
        )

    def _finish(self) -> ScanResult:
        """
        À appeler à la fin de run() pour finaliser le ScanResult.
        Calcule la durée et logue le résumé.
        """
        duration = time.time() - self._start_time
        self.result.duration_seconds = round(duration, 2)
        self.result.completed_at = __import__("datetime").datetime.now().isoformat()

        if not self.result.status == "failed":
            self.result.status = "completed"

        # Résumé final
        self.log.info(
            f"{'─'*50}\n"
            f"  ✅ Terminé: {self.DISPLAY_NAME}\n"
            f"  📊 Findings: {self.result.total_findings} "
            f"(🔴 {self.result.critical_count} critiques, "
            f"🟠 {self.result.high_count} hauts)\n"
            f"  ⏱️  Durée: {duration:.2f}s | "
            f"Requêtes: {self.result.requests_made}\n"
            f"{'─'*50}"
        )

        self.client.close()
        return self.result

    def add_finding(
        self,
        title: str,
        severity: Severity,
        description: str,
        endpoint: str,
        evidence: str = "",
        method: str = "GET",
        parameter: str = "",
        remediation: str = "",
        cwe_id: str = "",
        cvss_score: float = 0.0,
        request_sample: str = "",
        response_sample: str = "",
        payload_used: str = "",
    ) -> Finding:
        """
        Crée et enregistre un finding dans le résultat.

        Args:
            title:          Titre court et descriptif
            severity:       Niveau de sévérité (Severity.CRITICAL, etc.)
            description:    Explication de la vulnérabilité
            endpoint:       URL où la vuln a été trouvée
            evidence:       Preuve concrète
            method:         Méthode HTTP
            parameter:      Paramètre vulnérable
            remediation:    Comment corriger
            cwe_id:         Identifiant CWE (ex: "CWE-639")
            cvss_score:     Score CVSS
            request_sample: Exemple de requête HTTP
            response_sample:Exemple de réponse HTTP
            payload_used:   Payload utilisé pour déclencher

        Returns:
            Finding créé
        """
        finding = Finding(
            id=str(uuid.uuid4()),
            title=title,
            module_name=self.NAME,
            severity=severity,
            description=description,
            endpoint=endpoint,
            method=method,
            parameter=parameter,
            evidence=evidence,
            remediation=remediation,
            cwe_id=cwe_id,
            cvss_score=cvss_score,
            request_sample=request_sample,
            response_sample=response_sample,
            payload_used=payload_used,
        )

        self.result.add_finding(finding)

        # Log immédiat du finding
        self.log.warning(
            f"{severity.emoji()} FINDING DÉTECTÉ: {title}\n"
            f"   Endpoint  : {method} {endpoint}\n"
            f"   Sévérité  : {severity.value.upper()}\n"
            f"   CWE       : {cwe_id}\n"
            f"   Evidence  : {evidence[:200]}{'...' if len(evidence) > 200 else ''}"
        )

        return finding

    def _authenticate_as(self, username: str) -> str | None:
        """
        Helper pour s'authentifier avec un compte de test.

        Args:
            username: Nom d'utilisateur dans config.test_accounts

        Returns:
            Token JWT ou None si échec
        """
        account = self.config.get_account(username)
        if not account:
            self.log.error(f"Compte de test '{username}' non trouvé dans config.yaml")
            return None

        token = self.client.authenticate(
            username=account["username"],
            password=account["password"]
        )
        return token

    def _count_request(self, count: int = 1) -> None:
        """Incrémente le compteur de requêtes."""
        self.result.requests_made += count

    def _check_target_reachable(self) -> bool:
        """
        Vérifie que la cible est accessible avant de lancer le scan.
        Logue une erreur claire si ce n'est pas le cas.
        """
        self.log.info(f"Vérification de la cible: {self.target_url}")
        reachable = self.client.is_reachable()

        if not reachable:
            self.log.error(
                f"❌ Cible inaccessible: {self.target_url}\n"
                f"   Vérifiez que Docker est démarré et que la cible tourne.\n"
                f"   Commande: docker compose ps"
            )
        else:
            self.log.info(f"✓ Cible accessible: {self.target_url}")

        return reachable

    @classmethod
    def get_info(cls) -> dict[str, str]:
        """Retourne les métadonnées du module."""
        return {
            "name": cls.NAME,
            "display_name": cls.DISPLAY_NAME,
            "description": cls.DESCRIPTION,
        }

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} target='{self.target_url}'>"
