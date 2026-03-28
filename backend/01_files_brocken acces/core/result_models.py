# ============================================================
# BAC-Lab Engine — Modèles de Données (Findings)
# Fichier: engine/core/result_models.py
# Description: Dataclasses Pydantic pour représenter les
#              vulnérabilités détectées. Utilisé par tous
#              les modules pour retourner leurs résultats.
# ============================================================

from __future__ import annotations

import json
from datetime import datetime
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field, validator


# ─── Énumération des niveaux de sévérité ────────────────────
class Severity(str, Enum):
    """
    Niveaux de sévérité conformes au standard CVSS.
    Utilisés pour classifier chaque finding.
    """
    CRITICAL = "critical"   # CVSS 9.0-10.0 — Impact maximal
    HIGH     = "high"       # CVSS 7.0-8.9  — Impact élevé
    MEDIUM   = "medium"     # CVSS 4.0-6.9  — Impact modéré
    LOW      = "low"        # CVSS 0.1-3.9  — Impact faible
    INFO     = "info"       # Information — pas de risque direct

    def color(self) -> str:
        """Retourne la couleur Rich associée à la sévérité."""
        colors = {
            "critical": "bold red",
            "high":     "red",
            "medium":   "yellow",
            "low":      "blue",
            "info":     "green",
        }
        return colors.get(self.value, "white")

    def emoji(self) -> str:
        """Retourne l'emoji associé."""
        emojis = {
            "critical": "🔴",
            "high":     "🟠",
            "medium":   "🟡",
            "low":      "🔵",
            "info":     "🟢",
        }
        return emojis.get(self.value, "⚪")


# ─── Modèle Finding ─────────────────────────────────────────
class Finding(BaseModel):
    """
    Représente une vulnérabilité détectée par un module.

    Un Finding = une instance concrète d'une vulnérabilité avec
    toutes les preuves nécessaires pour la valider et la corriger.
    """
    # Identification
    id: str = Field(default="")              # Généré au runtime
    title: str                               # Ex: "IDOR sur /api/account/{id}"
    module_name: str                         # Module qui a détecté ce finding

    # Classification
    severity: Severity
    cwe_id: str = Field(default="")          # Ex: "CWE-639"
    cvss_score: float = Field(default=0.0, ge=0.0, le=10.0)

    # Localisation
    endpoint: str                            # URL vulnérable
    method: str = Field(default="GET")       # Méthode HTTP
    parameter: str = Field(default="")      # Paramètre vulnérable

    # Preuves
    description: str                         # Description de la vuln
    evidence: str = Field(default="")       # Ce qui prouve la vuln
    request_sample: str = Field(default="") # Requête HTTP d'exemple
    response_sample: str = Field(default="")# Réponse HTTP d'exemple
    payload_used: str = Field(default="")   # Payload qui a déclenché la vuln

    # Remédiation
    remediation: str = Field(default="")    # Comment corriger

    # Métadonnées
    timestamp: str = Field(
        default_factory=lambda: datetime.now().isoformat()
    )
    false_positive: bool = False
    confirmed: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Sérialise le finding en dictionnaire."""
        return self.dict()

    def short_summary(self) -> str:
        """Résumé court pour affichage en table."""
        return (
            f"{self.severity.emoji()} [{self.severity.value.upper()}] "
            f"{self.title} — {self.endpoint}"
        )


# ─── Modèle ScanResult ──────────────────────────────────────
class ScanResult(BaseModel):
    """
    Agrège tous les findings d'un scan complet.
    Retourné par chaque module après exécution.
    """
    # Identification du scan
    scan_id: str = Field(default="")
    module_name: str
    target_url: str

    # Résultats
    findings: list[Finding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)  # Erreurs non fatales

    # Métriques
    started_at: str = Field(
        default_factory=lambda: datetime.now().isoformat()
    )
    completed_at: str = Field(default="")
    duration_seconds: float = Field(default=0.0)
    requests_made: int = Field(default=0)

    # Statut
    status: str = Field(default="completed")  # completed | failed | partial

    def add_finding(self, finding: Finding) -> None:
        """Ajoute un finding au résultat."""
        self.findings.append(finding)

    def add_error(self, error: str) -> None:
        """Enregistre une erreur non fatale."""
        self.errors.append(error)

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.LOW)

    def summary(self) -> dict[str, Any]:
        """Résumé statistique du scan."""
        return {
            "module": self.module_name,
            "target": self.target_url,
            "total_findings": self.total_findings,
            "critical": self.critical_count,
            "high": self.high_count,
            "medium": self.medium_count,
            "low": self.low_count,
            "requests_made": self.requests_made,
            "duration_seconds": round(self.duration_seconds, 2),
            "status": self.status,
        }

    def to_json(self, indent: int = 2) -> str:
        """Sérialise le résultat en JSON."""
        return json.dumps(self.dict(), indent=indent, default=str)


# ─── Rapport Global (tous modules) ──────────────────────────
class GlobalReport(BaseModel):
    """
    Rapport final agrégeant les résultats de tous les modules.
    """
    target_url: str
    scan_id: str
    started_at: str = Field(
        default_factory=lambda: datetime.now().isoformat()
    )
    completed_at: str = Field(default="")
    total_duration_seconds: float = Field(default=0.0)

    modules_run: list[str] = Field(default_factory=list)
    scan_results: list[ScanResult] = Field(default_factory=list)

    @property
    def all_findings(self) -> list[Finding]:
        """Tous les findings de tous les modules."""
        findings = []
        for result in self.scan_results:
            findings.extend(result.findings)
        return findings

    @property
    def total_findings(self) -> int:
        return len(self.all_findings)

    @property
    def findings_by_severity(self) -> dict[str, list[Finding]]:
        result: dict[str, list[Finding]] = {
            "critical": [], "high": [], "medium": [], "low": [], "info": []
        }
        for f in self.all_findings:
            result[f.severity.value].append(f)
        return result

    def to_json(self, indent: int = 2) -> str:
        """Sérialise le rapport complet en JSON."""
        return json.dumps(self.dict(), indent=indent, default=str)
