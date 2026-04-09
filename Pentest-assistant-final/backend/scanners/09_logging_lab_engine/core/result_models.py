"""
result_models.py — Modèles de données pour les résultats de scan
Dataclasses typées pour tous les findings produits par les modules.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Optional


# ─────────────────────────────────────────────
# ENUMS
# ─────────────────────────────────────────────

class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH     = "high"
    MEDIUM   = "medium"
    LOW      = "low"
    INFO     = "info"


class ScanStatus(str, Enum):
    PENDING   = "pending"
    RUNNING   = "running"
    COMPLETED = "completed"
    FAILED    = "failed"
    CANCELLED = "cancelled"


# ─────────────────────────────────────────────
# FINDING
# ─────────────────────────────────────────────

@dataclass
class Finding:
    """
    Représente une vulnérabilité détectée par un module d'attaque.
    """
    module_name:     str
    severity:        Severity
    title:           str
    description:     str
    endpoint:        str
    method:          str          = "GET"
    parameter:       Optional[str] = None
    evidence:        Optional[str] = None       # Preuve brute (réponse, diff)
    request_sample:  Optional[str] = None       # Requête HTTP envoyée
    response_sample: Optional[str] = None       # Réponse HTTP reçue
    remediation:     Optional[str] = None       # Recommandation OWASP
    cwe_id:          Optional[str] = None       # ex: "CWE-639"
    cvss_score:      Optional[float] = None     # ex: 9.1
    extra:           dict = field(default_factory=dict)
    timestamp:       str  = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    def summary_line(self) -> str:
        sev_colors = {
            Severity.CRITICAL: "\033[91m",  # Rouge vif
            Severity.HIGH:     "\033[31m",  # Rouge
            Severity.MEDIUM:   "\033[33m",  # Orange
            Severity.LOW:      "\033[34m",  # Bleu
            Severity.INFO:     "\033[36m",  # Cyan
        }
        reset = "\033[0m"
        color = sev_colors.get(self.severity, "")
        return (
            f"  {color}[{self.severity.value.upper():8}]{reset} "
            f"{self.title} — {self.endpoint}"
        )


# ─────────────────────────────────────────────
# SCAN RESULT
# ─────────────────────────────────────────────

@dataclass
class ModuleResult:
    """
    Résultat complet d'un module après exécution.
    """
    module_name:   str
    status:        ScanStatus
    findings:      list[Finding]     = field(default_factory=list)
    duration_ms:   Optional[int]     = None
    error_message: Optional[str]     = None
    metadata:      dict              = field(default_factory=dict)
    started_at:    str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at:  Optional[str]     = None

    @property
    def findings_by_severity(self) -> dict[str, list[Finding]]:
        result: dict[str, list[Finding]] = {s.value: [] for s in Severity}
        for f in self.findings:
            result[f.severity.value].append(f)
        return result

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    def to_dict(self) -> dict:
        return {
            "module_name":   self.module_name,
            "status":        self.status.value,
            "findings":      [f.to_dict() for f in self.findings],
            "duration_ms":   self.duration_ms,
            "error_message": self.error_message,
            "metadata":      self.metadata,
            "started_at":    self.started_at,
            "completed_at":  self.completed_at,
            "summary": {
                "total":    len(self.findings),
                "critical": self.critical_count,
                "high":     self.high_count,
            }
        }


@dataclass
class ScanResult:
    """
    Résultat global d'une session de scan (tous modules confondus).
    """
    scan_id:        str
    target_url:     str
    modules_run:    list[ModuleResult] = field(default_factory=list)
    started_at:     str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at:   Optional[str]      = None
    status:         ScanStatus         = ScanStatus.RUNNING

    @property
    def all_findings(self) -> list[Finding]:
        findings = []
        for mr in self.modules_run:
            findings.extend(mr.findings)
        return findings

    @property
    def total_findings(self) -> int:
        return len(self.all_findings)

    @property
    def risk_score(self) -> float:
        """Score de risque global 0-10 basé sur les findings."""
        weights = {
            Severity.CRITICAL: 10.0,
            Severity.HIGH:     7.0,
            Severity.MEDIUM:   4.0,
            Severity.LOW:      2.0,
            Severity.INFO:     0.5,
        }
        if not self.all_findings:
            return 0.0
        total_weight = sum(weights[f.severity] for f in self.all_findings)
        return min(10.0, round(total_weight / max(len(self.all_findings), 1), 2))

    def to_dict(self) -> dict:
        return {
            "scan_id":      self.scan_id,
            "target_url":   self.target_url,
            "status":       self.status.value,
            "started_at":   self.started_at,
            "completed_at": self.completed_at,
            "risk_score":   self.risk_score,
            "summary": {
                "total_findings": self.total_findings,
                "by_severity": {
                    s.value: sum(
                        1 for f in self.all_findings if f.severity == s
                    )
                    for s in Severity
                },
                "modules_run": len(self.modules_run),
            },
            "modules": [mr.to_dict() for mr in self.modules_run],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)
