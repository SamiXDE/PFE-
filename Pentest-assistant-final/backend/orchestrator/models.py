"""
╔══════════════════════════════════════════════════════════════════╗
║   Orchestrator — Modèles de Résultats Unifiés                   ║
║   Format standardisé JSON pour tous les moteurs de scan          ║
╚══════════════════════════════════════════════════════════════════╝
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
# UNIFIED FINDING
# ─────────────────────────────────────────────

@dataclass
class UnifiedFinding:
    """
    Représentation unifiée d'une vulnérabilité détectée.
    Tous les moteurs convertissent leurs findings vers ce format.
    """
    module_name:     str
    engine_name:     str
    severity:        Severity
    title:           str
    description:     str
    endpoint:        str
    method:          str           = "GET"
    parameter:       Optional[str] = None
    evidence:        Optional[str] = None
    request_sample:  Optional[str] = None
    response_sample: Optional[str] = None
    remediation:     Optional[str] = None
    cwe_id:          Optional[str] = None
    cvss_score:      Optional[float] = None
    owasp_category:  Optional[str] = None
    extra:           dict = field(default_factory=dict)
    timestamp:       str  = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


# ─────────────────────────────────────────────
# ENGINE RESULT
# ─────────────────────────────────────────────

@dataclass
class EngineResult:
    """
    Résultat d'un moteur de scan (1 moteur = N modules).
    """
    engine_name:    str
    owasp_category: str
    status:         ScanStatus       = ScanStatus.COMPLETED
    findings:       list[UnifiedFinding] = field(default_factory=list)
    modules_run:    list[str]        = field(default_factory=list)
    duration_ms:    int              = 0
    errors:         list[str]        = field(default_factory=list)
    started_at:     str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    completed_at:   Optional[str]    = None

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def findings_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "engine_name":    self.engine_name,
            "owasp_category": self.owasp_category,
            "status":         self.status.value,
            "modules_run":    self.modules_run,
            "total_findings": self.total_findings,
            "by_severity":    self.findings_by_severity,
            "findings":       [f.to_dict() for f in self.findings],
            "duration_ms":    self.duration_ms,
            "errors":         self.errors,
            "started_at":     self.started_at,
            "completed_at":   self.completed_at,
        }


# ─────────────────────────────────────────────
# ORCHESTRATOR REPORT
# ─────────────────────────────────────────────

@dataclass
class OrchestratorReport:
    """
    Rapport global du scan orchestrateur (tous moteurs confondus).
    """
    scan_id:        str
    target_url:     str
    engine_results: list[EngineResult] = field(default_factory=list)
    started_at:     str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    completed_at:   Optional[str]      = None
    status:         ScanStatus         = ScanStatus.RUNNING

    @property
    def all_findings(self) -> list[UnifiedFinding]:
        findings = []
        for er in self.engine_results:
            findings.extend(er.findings)
        return findings

    @property
    def total_findings(self) -> int:
        return len(self.all_findings)

    @property
    def total_engines(self) -> int:
        return len(self.engine_results)

    @property
    def total_modules(self) -> int:
        return sum(len(er.modules_run) for er in self.engine_results)

    @property
    def findings_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.all_findings:
            counts[f.severity.value] += 1
        return counts

    @property
    def risk_score(self) -> float:
        """Score de risque 0-10 basé sur les findings."""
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
            "scan_id":        self.scan_id,
            "target_url":     self.target_url,
            "status":         self.status.value,
            "started_at":     self.started_at,
            "completed_at":   self.completed_at,
            "risk_score":     self.risk_score,
            "summary": {
                "total_findings":  self.total_findings,
                "total_engines":   self.total_engines,
                "total_modules":   self.total_modules,
                "by_severity":     self.findings_by_severity,
            },
            "engines": [er.to_dict() for er in self.engine_results],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)
