"""
Charge les données ORM d'un scan pentest et produit un document JSON sérialisable.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

    from basedonnee.models import PentestScan, Vulnerability, Port, Technology


def _dt_iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    if getattr(value, "tzinfo", None) is None:
        return value.isoformat()
    return value.isoformat()


_SEVERITY_RANK = {
    "critical": 0,
    "critique": 0,
    "high": 1,
    "haute": 1,
    "medium": 2,
    "moyen": 2,
    "moyenne": 2,
    "low": 3,
    "faible": 3,
    "info": 4,
    "information": 4,
}


def _severity_sort_key(severity: Optional[str]) -> int:
    if not severity:
        return 99
    return _SEVERITY_RANK.get(str(severity).strip().lower(), 50)


def build_pentest_report_dict(
    scan: "PentestScan",
    vulnerabilities: List["Vulnerability"],
    ports: List["Port"],
    technologies: List["Technology"],
    scan_meta: Dict[str, Any],
) -> Dict[str, Any]:
    """Construit le payload complet du rapport (export JSON / source PDF)."""
    vulns_sorted = sorted(
        vulnerabilities,
        key=lambda v: (_severity_sort_key(getattr(v, "severity", None)), v.id),
    )

    vuln_payload: List[Dict[str, Any]] = []
    for v in vulns_sorted:
        vuln_payload.append(
            {
                "id": v.id,
                "name": v.name,
                "severity": v.severity,
                "description": v.description,
                "remediation": getattr(v, "remediation", None),
                "found_at": _dt_iso(v.found_at),
            }
        )

    port_payload = [
        {
            "port": p.port,
            "protocol": p.protocol,
            "state": p.state,
            "service": p.service,
            "risk": p.risk,
        }
        for p in ports
    ]

    tech_payload = [
        {
            "name": t.name,
            "version": t.version,
            "category": t.category,
            "risk": t.risk,
        }
        for t in technologies
    ]

    summary = {
        "total_vulnerabilities": len(vulnerabilities),
        "by_severity": {},
    }
    for v in vulnerabilities:
        key = (v.severity or "unknown").strip() or "unknown"
        summary["by_severity"][key] = summary["by_severity"].get(key, 0) + 1

    return {
        "report_version": "1.0",
        "report_type": "pentest_scan",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan": {
            "scan_id": scan.scan_id,
            "domain": scan.domain,
            "status": scan.status,
            "started_at": _dt_iso(scan.started_at),
            "completed_at": _dt_iso(scan.completed_at),
            "error": scan.error,
            "result_file": scan.result_file,
            "scan_type": scan_meta.get("scan_type"),
            "engines": scan_meta.get("engines"),
            "target_url": scan_meta.get("target_url"),
        },
        "summary": summary,
        "vulnerabilities": vuln_payload,
        "ports": port_payload,
        "technologies": tech_payload,
    }


def load_pentest_report_context(
    db: "Session",
    scan_public_id: str,
) -> Optional[tuple]:
    """
    Retourne (scan, vulns, ports, technologies) ou None si scan introuvable.
    """
    from basedonnee.models import PentestScan, Vulnerability, Port, Technology

    scan = db.query(PentestScan).filter(PentestScan.scan_id == scan_public_id).first()
    if not scan:
        return None

    vulns = (
        db.query(Vulnerability)
        .filter(Vulnerability.scan_id == scan.id)
        .order_by(Vulnerability.id)
        .all()
    )
    ports = db.query(Port).filter(Port.scan_id == scan.id).order_by(Port.port).all()
    technologies = (
        db.query(Technology).filter(Technology.scan_id == scan.id).order_by(Technology.name).all()
    )
    return scan, vulns, ports, technologies
