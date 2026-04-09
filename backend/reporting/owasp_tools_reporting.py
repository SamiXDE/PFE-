from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


def _normalize_severity(value: Any) -> str:
    s = str(value or "info").strip().lower()
    mapping = {
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "low": "low",
        "info": "info",
    }
    return mapping.get(s, "info")


def _build_pdf_payload(
    *,
    run_id: str,
    tool_slug: str,
    target: str,
    generated_at: str,
    findings: List[Dict[str, Any]],
    findings_count: int,
) -> Dict[str, Any]:
    by_severity: Dict[str, int] = {}
    vuln_rows: List[Dict[str, Any]] = []
    for f in findings:
        sev = _normalize_severity(f.get("severity"))
        by_severity[sev] = by_severity.get(sev, 0) + 1
        vuln_rows.append(
            {
                "name": str(f.get("title") or "Finding"),
                "severity": sev,
                "description": str(f.get("evidence") or ""),
                "remediation": str(f.get("recommendation") or ""),
            }
        )

    return {
        "generated_at": generated_at,
        "scan": {
            "scan_id": run_id,
            "domain": target,
            "status": "completed",
            "scan_type": f"tool_run:{tool_slug}",
            "target_url": target,
            "started_at": generated_at,
            "completed_at": generated_at,
        },
        "summary": {
            "total_vulnerabilities": int(findings_count),
            "by_severity": by_severity,
        },
        "vulnerabilities": vuln_rows,
        "ports": [],
        "technologies": [],
    }


def build_tool_report_payload(
    *,
    run_id: str,
    tool_slug: str,
    target: str,
    payload: Dict[str, Any],
) -> Dict[str, Any]:
    findings = payload.get("findings") if isinstance(payload.get("findings"), list) else []
    findings_clean: List[Dict[str, Any]] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        findings_clean.append(
            {
                "severity": _normalize_severity(f.get("severity")),
                "title": str(f.get("title") or "Finding"),
                "evidence": str(f.get("evidence") or ""),
                "recommendation": str(f.get("recommendation") or ""),
                "cwe": str(f.get("cwe") or ""),
            }
        )

    generated_at = datetime.now(timezone.utc).isoformat()
    findings_count = int(payload.get("findings_count") or len(findings_clean))
    return {
        "report_version": "1.0",
        "report_type": "owasp_tool_run",
        "generated_at": generated_at,
        "run": {
            "run_id": run_id,
            "tool_slug": tool_slug,
            "target": target,
            "status": "completed",
        },
        "summary": {
            "total_findings": findings_count,
        },
        "findings": findings_clean,
        "pdf_payload": _build_pdf_payload(
            run_id=run_id,
            tool_slug=tool_slug,
            target=target,
            generated_at=generated_at,
            findings=findings_clean,
            findings_count=findings_count,
        ),
    }


def generate_tool_run_reports(
    *,
    output_root: Path,
    run_id: str,
    tool_slug: str,
    target: str,
    payload: Dict[str, Any],
) -> Dict[str, Optional[str]]:
    """
    Génère les rapports standardisés pour un run OWASP tool.
    - JSON toujours généré
    - PDF généré si reportlab dispo
    """
    output_root.mkdir(parents=True, exist_ok=True)
    report_payload = build_tool_report_payload(
        run_id=run_id,
        tool_slug=tool_slug,
        target=target,
        payload=payload,
    )

    json_path = output_root / f"{run_id}_report.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report_payload, f, ensure_ascii=False, indent=2)

    pdf_path: Optional[Path] = None
    try:
        from .pdf_export import render_pentest_report_pdf

        pdf_bytes = render_pentest_report_pdf(report_payload["pdf_payload"])
        pdf_path = output_root / f"{run_id}_report.pdf"
        with open(pdf_path, "wb") as f:
            f.write(pdf_bytes)
    except Exception:
        pdf_path = None

    return {
        "json_path": str(json_path),
        "pdf_path": str(pdf_path) if pdf_path else None,
    }
