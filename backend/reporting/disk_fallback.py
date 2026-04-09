"""
Export rapport quand la ligne `pentest_scans` est absente (ex. autre BDD)
mais que les fichiers méta / JSON orchestrateur existent encore sur disque.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from orchestrator.config import get_project_root, load_orchestrator_config


def _orchestrator_results_dir() -> Path:
    cfg = load_orchestrator_config()
    p = Path(cfg.output_dir)
    return p if p.is_absolute() else get_project_root() / p


def find_latest_orchestrator_json(scan_id: str) -> Optional[Path]:
    root = _orchestrator_results_dir()
    if not root.is_dir():
        return None
    matches = list(root.glob(f"orchestrator_{scan_id}_*.json"))
    if not matches:
        return None
    return max(matches, key=lambda x: x.stat().st_mtime)


def _load_json(path: Path) -> Optional[dict]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except OSError:
        return None


def meta_allows_user(meta: dict, user_id: int, is_admin: bool) -> bool:
    if is_admin:
        return True
    owner = meta.get("user_id")
    if owner is None:
        return True
    try:
        return int(owner) == int(user_id)
    except (TypeError, ValueError):
        return False


def findings_list_from_orchestrator_json(result: dict) -> tuple[List[Dict[str, Any]], Dict[str, int]]:
    """Extrait findings + comptage par sévérité depuis un rapport orchestrateur."""
    vulns: List[Dict[str, Any]] = []
    by_sev: Dict[str, int] = {}
    n = 0
    for eng in result.get("engines") or []:
        if not isinstance(eng, dict):
            continue
        for f in eng.get("findings") or []:
            if not isinstance(f, dict):
                continue
            n += 1
            sev = (str(f.get("severity") or "info")).strip().lower() or "info"
            by_sev[sev] = by_sev.get(sev, 0) + 1
            vulns.append(
                {
                    "id": n,
                    "name": str(f.get("title") or f.get("module_name") or "Finding"),
                    "severity": sev,
                    "description": (f.get("description") or "") or None,
                    "remediation": (str(f.get("remediation") or "").strip() or None),
                    "found_at": f.get("timestamp") or result.get("completed_at"),
                }
            )
    return vulns, by_sev


def build_report_from_disk(scan_id: str, scans_meta_dir: Path) -> Optional[Dict[str, Any]]:
    """
    Construit le même schéma que `build_pentest_report_dict` à partir du méta + résultat JSON.
    Retourne None seulement si le fichier méta est absent.
    """
    meta_path = scans_meta_dir / f"{scan_id}_meta.json"
    if not meta_path.is_file():
        return None

    meta = _load_json(meta_path) or {}

    result: Optional[dict] = None
    rf = meta.get("result_file")
    if rf:
        rp = Path(str(rf))
        if rp.is_file():
            result = _load_json(rp)
    if not result:
        alt = find_latest_orchestrator_json(scan_id)
        if alt and alt.is_file():
            result = _load_json(alt)

    target_url = str(meta.get("target_url") or (result or {}).get("target_url") or "—")

    vulns, by_sev = ([], {})
    if result:
        vulns, by_sev = findings_list_from_orchestrator_json(result)
        for v in vulns:
            if v.get("found_at") is None:
                v["found_at"] = meta.get("completed_at") or result.get("completed_at")

    total = len(vulns)
    summary = {"total_vulnerabilities": total, "by_severity": by_sev}

    return {
        "report_version": "1.0",
        "report_type": "pentest_scan",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan": {
            "scan_id": scan_id,
            "domain": target_url,
            "status": meta.get("status") or (result or {}).get("status") or "unknown",
            "started_at": meta.get("created_at") or (result or {}).get("started_at"),
            "completed_at": meta.get("completed_at") or (result or {}).get("completed_at"),
            "error": meta.get("error"),
            "result_file": str(meta.get("result_file") or "") or None,
            "scan_type": meta.get("scan_type"),
            "engines": meta.get("engines"),
            "target_url": target_url,
        },
        "summary": summary,
        "vulnerabilities": vulns,
        "ports": [],
        "technologies": [],
    }


def enrich_payload_from_orchestrator_if_empty(
    payload: Dict[str, Any],
    scan_id: str,
    result_file: Optional[str],
) -> Dict[str, Any]:
    """
    Quand `VULN_STORAGE_MODE=json`, les findings ne sont pas en SQL : la BDD renvoie 0 vuln.
    On recharge alors le JSON orchestrateur (result_file ou dernier fichier sur disque).
    """
    existing = payload.get("vulnerabilities") or []
    if len(existing) > 0:
        return payload

    result: Optional[dict] = None
    if result_file:
        rp = Path(str(result_file))
        if rp.is_file():
            result = _load_json(rp)
    if not result:
        alt = find_latest_orchestrator_json(scan_id)
        if alt and alt.is_file():
            result = _load_json(alt)
    if not result:
        return payload

    vulns, by_sev = findings_list_from_orchestrator_json(result)
    if not vulns:
        return payload

    out = dict(payload)
    out["vulnerabilities"] = vulns
    out["summary"] = {
        "total_vulnerabilities": len(vulns),
        "by_severity": by_sev,
    }
    scan_block = dict(out.get("scan") or {})
    if result.get("started_at"):
        scan_block["started_at"] = result.get("started_at")
    if result.get("completed_at"):
        scan_block["completed_at"] = result.get("completed_at")
    out["scan"] = scan_block
    return out
