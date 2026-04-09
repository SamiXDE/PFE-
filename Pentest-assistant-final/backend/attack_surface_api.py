"""
╔══════════════════════════════════════════════════════════════════╗
║     Attack Surface API Endpoints                                  ║
║     Endpoints pour la gestion de la surface d'attaque             ║
╚══════════════════════════════════════════════════════════════════╝
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any, Optional
from fastapi import FastAPI, HTTPException, BackgroundTasks, Depends
from sqlalchemy.orm import Session
from basedonnee.db import get_db
from basedonnee.models import AttackSurfaceScan
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from attack_surface_scanner import AttackSurfaceScanner, AttackSurfaceReport


# ─── Modèles Pydantic pour Attack Surface ─────────────────────────
class AttackSurfaceScanRequest(BaseModel):
    """Requête de scan de surface d'attaque."""
    domain: str
    scan_ports: Optional[bool] = True
    scan_tech: Optional[bool] = True


class AttackSurfaceStatusResponse(BaseModel):
    """Statut d'un scan de surface d'attaque."""
    scan_id: str
    status: str  # queued, running, completed, failed
    domain: str
    started_at: str
    completed_at: Optional[str] = None
    result_file: Optional[str] = None
    error: Optional[str] = None


class SubdomainItem(BaseModel):
    """Sous-domaine découvert."""
    subdomain: str
    ip: Optional[str]
    status: str
    http_status: Optional[int]
    title: Optional[str]
    technologies: List[str]
    open_ports: List[int]
    risk_level: str


class PortItem(BaseModel):
    """Port ouvert."""
    port: int
    protocol: str
    state: str
    service: str
    risk: str


class TechnologyItem(BaseModel):
    """Technologie détectée."""
    name: str
    version: Optional[str]
    category: str
    risk: str


class AttackSurfaceReportResponse(BaseModel):
    """Rapport de surface d'attaque."""
    scan_id: str
    domain: str
    status: str
    started_at: str
    completed_at: Optional[str]
    summary: Dict[str, Any]
    subdomains: List[SubdomainItem]
    ip_addresses: Dict[str, Any]
    open_ports: List[PortItem]
    technologies: List[TechnologyItem]


from fastapi import BackgroundTasks, HTTPException
# ─── Configuration ────────────────────────────────────────────────
BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
ATTACK_SURFACE_DIR = DATA_DIR / "attack_surface"
ATTACK_SURFACE_DIR.mkdir(parents=True, exist_ok=True)


def _read_json(path: Path, default: Any = None) -> Any:
    """Lit un fichier JSON."""
    try:
        if path.exists() and path.stat().st_size > 0:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception as e:
        print(f"[WARN] Lecture {path}: {e}")
    return default if default is not None else {}


def _write_json(path: Path, data):
    """Écrit un fichier JSON."""
    tmp = path.with_suffix(".tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        tmp.replace(path)
    except Exception as e:
        print(f"[ERROR] Écriture {path}: {e}")
        if tmp.exists():
            tmp.unlink()
        raise


def slugify_domain(domain: str) -> str:
    """Transforme un domaine en nom de fichier valide."""
    return domain.replace(".", "_").replace(":", "_")


def load_attack_surface_scans_from_disk() -> List[Dict]:
    """Charge les métadonnées des scans depuis les fichiers *_status.json (hors DB)."""
    results: List[Dict] = []
    if not ATTACK_SURFACE_DIR.exists():
        return results
    for status_file in ATTACK_SURFACE_DIR.rglob("*_status.json"):
        data = _read_json(status_file, {})
        sid = data.get("scan_id")
        if sid:
            results.append(data)
    results.sort(key=lambda x: x.get("started_at") or "", reverse=True)
    return results


def load_attack_surface_scans_db(db: Session) -> List[Dict]:
    """Charge tous les scans de surface d'attaque depuis la base."""
    scans = db.query(AttackSurfaceScan).order_by(AttackSurfaceScan.started_at.desc()).all()
    results = []
    for scan in scans:
        results.append({
            "scan_id": scan.scan_id,
            "domain": scan.domain,
            "status": scan.status,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "result_file": scan.result_file,
            "error": scan.error,
            # TODO: Ajouter summary, subdomains, ports, technologies si stockés dans la base
        })
    return results



# --- Fonctions métier exportées pour l'API ---
async def trigger_attack_surface_scan(request: AttackSurfaceScanRequest, background_tasks: BackgroundTasks):
    domain = request.domain.strip()
    if not domain:
        raise HTTPException(status_code=400, detail="Le domaine est requis")
    domain = domain.replace("http://", "").replace("https://", "").split("/")[0]
    scan_id = f"as_{uuid.uuid4().hex[:12]}"
    started_at = datetime.now().isoformat()
    domain_slug = slugify_domain(domain)
    domain_folder = ATTACK_SURFACE_DIR / domain_slug
    domain_folder.mkdir(parents=True, exist_ok=True)
    status_file = domain_folder / f"{scan_id}_status.json"
    initial_status = {
        "scan_id": scan_id,
        "status": "queued",
        "domain": domain,
        "started_at": started_at,
        "completed_at": None,
        "result_file": None,
        "error": None,
    }
    _write_json(status_file, initial_status)
    background_tasks.add_task(
        _run_attack_surface_scan,
        scan_id,
        domain,
        request.scan_ports,
        request.scan_tech,
        status_file,
        domain_folder
    )
    return {
        "scan_id": scan_id,
        "status": "queued",
        "domain": domain,
        "started_at": started_at,
        "message": "Scan de surface d'attaque démarré. Utilisez /api/attack-surface/{scan_id}/status pour suivre.",
    }

def _run_attack_surface_scan(
    scan_id: str,
    domain: str,
    scan_ports: bool,
    scan_tech: bool,
    status_file: Path,
    domain_folder: Path
):
    print(f"\n{'='*60}", flush=True)
    print(f"[ATTACK SURFACE SCAN] ID: {scan_id}", flush=True)
    print(f"[ATTACK SURFACE SCAN] Domain: {domain}", flush=True)
    print(f"{'='*60}", flush=True)
    status = _read_json(status_file, {})
    status["status"] = "running"
    _write_json(status_file, status)
    try:
        scanner = AttackSurfaceScanner(timeout=5, max_workers=50)
        report = scanner.scan(domain, scan_ports=scan_ports, scan_tech=scan_tech)
        result_file = f"attack_surface_{scan_id}.json"
        result_path = domain_folder / result_file
        _write_json(result_path, report.to_dict())
        completed_at = datetime.now().isoformat()
        status["status"] = "completed"
        status["completed_at"] = completed_at
        status["result_file"] = result_file
        print(f"[SUCCESS] Attack surface scan terminé: {result_file}", flush=True)
    except Exception as e:
        status["status"] = "failed"
        status["completed_at"] = datetime.now().isoformat()
        status["error"] = str(e)
        print(f"[FAILED] Attack surface scan échoué: {e}", flush=True)
    finally:
        _write_json(status_file, status)

def get_attack_surface_scan(scan_id: str):
    for scan in load_attack_surface_scans_from_disk():
        if scan.get("scan_id") == scan_id:
            return scan
    raise HTTPException(status_code=404, detail="Scan not found")

def get_attack_surface_status(scan_id: str):
    status_file = None
    if ATTACK_SURFACE_DIR.exists():
        for f in ATTACK_SURFACE_DIR.rglob(f"{scan_id}_status.json"):
            status_file = f
            break
    if not status_file:
        raise HTTPException(status_code=404, detail="Scan not found")
    data = _read_json(status_file, {})
    return AttackSurfaceStatusResponse(
        scan_id=data.get("scan_id", scan_id),
        status=data.get("status", "unknown"),
        domain=data.get("domain", ""),
        started_at=data.get("started_at", ""),
        completed_at=data.get("completed_at"),
        result_file=data.get("result_file"),
        error=data.get("error"),
    )

def get_attack_surface_by_domain(domain: str):
    domain = domain.replace("http://", "").replace("https://", "").split("/")[0]
    scans = load_attack_surface_scans_from_disk()
    for scan in scans:
        if scan.get("target_domain") == domain or scan.get("domain") == domain:
            return scan
    raise HTTPException(status_code=404, detail="Aucun scan trouvé pour ce domaine")

def delete_attack_surface_scan(scan_id: str):
    scans = load_attack_surface_scans_from_disk()
    for scan in scans:
        if scan.get("scan_id") == scan_id:
            domain = scan.get("target_domain") or scan.get("domain", "unknown")
            domain_slug = slugify_domain(domain)
            domain_folder = ATTACK_SURFACE_DIR / domain_slug
            result_file = scan.get("result_file")
            if result_file and (domain_folder / result_file).exists():
                (domain_folder / result_file).unlink()
            status_file = domain_folder / f"{scan_id}_status.json"
            if status_file.exists():
                status_file.unlink()
            return {"message": "Scan supprimé", "scan_id": scan_id}
    raise HTTPException(status_code=404, detail="Scan not found")
