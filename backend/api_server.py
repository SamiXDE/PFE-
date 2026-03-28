#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║     API Backend pour Frontend Cyber Pentest Hub                   ║
║     Expose les données de scans via une API REST                   ║
║     Stockage : File System (JSON)                                  ║
╚══════════════════════════════════════════════════════════════════╝
"""


import json
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any, Optional
from fastapi import FastAPI, HTTPException, Query, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import uvicorn

# ─── Configuration ────────────────────────────────────────────────
BASE_DIR = Path(__file__).parent
RESULTS_DIR = BASE_DIR / "orchestrator_results"
DATA_DIR    = BASE_DIR / "data"
ATTACK_SURFACE_DIR = DATA_DIR / "attack_surface"
ATTACK_SURFACE_DIR.mkdir(parents=True, exist_ok=True)
PORT = int(os.getenv("API_PORT", 8000))

# Sous-dossiers organisés
TARGETS_DIR = DATA_DIR / "targets"
ALERTS_DIR  = DATA_DIR / "alerts"
REPORTS_JSON_DIR  = DATA_DIR / "reports" / "json"
REPORTS_HTML_DIR  = DATA_DIR / "reports" / "html"
SCANS_DIR   = DATA_DIR / "scans"
LOGS_DIR    = DATA_DIR / "logs"

# Création automatique de tous les dossiers
for _d in [RESULTS_DIR, TARGETS_DIR, ALERTS_DIR, REPORTS_JSON_DIR, REPORTS_HTML_DIR, SCANS_DIR, LOGS_DIR]:
    _d.mkdir(parents=True, exist_ok=True)

TARGETS_FILE = TARGETS_DIR / "targets.json"
ALERTS_FILE  = ALERTS_DIR  / "alerts.json"


# ─── Initialisation FastAPI ────────────────────────────────────────
app = FastAPI(
    title="Cyber Pentest Hub API",
    description="API pour les résultats de scans de sécurité",
    version="2.0.0"
)

# ─── Enregistrement des routes Attack Surface ─────────────────────

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://localhost:5173",
        "http://localhost:8080",
        "http://localhost:8081",
        "http://localhost:8082",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:8080",
        "http://127.0.0.1:8081",
        "http://127.0.0.1:8082",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["*"],
)

# ─── Modèles Pydantic ──────────────────────────────────────────────
class Vulnerability(BaseModel):
    id: str
    name: str
    severity: str
    description: str
    recommendation: str
    target: str
    category: str
    cwe: str
    foundDate: str
    scan_id: Optional[str] = None

class ScanEngine(BaseModel):
    engine_name: str
    owasp_category: str
    status: str
    total_findings: int
    findings: List[Dict[str, Any]]

class Scan(BaseModel):
    id: str
    target_url: str
    status: str
    started_at: str
    completed_at: Optional[str] = None
    risk_score: float
    total_findings: int
    scan_type: Optional[str] = "full"
    engines_requested: Optional[str] = None
    engines: List[Dict[str, Any]]
    duration_ms: Optional[int] = None

class Target(BaseModel):
    id: str
    url: str
    status: str
    lastScan: Optional[str] = None
    vulnerabilities: int
    addedDate: str

class TargetCreate(BaseModel):
    url: str

class DashboardStats(BaseModel):
    total_scans: int
    total_vulnerabilities: int
    active_targets: int
    security_score: float
    recent_scans: List[Scan]
    latest_vulnerabilities: List[Vulnerability]

class Alert(BaseModel):
    id: str
    type: str          # "critical" | "warning" | "info" | "success"
    title: str
    message: str
    timestamp: str
    read: bool
    source: str

class ScanRequest(BaseModel):
    target_url: str
    scan_type: Optional[str] = "full"    # quick | full | custom
    engines: Optional[str] = None        # ex: "A01,A02,A05"

class ScanStatusResponse(BaseModel):
    scan_id: str
    status: str    # queued | running | completed | failed
    target_url: str
    started_at: str
    completed_at: Optional[str] = None
    total_findings: Optional[int] = None
    result_file: Optional[str] = None

# ─── Modèles Pydantic pour Attack Surface ─────────────────────────
class AttackSurfaceScanRequest(BaseModel):
    domain: str
    scan_ports: Optional[bool] = True
    scan_tech: Optional[bool] = True

class AttackSurfaceStatusResponse(BaseModel):
    scan_id: str
    status: str  # queued, running, completed, failed
    domain: str
    started_at: str
    completed_at: Optional[str] = None
    result_file: Optional[str] = None
    error: Optional[str] = None

class SubdomainItem(BaseModel):
    subdomain: str
    ip: Optional[str]
    status: str
    http_status: Optional[int]
    title: Optional[str]
    technologies: List[str]
    open_ports: List[int]
    risk_level: str

class PortItem(BaseModel):
    port: int
    protocol: str
    state: str
    service: str
    risk: str

class TechnologyItem(BaseModel):
    name: str
    version: Optional[str]
    category: str
    risk: str

class AttackSurfaceReportResponse(BaseModel):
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

# ─── Utilitaires : lecture/écriture JSON  ─────────────────────────
def _read_json(path: Path, default: Any = None) -> Any:
    """Lit un fichier JSON, retourne default si absent ou corrompu."""
    try:
        if path.exists() and path.stat().st_size > 0:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception as e:
        print(f"[WARN] Lecture {path}: {e}")
    return default if default is not None else []

def _write_json(path: Path, data):
    """Écrit des données en JSON de manière sécurisée (fichier temp puis rename)."""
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

def slugify_url(url: str) -> str:
    """Transforme une URL en nom de dossier valide."""
    # Supprimer le protocole
    s = re.sub(r'^https?://', '', url)
    # Remplacer les caractères spéciaux par des underscores
    s = re.sub(r'[^a-zA-Z0-9.-]', '_', s)
    # Limiter la longueur et supprimer les underscores consécutifs
    s = re.sub(r'_+', '_', s).strip('_')
    return s if s else "unknown_target"

def slugify_domain(domain: str) -> str:
    return domain.replace(".", "_").replace(":", "_")

# ─── Utilitaires : Scans ──────────────────────────────────────────
def load_scan_results() -> List[Dict]:
    """Charge tous les résultats de scans (JSON) et les statuts actifs (status.json)."""
    results_map = {}

    # 1. Charger tous les résultats complétés (orchestrator_*.json)
    # On cherche dans RESULTS_DIR (legacy) ET dans SCANS_DIR (nouveau récursif)
    search_dirs = [RESULTS_DIR, SCANS_DIR]
    
    for base_dir in search_dirs:
        if not base_dir.exists(): continue
        # rglob pour chercher dans tous les sous-dossiers par cible
        for file_path in base_dir.rglob("orchestrator_*.json"):
            if "_status" in file_path.name: continue
            try:
                data = _read_json(file_path, {})
                if isinstance(data, dict):
                    sid = data.get("scan_id")
                    if sid:
                        results_map[sid] = data
                    else:
                        # Legacy scan sans ID: générer un ID basé sur le nom
                        dummy_id = f"legacy_{file_path.stem}"
                        data["scan_id"] = dummy_id
                        results_map[dummy_id] = data
            except Exception as e:
                print(f"[WARN] Lecture {file_path}: {e}")

    print(f"[DEBUG] {len(results_map)} scans chargés depuis les fichiers JSON.", flush=True)

    # 2. Charger les statuts (running, failed, queued)
    # Les statuts écrasent ou complètent les résultats s'ils sont plus récents
    for sdir in search_dirs:
        if sdir.exists():
            for sfile in sdir.rglob("*_status.json"):
                try:
                    sdata = _read_json(sfile, {})
                    if isinstance(sdata, dict):
                        sid = sdata.get("scan_id")
                        if sid:
                            # Si le scan est 'completed' et qu'on a déjà le résultat riche, on garde le résultat
                            if sdata.get("status") == "completed" and sid in results_map:
                                # On fusionne juste au cas où
                                old = results_map[sid]
                                if isinstance(old, dict):
                                    old.update({k: v for k, v in sdata.items() if v and k not in old})
                            else:
                                results_map[sid] = sdata
                except Exception as e:
                    print(f"[WARN] Lecture statut {sfile}: {e}")

    all_results = list(results_map.values())
    all_results.sort(key=lambda x: x.get("started_at", ""), reverse=True)
    print(f"[DEBUG] Total scans après fusion statuts: {len(all_results)}", flush=True)
    return all_results

def _build_scan(data: Dict) -> Scan:
    return Scan(
        id=data.get("scan_id", ""),
        target_url=data.get("target_url", ""),
        status=data.get("status", "unknown"),
        started_at=data.get("started_at", ""),
        completed_at=data.get("completed_at"),
        risk_score=data.get("risk_score", 0.0),
        total_findings=data.get("summary", {}).get("total_findings", 0),
        scan_type=data.get("scan_type", "full"),
        engines_requested=data.get("engines_requested"),
        engines=data.get("engines", []),
        duration_ms=data.get("duration_ms"),
    )

# Mapping pour normaliser la sévérité (minuscules de l'orchestrateur → casse du frontend)
_SEV_MAP = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}

def extract_vulnerabilities(scan_results: List[Dict]) -> List[Vulnerability]:
    """Extrait les vulnérabilités de tous les résultats de scans."""
    vulnerabilities = []
    idx = 0
    for scan in scan_results:
        scan_id   = scan.get("scan_id") or scan.get("id") or "unknown_scan"
        target_url = scan.get("target_url", "unknown_target")
        started_at = scan.get("started_at", "")
        print(f"[DEBUG] Extraction: scan_id={scan_id}, target={target_url}, engines={len(scan.get('engines', []))}", flush=True)
        local_v_count = 0
        for engine in scan.get("engines", []):
            owasp_cat = engine.get("owasp_category", engine.get("engine_name", "Unknown"))
            for finding in engine.get("findings", []):
                raw_sev = (finding.get("severity") or "info").lower()
                severity = _SEV_MAP.get(raw_sev, raw_sev.capitalize())
                remediation = finding.get("remediation") or finding.get("recommendation") or ""
                
                vulnerabilities.append(
                    Vulnerability(
                        id=f"{scan_id}_{engine.get('engine_name','e')}_{idx}",
                        name=finding.get("title") or "Unknown Vulnerability",
                        severity=severity,
                        description=finding.get("description") or "",
                        recommendation=remediation,
                        target=finding.get("endpoint") or target_url,
                        category=owasp_cat,
                        cwe=finding.get("cwe_id") or "CWE-Unknown",
                        foundDate=started_at[:10] if (started_at and len(started_at) >= 10) else datetime.now().strftime("%Y-%m-%d"),
                        scan_id=scan_id,
                    )
                )
                idx += 1
                local_v_count += 1
        print(f"[DEBUG] Fin extraction {scan_id}: {local_v_count} vulns.", flush=True)
    print(f"[DEBUG] Total vulns extracted: {len(vulnerabilities)}", flush=True)
    return vulnerabilities

# ─── Utilitaires : Targets ────────────────────────────────────────
def load_targets() -> List[Dict]:
    return _read_json(TARGETS_FILE, [])

def save_targets(targets: List[Dict]):
    _write_json(TARGETS_FILE, targets)

# ─── Utilitaires : Alerts ─────────────────────────────────────────
def load_alerts() -> List[Dict]:
    return _read_json(ALERTS_FILE, [])

def save_alerts(alerts: List[Dict]):
    _write_json(ALERTS_FILE, alerts)

def _push_alert(alert_type: str, title: str, message: str, source: str = "System"):
    """Ajoute une alerte dans alerts.json (appelé par les actions du backend)."""
    alerts = load_alerts()
    new_alert = {
        "id": f"a_{uuid.uuid4().hex[:8]}",
        "type": alert_type,
        "title": title,
        "message": message,
        "timestamp": datetime.now().isoformat(),
        "read": False,
        "source": source,
    }
    alerts.insert(0, new_alert)
    save_alerts(alerts[:200])   # garder max 200 alertes

# ─── Endpoints : Racine ───────────────────────────────────────────
@app.get("/")
async def root():
    return {"message": "Cyber Pentest Hub API", "version": "2.0.0", "status": "ok"}

# ─── Endpoints : Dashboard ────────────────────────────────────────
@app.get("/api/dashboard", response_model=DashboardStats)
async def get_dashboard_stats():
    """Retourne les statistiques pour le tableau de bord."""
    scan_results = load_scan_results()
    vulnerabilities = extract_vulnerabilities(scan_results)
    targets = load_targets()

    total_scans = len(scan_results)
    total_vulnerabilities = len(vulnerabilities)
    active_targets = len([t for t in targets if t.get("status") == "Active"])

    critical_vulns = len([v for v in vulnerabilities if v.severity.lower() == "critical"])
    high_vulns     = len([v for v in vulnerabilities if v.severity.lower() == "high"])
    security_score = max(0.0, 100.0 - (critical_vulns * 5) - (high_vulns * 2))

    recent_scans = [_build_scan(s) for s in scan_results[:5]]
    latest_vulnerabilities = vulnerabilities[:5]

    return DashboardStats(
        total_scans=total_scans,
        total_vulnerabilities=total_vulnerabilities,
        active_targets=active_targets,
        security_score=security_score,
        recent_scans=recent_scans,
        latest_vulnerabilities=latest_vulnerabilities,
    )

# ─── Endpoints : Scans ────────────────────────────────────────────
@app.get("/api/scans", response_model=List[Scan])
async def get_scans():
    """Retourne tous les scans (depuis orchestrator_results/)."""
    return [_build_scan(s) for s in load_scan_results()]

@app.get("/api/scans/{scan_id}", response_model=Scan)
async def get_scan(scan_id: str):
    """Retourne un scan spécifique par son ID."""
    for s in load_scan_results():
        if s.get("scan_id") == scan_id:
            return _build_scan(s)
    raise HTTPException(status_code=404, detail="Scan not found")

@app.post("/api/scan")
async def trigger_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """
    Lance un vrai scan de sécurité via run_all.py.
    """
    print(f"\n[RECEIVE] Requête de scan reçue pour: {request.target_url}", flush=True)
    target_url = request.target_url.strip()
    if not target_url:
        raise HTTPException(status_code=400, detail="target_url est requis")

    scan_id = f"scan_{uuid.uuid4().hex[:12]}"
    started_at = datetime.now().isoformat()

    # Créer un dossier spécifique à la cible
    target_slug = slugify_url(target_url)
    target_folder = SCANS_DIR / target_slug
    target_folder.mkdir(parents=True, exist_ok=True)

    # Enregistrer l'état initial dans le dossier de la cible
    status_file = target_folder / f"{scan_id}_status.json"
    initial_status = {
        "scan_id": scan_id,
        "status": "queued",
        "target_url": target_url,
        "target_folder": str(target_folder),
        "scan_type": request.scan_type,
        "started_at": started_at,
        "completed_at": None,
        "pid": None,
        "result_file": None,
        "error": None,
    }
    _write_json(status_file, initial_status)

    # Créer une alerte de démarrage
    _push_alert(
        "info",
        "Scan démarré",
        f"Scan {request.scan_type} lancé sur {target_url}.",
        f"Scan {scan_id[:12]}"
    )

    # Lancer le scan en arrière-plan
    print(f"[TRIGGER] Lancement du scan {request.scan_type} pour {target_url}", flush=True)
    background_tasks.add_task(_run_scan_background, scan_id, target_url, request.scan_type, request.engines, status_file)

    return {
        "scan_id": scan_id,
        "status": "queued",
        "target_url": target_url,
        "started_at": started_at,
        "message": "Scan enregistré et lancé en arrière-plan. Utilisez /api/scan/{scan_id}/status pour suivre l'avancement.",
    }

def _run_scan_background(scan_id: str, target_url: str, scan_type: str, engines: Optional[str], status_file: Path):
    """Exécute run_all.py en sous-processus. Appelé en background."""
    print(f"\n{'='*60}", flush=True)
    print(f"[SCAN START] ID: {scan_id}", flush=True)
    print(f"[SCAN START] Target: {target_url}", flush=True)
    print(f"[SCAN START] Type: {scan_type}", flush=True)
    print(f"{'='*60}", flush=True)

    status = _read_json(status_file, {})
    status["status"] = "running"
    _write_json(status_file, status)

    try:
        run_all_path = BASE_DIR / "run_all.py"
        if not run_all_path.exists():
            print(f"[ERROR] run_all.py introuvable à {run_all_path}", flush=True)
            raise FileNotFoundError(f"run_all.py introuvable : {run_all_path}")

        # Dossier de sortie spécifique à la cible
        target_slug = slugify_url(target_url)
        target_folder = SCANS_DIR / target_slug
        target_folder.mkdir(parents=True, exist_ok=True)

        # Passage explicite du dossier de sortie pour garantir que le JSON est isolé par cible
        cmd = [
            sys.executable, str(run_all_path), "scan",
            "--target", target_url,
            "--output", str(target_folder),
            "--no-banner",
        ]

        # ── OWASP ID → engine name translation (safety net) ───────────
        OWASP_TO_ENGINE = {
            "A01": "broken_access",
            "A02": "misconfiguration",
            "A05": "sql_injection",
            "A08": "integrity",
            "A09": "logging",
        }
        VALID_ENGINES = {"broken_access", "integrity", "logging", "misconfiguration", "sql_injection"}

        if engines:
            # Translate OWASP codes (e.g. "A01") or pass-through engine names
            raw_tokens = [e.strip() for e in engines.split(",") if e.strip()]
            translated = [OWASP_TO_ENGINE.get(t, t) for t in raw_tokens]
            valid = list(dict.fromkeys(e for e in translated if e in VALID_ENGINES))  # dedup, keep order
            if valid:
                print(f"[INFO] Custom Scan → moteurs sélectionnés: {valid}", flush=True)
                for e in valid:
                    cmd += ["--engines", e]
            else:
                print(f"[WARN] Aucun moteur valide dans '{engines}' → full scan", flush=True)
                cmd.append("--all")
        elif scan_type == "quick":
            # Quick Scan : 2 moteurs rapides seulement
            print(f"[INFO] Quick Scan → moteurs: misconfiguration + logging", flush=True)
            cmd += ["--engines", "misconfiguration", "--engines", "logging"]
        else:
            # Full Scan ou tout autre type : tous les moteurs
            cmd.append("--all")

        print(f"[EXEC] {' '.join(cmd)}", flush=True)
        print("-" * 60, flush=True)

        result = subprocess.run(
            cmd,
            cwd=str(BASE_DIR),
            capture_output=False,  # Affichage direct dans le terminal
            timeout=7200,          # 2h max pour un full scan
        )

        print("-" * 60, flush=True)
        print(f"[SCAN DONE] Code retour: {result.returncode}", flush=True)

        completed_at = datetime.now().isoformat()

        # Chercher le fichier de résultat le plus récent dans le dossier de la cible
        result_files = sorted(
            [f for f in target_folder.glob("orchestrator_*.json") if "_status" not in f.name],
            key=lambda p: p.stat().st_mtime, reverse=True
        )
        result_file = result_files[0].name if result_files else None
        print(f"[RESULT] Fichier trouvé dans {target_folder}: {result_file}", flush=True)

        # Code 0 = succès sans critiques, code 1 = findings critiques (normal)
        scan_succeeded = result.returncode in (0, 1)

        if scan_succeeded and result_file:
            # Injecter TOUTES les métadonnées pour que le JSON soit autosuffisant
            try:
                res_path = target_folder / result_file
                res_data = _read_json(res_path, {})
                res_data["scan_id"] = scan_id
                res_data["target_url"] = target_url
                res_data["started_at"] = status.get("started_at")
                res_data["completed_at"] = completed_at
                res_data["status"] = "completed"
                res_data["scan_type"] = scan_type
                res_data["engines_requested"] = engines or "all"
                _write_json(res_path, res_data)
            except Exception as ex:
                print(f"[WARN] Injection métadonnées échouée dans {result_file}: {ex}")

            status["status"] = "completed"
            status["completed_at"] = completed_at
            status["result_file"] = result_file
            print(f"[SUCCESS] Scan terminé avec {result_file}", flush=True)
            _push_alert("success", "Scan terminé",
                        f"Scan sur {target_url} terminé — rapport disponible.",
                        f"Scan {scan_id[:12]}")
        elif scan_succeeded and not result_file:
            # Scan OK mais pas de fichier → marquer quand même comme complété
            status["status"] = "completed"
            status["completed_at"] = completed_at
            status["result_file"] = None
            print(f"[WARNING] Scan terminé mais aucun json généré (aucune vuln trouvée?)", flush=True)
            _push_alert("info", "Scan terminé",
                        f"Scan sur {target_url} terminé (aucune vulnérabilité détectée).",
                        f"Scan {scan_id[:12]}")
        else:
            status["status"] = "failed"
            status["completed_at"] = completed_at
            status["error"] = f"Échec (code {result.returncode})"
            print(f"[FAILED] Le scan a échoué (code {result.returncode}).", flush=True)
            _push_alert("warning", "Scan échoué",
                        f"Le scan sur {target_url} a échoué (code {result.returncode}).",
                        f"Scan {scan_id[:12]}")



    except subprocess.TimeoutExpired:
        status["status"] = "failed"
        status["completed_at"] = datetime.now().isoformat()
        status["error"] = "Timeout dépassé (5 minutes)"
        _push_alert("warning", "Scan expiré", f"Le scan sur {target_url} a dépassé le délai.", f"Scan {scan_id[:12]}")

    except Exception as e:
        status["status"] = "failed"
        status["completed_at"] = datetime.now().isoformat()
        status["error"] = str(e)
        _push_alert("critical", "Erreur de scan", f"Erreur inattendue lors du scan : {e}", "System")

    finally:
        _write_json(status_file, status)

@app.get("/api/scan/{scan_id}/status", response_model=ScanStatusResponse)
async def get_scan_status(scan_id: str):
    """Retourne le statut en temps réel d'un scan en cours."""
    # Chercher le fichier _status.json récursivement dans SCANS_DIR et RESULTS_DIR
    status_file = None
    search_dirs = [SCANS_DIR, RESULTS_DIR]
    
    for sdir in search_dirs:
        if sdir.exists():
            for f in sdir.rglob(f"{scan_id}_status.json"):
                status_file = f
                break
        if status_file: break

    if not status_file:
        raise HTTPException(status_code=404, detail="Scan introuvable")

    # On est sûr que status_file n'est pas None ici
    data = _read_json(status_file, {})
    total_findings = None

    if isinstance(data, dict) and data.get("result_file"):
        # Le fichier de résultat doit être à côté du fichier de statut
        # status_file.parent est sûr car status_file est un Path
        result_path = status_file.parent / str(data["result_file"])
        if result_path.exists():
            result_data = _read_json(result_path, {})
            if isinstance(result_data, dict):
                total_findings = result_data.get("summary", {}).get("total_findings", 0)

    return ScanStatusResponse(
        scan_id=data.get("scan_id", scan_id),
        status=data.get("status", "unknown"),
        target_url=data.get("target_url", ""),
        started_at=data.get("started_at", ""),
        completed_at=data.get("completed_at"),
        total_findings=total_findings,
        result_file=data.get("result_file"),
    )

# ─── Endpoints : Vulnerabilities ──────────────────────────────────
@app.get("/api/vulnerabilities", response_model=List[Vulnerability])
async def get_vulnerabilities():
    """Retourne toutes les vulnérabilités issues des scans."""
    return extract_vulnerabilities(load_scan_results())

# ─── Endpoints : Targets ──────────────────────────────────────────
@app.get("/api/targets", response_model=List[Target])
async def get_targets():
    """Retourne toutes les cibles enregistrées."""
    raw = load_targets()
    return [Target(**t) for t in raw]

@app.post("/api/targets", response_model=Target, status_code=201)
async def create_target(body: TargetCreate):
    """Ajoute une nouvelle cible et la persiste dans targets.json."""
    url = body.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="L'URL est requise")
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"

    targets = load_targets()

    # Vérifier les doublons
    if any(t.get("url") == url for t in targets):
        raise HTTPException(status_code=409, detail=f"La cible '{url}' existe déjà")

    new_target = {
        "id": f"t_{uuid.uuid4().hex[:10]}",
        "url": url,
        "status": "Active",
        "lastScan": None,
        "vulnerabilities": 0,
        "addedDate": datetime.now().strftime("%Y-%m-%d"),
    }
    targets.insert(0, new_target)
    save_targets(targets)

    return Target(**new_target)

@app.delete("/api/targets/{target_id}", status_code=204)
async def delete_target(target_id: str):
    """Supprime une cible par son ID."""
    targets = load_targets()
    new_targets = [t for t in targets if t.get("id") != target_id]
    if len(new_targets) == len(targets):
        raise HTTPException(status_code=404, detail="Cible introuvable")
    save_targets(new_targets)
    return None

# ─── Endpoints : Alerts ───────────────────────────────────────────
@app.get("/api/alerts", response_model=List[Alert])
async def get_alerts():
    """Retourne toutes les alertes."""
    raw = load_alerts()
    return [Alert(**a) for a in raw]

@app.post("/api/alerts/{alert_id}/read", response_model=Alert)
async def mark_alert_read(alert_id: str):
    """Marque une alerte comme lue."""
    alerts = load_alerts()
    for a in alerts:
        if a.get("id") == alert_id:
            a["read"] = True
            save_alerts(alerts)
            return Alert(**a)
    raise HTTPException(status_code=404, detail="Alerte introuvable")

@app.delete("/api/alerts/{alert_id}", status_code=204)
async def delete_alert(alert_id: str):
    """Supprime une alerte."""
    alerts = load_alerts()
    new_alerts = [a for a in alerts if a.get("id") != alert_id]
    if len(new_alerts) == len(alerts):
        raise HTTPException(status_code=404, detail="Alerte introuvable")
    save_alerts(new_alerts)
    return None

@app.post("/api/alerts/read-all", status_code=200)
async def mark_all_alerts_read():
    """Marque toutes les alertes comme lues."""
    alerts = load_alerts()
    for a in alerts:
        a["read"] = True
    save_alerts(alerts)
    return {"message": "Toutes les alertes marquées comme lues"}

# ─── Attack Surface Endpoints ─────────────────────────────────────

from attack_surface_api import (
    AttackSurfaceScanRequest,
    AttackSurfaceStatusResponse,
    SubdomainItem,
    PortItem,
    TechnologyItem,
    AttackSurfaceReportResponse,
    load_attack_surface_scans,
    trigger_attack_surface_scan,
    get_attack_surface_scan,
    get_attack_surface_status,
    get_attack_surface_by_domain,
    delete_attack_surface_scan
)

@app.post("/api/attack-surface/scan")
async def api_trigger_attack_surface_scan(request: AttackSurfaceScanRequest, background_tasks: BackgroundTasks):
    return await trigger_attack_surface_scan(request, background_tasks)



@app.get("/api/attack-surface")
async def api_get_attack_surface_scans():
    return load_attack_surface_scans()

@app.get("/api/attack-surface/{scan_id}")
async def api_get_attack_surface_scan(scan_id: str):
    return get_attack_surface_scan(scan_id)

@app.get("/api/attack-surface/{scan_id}/status", response_model=AttackSurfaceStatusResponse)
async def api_get_attack_surface_status(scan_id: str):
    return get_attack_surface_status(scan_id)

@app.get("/api/attack-surface/domain/{domain}")
async def api_get_attack_surface_by_domain(domain: str):
    return get_attack_surface_by_domain(domain)

@app.delete("/api/attack-surface/{scan_id}")
async def api_delete_attack_surface_scan(scan_id: str):
    return delete_attack_surface_scan(scan_id)



# ─── Démarrage ────────────────────────────────────────────────────
if __name__ == "__main__":
    print(f"🚀 Démarrage API Cyber Pentest Hub — port {PORT}")
    print(f"📁 Résultats : {RESULTS_DIR}")
    print(f"💾 Données   : {DATA_DIR}")
    print(f"🌐 URL       : http://localhost:{PORT}")
    # Désactivation du reload automatique car il se déclenche quand le scanner écrit des fichiers,
    # ce qui tue le scan en cours de route.
    uvicorn.run("api_server:app", host="0.0.0.0", port=PORT, reload=False)
