"""
Job d’exécution du scan orchestrateur (arrière-plan API) : lance les moteurs,
sauvegarde le JSON et met à jour `pentest_scans` + `vulnerabilities`.
"""

from __future__ import annotations

import traceback
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy.orm import Session

from . import ScanOrchestrator, load_orchestrator_config
from .adapters import ADAPTER_REGISTRY
from .models import ScanStatus
from .utils import save_json_report
from notifications import send_long_scan_alert_email

SCANS_META_DIR = Path(__file__).resolve().parents[1] / "data" / "scans"


def _scan_meta_path(scan_id: str) -> Path:
    return SCANS_META_DIR / f"{scan_id}_meta.json"


def _update_scan_meta(scan_id: str, payload: dict) -> None:
    SCANS_META_DIR.mkdir(parents=True, exist_ok=True)
    path = _scan_meta_path(scan_id)
    existing = {}
    if path.exists():
        try:
            import json
            with open(path, "r", encoding="utf-8") as f:
                existing = json.load(f) or {}
        except Exception:
            existing = {}
    merged = {**existing, **payload}
    import json
    with open(path, "w", encoding="utf-8") as f:
        json.dump(merged, f, ensure_ascii=False, indent=2)


def resolve_engine_names(scan_type: str, engines_csv: Optional[str]) -> list[str]:
    """Liste les moteurs à exécuter selon le type de scan UI."""
    all_registered = list(ADAPTER_REGISTRY.keys())
    if scan_type == "custom" and engines_csv:
        raw = [x.strip() for x in engines_csv.split(",") if x.strip()]
        return [e for e in raw if e in ADAPTER_REGISTRY]
    if scan_type == "quick":
        # Quick scan: moteurs légers uniquement (évite SQLi agressif)
        quick = ["broken_access", "misconfiguration", "logging"]
        return [e for e in quick if e in ADAPTER_REGISTRY]
    return all_registered


def resolve_modules_per_engine(scan_type: str) -> Optional[dict[str, list[str]]]:
    """
    Modules ciblés par type de scan.
    - quick: petit sous-ensemble rapide
    - custom/full: None (comportement actuel inchangé)
    """
    if scan_type != "quick":
        return None

    quick_modules: dict[str, list[str]] = {
        "broken_access": ["idor", "cors", "csrf", "jwt"],
        "misconfiguration": [
            "headers_security_check",
            "cookie_flags_aggressive",
            "http_methods_aggressive",
            "verbose_error_detection",
        ],
        "logging": ["log_inject", "sensitive", "log_exposure"],
    }
    return {
        engine: modules
        for engine, modules in quick_modules.items()
        if engine in ADAPTER_REGISTRY
    }


def run_pentest_scan_job(
    scan_id: str,
    target_url: str,
    scan_type: str = "full",
    engines_csv: Optional[str] = None,
    user_id: Optional[int] = None,
    user_email: Optional[str] = None,
    username: Optional[str] = None,
) -> None:
    """
    Exécuté dans un thread / BackgroundTasks FastAPI (session DB séparée).
    """
    from basedonnee.db import SessionLocal
    from basedonnee.models import PentestScan
    from basedonnee.save_results import save_scan_and_vulnerabilities_to_db

    session: Session = SessionLocal()
    try:
        row = session.query(PentestScan).filter(PentestScan.scan_id == scan_id).first()
        if not row:
            return
        row.status = "running"
        session.commit()
        _update_scan_meta(scan_id, {"progress": 5, "current_engine": None, "status": "running"})

        engine_list = resolve_engine_names(scan_type or "full", engines_csv)
        if not engine_list:
            row.status = "failed"
            row.error = "Aucun moteur valide (vérifiez orchestrateur / adaptateurs)."
            row.completed_at = datetime.now(timezone.utc)
            session.commit()
            _update_scan_meta(scan_id, {"progress": 100, "status": "failed"})
            return

        cfg = load_orchestrator_config()
        cfg.engines_enabled = engine_list
        cfg.target_url = target_url

        orch = ScanOrchestrator(cfg)
        modules_per_engine = resolve_modules_per_engine((scan_type or "full").lower())

        report = orch.run_engines(
            engine_list,
            target_url,
            modules_per_engine=modules_per_engine,
            progress_callback=lambda p, eng: _update_scan_meta(
                scan_id, {"progress": p, "current_engine": eng, "status": "running"}
            ),
        )
        report.scan_id = scan_id

        try:
            out_path = save_json_report(report, cfg.output_dir)
            row.result_file = str(out_path)
            _update_scan_meta(scan_id, {"result_file": str(out_path)})
        except Exception as e:
            row.error = (row.error or "") + f"; json: {e}"

        failed = any(getattr(er, "status", None) == ScanStatus.FAILED for er in report.engine_results)
        row.status = "failed" if failed else "completed"
        if failed:
            failed_details = []
            for er in report.engine_results:
                if getattr(er, "status", None) == ScanStatus.FAILED:
                    errs = getattr(er, "errors", None) or []
                    if errs:
                        failed_details.append(f"{er.engine_name}: {', '.join(errs[:2])}")
                    else:
                        failed_details.append(f"{er.engine_name}: échec moteur")
            row.error = " | ".join(failed_details)[:4000] if failed_details else (row.error or "Scan partiellement échoué")
        row.completed_at = datetime.now(timezone.utc)
        session.commit()
        _update_scan_meta(
            scan_id,
            {"progress": 100, "current_engine": None, "status": row.status, "completed_at": row.completed_at.isoformat()},
        )

        # Alerte email si scan long
        try:
            threshold = int(os.getenv("LONG_SCAN_THRESHOLD_SECONDS", "180"))
            elapsed_seconds = 0
            if row.started_at and row.completed_at:
                elapsed_seconds = int((row.completed_at - row.started_at).total_seconds())
            if user_email and elapsed_seconds >= threshold:
                app_base_url = os.getenv("APP_BASE_URL", "http://localhost:5173").rstrip("/")
                scan_link = f"{app_base_url}/scans"
                send_long_scan_alert_email(
                    to_email=user_email,
                    username=username or "User",
                    scan_id=scan_id,
                    target_url=target_url,
                    elapsed_seconds=elapsed_seconds,
                    status=row.status,
                    scan_link=scan_link,
                )
        except Exception:
            pass

        save_scan_and_vulnerabilities_to_db(
            report,
            user_id=user_id,
            target_id=None,
            existing_scan_id=scan_id,
        )
    except Exception as e:
        try:
            row = session.query(PentestScan).filter(PentestScan.scan_id == scan_id).first()
            if row:
                row.status = "failed"
                row.error = f"{type(e).__name__}: {e}\n{traceback.format_exc()[:4000]}"
                row.completed_at = datetime.now(timezone.utc)
                session.commit()
                _update_scan_meta(
                    scan_id,
                    {"progress": 100, "current_engine": None, "status": "failed", "error": row.error},
                )
        except Exception:
            pass
    finally:
        session.close()
