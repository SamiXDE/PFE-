
from .models import PentestScan, Vulnerability
from .db import SessionLocal
from datetime import datetime, timezone
import os


def _parse_dt(val):
    if isinstance(val, datetime):
        return val
    if isinstance(val, str):
        try:
            return datetime.fromisoformat(val.replace("Z", "+00:00"))
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _norm_severity(v) -> str:
    if v is None:
        return "info"
    if isinstance(v, str):
        return v.lower().replace("severity.", "")
    if hasattr(v, "value"):
        return str(v.value).lower()
    return str(v).lower()


def save_scan_and_vulnerabilities_to_db(report, user_id=None, target_id=None, existing_scan_id=None):
    """
    Enregistre un scan orchestrateur et ses vulnérabilités dans pentest_scans.

    Si ``existing_scan_id`` est fourni (ex. job API), met à jour la ligne existante
    et remplace les vulnérabilités liées.
    """
    if hasattr(report, "to_dict"):
        report = report.to_dict()

    session = SessionLocal()
    try:
        status_raw = report.get("status", "completed")
        if hasattr(status_raw, "value"):
            status_raw = status_raw.value
        status_str = str(status_raw).lower()
        if any(str(e.get("status", "")).lower() == "failed" for e in report.get("engines", [])):
            status_str = "failed"

        started = _parse_dt(report.get("started_at"))
        completed = _parse_dt(report.get("completed_at"))

        if existing_scan_id:
            scan = session.query(PentestScan).filter(PentestScan.scan_id == existing_scan_id).first()
            if not scan:
                raise ValueError(f"Scan inexistant: {existing_scan_id}")
            session.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).delete()
            scan.domain = report.get("target_url") or scan.domain
            scan.status = status_str if status_str in ("completed", "failed", "running", "queued") else "completed"
            scan.completed_at = completed
        else:
            scan = PentestScan(
                scan_id=report.get("scan_id"),
                domain=report.get("target_url"),
                status=status_str if status_str in ("completed", "failed", "running", "queued") else "completed",
                started_at=started,
                completed_at=completed,
                user_id=user_id,
                target_id=target_id,
            )
            session.add(scan)
            session.flush()

        storage_mode = str(os.getenv("VULN_STORAGE_MODE", "db")).strip().lower()
        if storage_mode == "json":
            # Mode léger: conserve seulement les métadonnées de scan en DB.
            session.commit()
            return scan.id

        max_vulns = int(os.getenv("MAX_VULNS_PER_SCAN", "2000"))
        seen_keys = set()
        inserted = 0

        for engine in report.get("engines", []):
            for finding in engine.get("findings", []):
                if not isinstance(finding, dict):
                    continue
                signature = (
                    str(finding.get("title") or finding.get("module_name") or "Finding").strip().lower(),
                    str(finding.get("severity") or "info").strip().lower(),
                    str(finding.get("endpoint") or "").strip().lower(),
                    str(finding.get("parameter") or "").strip().lower(),
                )
                if signature in seen_keys:
                    continue
                seen_keys.add(signature)
                if inserted >= max_vulns:
                    break
                rem = finding.get("remediation")
                if rem is not None:
                    rem = str(rem).strip() or None
                vuln = Vulnerability(
                    scan_id=scan.id,
                    name=finding.get("title") or finding.get("module_name") or "Finding",
                    description=finding.get("description") or "",
                    remediation=rem,
                    severity=_norm_severity(finding.get("severity")),
                    found_at=datetime.now(timezone.utc),
                )
                session.add(vuln)
                inserted += 1
            if inserted >= max_vulns:
                break
        session.commit()
        return scan.id
    except Exception as e:
        session.rollback()
        # Log l'erreur dans la colonne error du scan si possible
        try:
            if 'scan' in locals() and scan is not None:
                scan.error = f"Erreur sauvegarde: {str(e)}"
                session.commit()
        except Exception:
            pass
        # Log fichier si la base est totalement inaccessible
        try:
            with open("error_sauvegarde_scan.log", "a", encoding="utf-8") as f:
                f.write(f"[{datetime.now(timezone.utc)}] Erreur sauvegarde scan: {str(e)}\n")
        except Exception:
            pass
        # Retourne None pour signaler l'échec
        return None
    finally:
        session.close()
