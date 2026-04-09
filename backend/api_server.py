#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║     Cyber Pentest Hub API - Backend Principal                     ║
║     API FastAPI avec authentification JWT et RBAC                 ║
╚══════════════════════════════════════════════════════════════════╝
"""

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, BackgroundTasks, Depends, status, Body, Security, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm
from fastapi import Response, Request, Cookie
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import bcrypt
from sqlalchemy.orm import Session
from sqlalchemy import func, text
import json
import logging
import os
import re
import ipaddress
import subprocess
import sys
import uuid
import random
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import quote, urlparse
from functools import wraps

from basedonnee.db import get_db, engine, Base
from orchestrator.scan_job import run_pentest_scan_job
from attack_surface_scanner import AttackSurfaceScanner
from notifications import send_welcome_verification_email, send_registration_code_email
from reporting import (
    build_pentest_report_dict,
    build_report_from_disk,
    enrich_payload_from_orchestrator_if_empty,
    load_pentest_report_context,
    meta_allows_user,
    render_pentest_report_pdf,
)
from reporting.owasp_tools_reporting import generate_tool_run_reports
from basedonnee.models import (
    Role, User, UserRole, Vulnerability as VulnerabilityORM,
    PentestScan, AttackSurfaceScan, Target as TargetORM, Alert as AlertORM, Log, Session as SessionORM,
    Announcement as AnnouncementORM, ToolRun as ToolRunORM, ToolRunFinding as ToolRunFindingORM
)
from basedonnee.plan_limits import (
    VALID_PLANS,
    assert_can_create_target,
    assert_can_trigger_attack_surface,
    assert_can_trigger_pentest_scan,
    coerce_attack_surface_options,
    normalize_plan,
    plan_usage_as_dict,
)

# ─── Bootstrap BDD : create_all puis migrations en transactions séparées ─
# Un gros BEGIN unique faisait qu’un ALTER annulé (timeout Supabase) rollbackait create_all ;
# sans message console, le démarrage semblait « bloqué » avant qu’Uvicorn n’affiche quoi que ce soit.

_logger = logging.getLogger(__name__)


def _pg_column_exists(conn, table: str, column: str) -> bool:
    row = conn.execute(
        text(
            """
            SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = :t AND column_name = :c
            """
        ),
        {"t": table, "c": column},
    ).first()
    return row is not None


def _bootstrap_create_tables() -> None:
    try:
        with engine.begin() as conn:
            Base.metadata.create_all(bind=conn)
    except Exception:
        _logger.exception(
            "Échec create_all — vérifiez SUPABASE_DB_* et le réseau."
        )


def _bootstrap_postgresql_migrations() -> None:
    def _tx(label: str, fn: Callable[[Any], None]) -> None:
        try:
            with engine.begin() as conn:
                fn(conn)
        except Exception:
            _logger.exception("Migration PostgreSQL (%s) — ignorée ou à rejouer à la main.", label)

    def _fk_scan_id(conn):
        check_sql = text(
            """
            SELECT c.conname AS constraint_name, confrelid::regclass::text AS referenced_table
            FROM pg_constraint c
            JOIN pg_class t ON t.oid = c.conrelid
            JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = ANY(c.conkey)
            WHERE c.contype = 'f'
              AND t.relname = 'vulnerabilities'
              AND a.attname = 'scan_id'
            """
        )
        row = conn.execute(check_sql).mappings().first()
        if row:
            referenced_table = str(row.get("referenced_table") or "")
            if not referenced_table.endswith("pentest_scans"):
                constraint_name = row.get("constraint_name")
                if constraint_name:
                    conn.execute(
                        text(
                            'ALTER TABLE vulnerabilities DROP CONSTRAINT "'
                            + str(constraint_name).replace('"', "")
                            + '"'
                        )
                    )
                conn.execute(
                    text(
                        """
                        ALTER TABLE vulnerabilities
                        ADD CONSTRAINT vulnerabilities_scan_id_fkey
                        FOREIGN KEY (scan_id)
                        REFERENCES pentest_scans(id)
                        ON DELETE CASCADE
                        """
                    )
                )

    def _remediation(conn):
        if not _pg_column_exists(conn, "vulnerabilities", "remediation"):
            conn.execute(
                text(
                    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS remediation TEXT"
                )
            )

    def _targets_user(conn):
        if not _pg_column_exists(conn, "targets", "user_id"):
            conn.execute(text("ALTER TABLE targets ADD COLUMN IF NOT EXISTS user_id INTEGER"))
        conn.execute(
            text("CREATE INDEX IF NOT EXISTS idx_targets_user_id ON targets(user_id)")
        )
        fk_check = conn.execute(
            text("SELECT 1 FROM pg_constraint WHERE conname = 'targets_user_id_fkey'")
        ).first()
        if not fk_check:
            conn.execute(
                text(
                    """
                    ALTER TABLE targets
                    ADD CONSTRAINT targets_user_id_fkey
                    FOREIGN KEY (user_id)
                    REFERENCES users(id)
                    ON DELETE SET NULL
                    """
                )
            )

    def _sessions_cols(conn):
        if not _pg_column_exists(conn, "sessions", "ip_address"):
            conn.execute(
                text(
                    "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS ip_address VARCHAR"
                )
            )
        if not _pg_column_exists(conn, "sessions", "user_agent"):
            conn.execute(
                text("ALTER TABLE sessions ADD COLUMN IF NOT EXISTS user_agent TEXT")
            )
        conn.execute(
            text(
                "CREATE INDEX IF NOT EXISTS idx_sessions_user_id_created_at ON sessions(user_id, created_at DESC)"
            )
        )

    def _users_plan(conn):
        if _pg_column_exists(conn, "users", "plan"):
            return
        conn.execute(
            text(
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS plan VARCHAR(32) NOT NULL DEFAULT 'free'"
            )
        )

    _tx("vulnerabilities.scan_id FK", _fk_scan_id)
    _tx("vulnerabilities.remediation", _remediation)
    _tx("targets.user_id", _targets_user)
    _tx("sessions ip/user_agent + index", _sessions_cols)
    _tx("users.plan", _users_plan)


def _bootstrap_sqlite_migrations() -> None:
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS remediation TEXT"
                )
            )
            conn.execute(
                text("ALTER TABLE targets ADD COLUMN IF NOT EXISTS user_id INTEGER")
            )
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS idx_targets_user_id ON targets(user_id)"
                )
            )
            conn.execute(
                text(
                    "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS ip_address VARCHAR"
                )
            )
            conn.execute(
                text(
                    "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS user_agent TEXT"
                )
            )
            conn.execute(
                text(
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS plan VARCHAR(32) NOT NULL DEFAULT 'free'"
                )
            )
    except Exception:
        _logger.exception(
            "Échec migrations SQLite — vérifiez le fichier de base."
        )


def _bootstrap_generic_plan_column() -> None:
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS plan VARCHAR(32) NOT NULL DEFAULT 'free'"
                )
            )
    except Exception:
        _logger.exception(
            "Échec migration users.plan — vérifiez la base."
        )


def _bootstrap_database() -> None:
    _bootstrap_create_tables()
    try:
        with engine.connect() as c:
            dialect = c.dialect.name
    except Exception:
        _logger.exception("Impossible de lire le dialecte SQL — migrations ignorées.")
        return

    if dialect == "postgresql":
        _bootstrap_postgresql_migrations()
    elif dialect == "sqlite":
        _bootstrap_sqlite_migrations()
    else:
        _bootstrap_generic_plan_column()


def _ensure_users_plan_column_separate_tx() -> None:
    """
    Deuxième chance si le bootstrap a échoué partiellement.
    Si la colonne existe déjà, on ne lance pas d'ALTER (évite verrous / timeout Supabase).
    """
    try:
        with engine.begin() as conn:
            if conn.dialect.name == "postgresql" and _pg_column_exists(conn, "users", "plan"):
                return
            conn.execute(
                text(
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS plan VARCHAR(32) NOT NULL DEFAULT 'free'"
                )
            )
    except Exception:
        _logger.exception(
            "Impossible d'ajouter la colonne users.plan — exécutez manuellement sur Supabase : "
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS plan VARCHAR(32) NOT NULL DEFAULT 'free';"
        )


print("[api_server] Connexion à la base et migrations (peut prendre ~10–30 s avec Supabase)…", flush=True)
_bootstrap_database()
_ensure_users_plan_column_separate_tx()
print("[api_server] Bootstrap BDD terminé — chargement des routes…", flush=True)

# ─── Configuration ────────────────────────────────────────────────
BASE_DIR = Path(__file__).parent
RESULTS_DIR = BASE_DIR / "orchestrator_results"
DATA_DIR = BASE_DIR / "data"
ATTACK_SURFACE_DIR = DATA_DIR / "attack_surface"
ATTACK_SURFACE_DIR.mkdir(parents=True, exist_ok=True)
PORT = int(os.getenv("API_PORT", 8000))

# Sous-dossiers organisés
TARGETS_DIR = DATA_DIR / "targets"
ALERTS_DIR = DATA_DIR / "alerts"
REPORTS_JSON_DIR = DATA_DIR / "reports" / "json"
REPORTS_HTML_DIR = DATA_DIR / "reports" / "html"
SCANS_DIR = DATA_DIR / "scans"
LOGS_DIR = DATA_DIR / "logs"

for _d in [RESULTS_DIR, TARGETS_DIR, ALERTS_DIR, REPORTS_JSON_DIR, REPORTS_HTML_DIR, SCANS_DIR, LOGS_DIR]:
    _d.mkdir(parents=True, exist_ok=True)

# ─── Initialisation FastAPI ──────────────────────────────────────
app = FastAPI(
    title="Cyber Pentest Hub API",
    description="API pour les résultats de scans de sécurité",
    version="2.0.0"
)

# CORS - Configuration dynamique depuis les variables d'environnement
allowed_origins_str = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000,http://localhost:5173")
allowed_origins = [origin.strip() for origin in allowed_origins_str.split(",")]
allowed_origin_regex = os.getenv(
    "ALLOWED_ORIGIN_REGEX",
    r"^https?://(localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[0-1])\.\d+\.\d+)(:\d+)?$",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_origin_regex=allowed_origin_regex,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["*"],
)

# ─── Authentification JWT ────────────────────────────────────────

SESSION_COOKIE_NAME = "session_id"
SESSION_EXPIRE_HOURS = 24

# ─── Modèles Pydantic ────────────────────────────────────────────


class UserCreate(BaseModel):
    username: str
    email: str
    password: str
    verification_code: Optional[str] = None


class RegisterCodeRequest(BaseModel):
    email: str

class PlanUsageSnapshot(BaseModel):
    unlimited: bool = False
    max_targets: Optional[int] = None
    targets_count: int = 0
    max_pentest_per_day: Optional[int] = None
    pentest_scans_today: int = 0
    max_attack_surface_per_day: Optional[int] = None
    attack_surface_scans_today: int = 0
    allowed_scan_types: Optional[List[str]] = None
    allow_custom_engines: bool = True
    allow_attack_surface_ports_tech: bool = True


class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    is_active: bool
    is_admin: bool
    created_at: Optional[datetime] = None
    last_login_at: Optional[datetime] = None
    last_login_ip: Optional[str] = None
    last_user_agent: Optional[str] = None
    plan: str = "free"
    plan_unlimited: bool = False
    plan_usage: Optional[PlanUsageSnapshot] = None

# Modèles pour Settings dynamiques
class UserNotifications(BaseModel):
    criticalAlerts: bool = False
    scanCompletion: bool = False
    weeklyDigest: bool = False

class UserProfile(BaseModel):
    name: str
    email: str
    notifications: UserNotifications
    apiKey: str

class UserProfileUpdate(BaseModel):
    name: Optional[str] = None
    email: Optional[str] = None
    notifications: Optional[UserNotifications] = None

class Vulnerability(BaseModel):
    id: int
    scan_id: Optional[int] = None
    scan_public_id: Optional[str] = None
    target: Optional[str] = None
    name: str
    description: Optional[str] = None
    remediation: Optional[str] = None
    severity: Optional[str] = None
    found_at: Optional[datetime] = None
    duplicates: Optional[int] = None

class Scan(BaseModel):
    id: int
    scan_id: str
    domain: str
    status: str
    scan_type: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    result_file: Optional[str] = None
    error: Optional[str] = None
    progress: Optional[int] = None
    current_engine: Optional[str] = None

class Target(BaseModel):
    id: int
    url: str
    description: Optional[str] = None
    created_at: Optional[datetime] = None

class TargetCreate(BaseModel):
    url: str
    description: Optional[str] = None

class Alert(BaseModel):
    id: int
    type: str
    title: str
    message: str
    timestamp: Optional[datetime] = None
    read: bool = False


class Announcement(BaseModel):
    id: int
    title: str
    content: str
    excerpt: Optional[str] = None
    media_type: str = "none"
    media_url: Optional[str] = None
    is_published: bool = True
    author: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class AnnouncementCreate(BaseModel):
    title: str
    content: str
    excerpt: Optional[str] = None
    media_type: Optional[str] = "none"
    media_url: Optional[str] = None
    is_published: bool = True


class AnnouncementUpdate(BaseModel):
    title: Optional[str] = None
    content: Optional[str] = None
    excerpt: Optional[str] = None
    media_type: Optional[str] = None
    media_url: Optional[str] = None
    is_published: Optional[bool] = None

class DashboardStats(BaseModel):
    total_scans: int
    total_vulnerabilities: int
    active_targets: int
    security_score: float
    recent_scans: List[Scan]
    latest_vulnerabilities: List[Vulnerability]

class ScanRequest(BaseModel):
    target_url: str
    scan_type: Optional[str] = "full"
    engines: Optional[str] = None


def _scan_meta_path(scan_id: str) -> Path:
    return SCANS_DIR / f"{scan_id}_meta.json"

class AdminUserCreate(BaseModel):
    username: str
    email: str
    password: str
    is_admin: bool = False
    is_active: bool = True
    plan: str = "free"


class AdminUserUpdate(BaseModel):
    is_active: Optional[bool] = None
    is_admin: Optional[bool] = None
    email: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    plan: Optional[str] = None


class IpLookupResponse(BaseModel):
    ip: str
    country_name: Optional[str] = None
    region_name: Optional[str] = None
    city: Optional[str] = None
    zip: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    continent_name: Optional[str] = None
    location: Optional[dict] = None
    source: str = "ipstack"

# ─── Utilitaires d'authentification ──────────────────────────────
def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify password using bcrypt."""
    return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))

def get_password_hash(password: str) -> str:
    """Hash password using bcrypt."""
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed.decode('utf-8')


def _validate_password_strength(password: str) -> None:
    """
    Politique minimale mot de passe:
    - >= 8 caractères
    - au moins 1 majuscule, 1 minuscule, 1 chiffre
    """
    if len(password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
    if not re.search(r"[A-Z]", password):
        raise HTTPException(status_code=400, detail="Password must contain at least one uppercase letter")
    if not re.search(r"[a-z]", password):
        raise HTTPException(status_code=400, detail="Password must contain at least one lowercase letter")
    if not re.search(r"\d", password):
        raise HTTPException(status_code=400, detail="Password must contain at least one digit")

def _extract_client_ip(request: Request) -> Optional[str]:
    """
    Récupère l'IP client (proxy-aware):
    - X-Forwarded-For (première IP)
    - X-Real-IP
    - request.client.host
    """
    def _clean_ip(value: Optional[str]) -> Optional[str]:
        if not value:
            return None
        candidate = value.strip().split(":")[0].strip()
        if not candidate:
            return None
        try:
            ip_obj = ipaddress.ip_address(candidate)
            return str(ip_obj)
        except ValueError:
            return None

    # Priorité aux headers CDN / proxy
    header_candidates = []

    cf_ip = _clean_ip(request.headers.get("cf-connecting-ip"))
    if cf_ip:
        header_candidates.append(cf_ip)

    true_client_ip = _clean_ip(request.headers.get("true-client-ip"))
    if true_client_ip:
        header_candidates.append(true_client_ip)

    x_real_ip = _clean_ip(request.headers.get("x-real-ip"))
    if x_real_ip:
        header_candidates.append(x_real_ip)

    x_client_ip = _clean_ip(request.headers.get("x-client-ip"))
    if x_client_ip:
        header_candidates.append(x_client_ip)

    # Fallback dev: IP publique fournie par le frontend (non fiable, usage audit léger)
    browser_public_ip = _clean_ip(request.headers.get("x-client-public-ip"))
    if browser_public_ip:
        header_candidates.append(browser_public_ip)

    xff = request.headers.get("x-forwarded-for")
    if xff:
        for part in xff.split(","):
            parsed = _clean_ip(part)
            if parsed:
                header_candidates.append(parsed)

    # Retourner d'abord une IP publique si dispo
    for ip_str in header_candidates:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local):
                return ip_str
        except ValueError:
            continue

    # Sinon fallback: première IP valide des headers
    if header_candidates:
        return header_candidates[0]

    # Dernier fallback: connexion directe (souvent 127.0.0.1 en dev local)
    if request.client:
        direct = _clean_ip(request.client.host)
        if direct:
            return direct
    return None


def _env_bool(name: str, default: bool = False) -> bool:
    raw = str(os.getenv(name, str(default))).strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _is_email_verified(db: Session, user_id: int) -> bool:
    setting = db.query(UserSetting).filter_by(user_id=user_id, key="email_verified").first()
    return bool(setting and str(setting.value).lower() == "true")


def _set_user_setting(db: Session, user_id: int, key: str, value: str) -> None:
    setting = db.query(UserSetting).filter_by(user_id=user_id, key=key).first()
    if setting:
        setting.value = value
    else:
        db.add(UserSetting(user_id=user_id, key=key, value=value))


# Codes de vérification d'inscription (en mémoire, 10 min)
REGISTER_CODES: Dict[str, Dict[str, Any]] = {}


def _generate_register_code() -> str:
    return f"{random.randint(0, 999999):06d}"


def _send_register_code(email: str, code: str) -> bool:
    return send_registration_code_email(email, code, expires_minutes=10)


def _validate_plan_value(raw: Optional[str]) -> str:
    p = (raw or "free").strip().lower()
    if p not in VALID_PLANS:
        raise HTTPException(
            status_code=400,
            detail=f"Plan invalide. Valeurs autorisées : {', '.join(sorted(VALID_PLANS))}",
        )
    return p


def _build_user_response(
    db: Session,
    u: User,
    *,
    last_sess: Optional[SessionORM] = None,
    include_plan_usage: bool = False,
) -> UserResponse:
    plan_val = normalize_plan(getattr(u, "plan", None))
    pu: Optional[PlanUsageSnapshot] = None
    if include_plan_usage:
        pu = PlanUsageSnapshot(**plan_usage_as_dict(db, u))
    eff_admin = _effective_is_admin(db, u)
    return UserResponse(
        id=u.id,
        username=u.username,
        email=u.email,
        is_active=u.is_active,
        is_admin=eff_admin,
        created_at=u.created_at,
        last_login_at=last_sess.created_at if last_sess else None,
        last_login_ip=last_sess.ip_address if last_sess else None,
        last_user_agent=last_sess.user_agent if last_sess else None,
        plan=plan_val,
        plan_unlimited=eff_admin,
        plan_usage=pu,
    )


def get_current_user():
    """Dépendance FastAPI pour récupérer l'utilisateur courant via le cookie de session."""
    def credentials_exception():
        return HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate session",
        )
    def expired_exception():
        return HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired, please login again",
        )
    def not_active_exception():
        return HTTPException(status_code=403, detail="User account is disabled")

    def get_session_id_from_cookie(request: Request):
        cookie = request.cookies.get(SESSION_COOKIE_NAME)
        if not cookie:
            raise credentials_exception()
        return cookie

    def get_session(session_id: str, db: Session):
        from basedonnee.models import Session as DBSession
        session = db.query(DBSession).filter(DBSession.token == session_id).first()
        if not session:
            raise credentials_exception()
        if session.expires_at and session.expires_at < datetime.utcnow():
            db.delete(session)
            db.commit()
            raise expired_exception()
        return session

    def get_user_from_session(session, db: Session):
        user = db.query(User).filter(User.id == session.user_id).first()
        if not user:
            raise credentials_exception()
        if not user.is_active:
            raise not_active_exception()
        return user

    def dependency(request: Request, db: Session = Depends(get_db)):
        session_id = get_session_id_from_cookie(request)
        session = get_session(session_id, db)
        user = get_user_from_session(session, db)
        return user

    return dependency


def _effective_is_admin(db: Session, u: User) -> bool:
    """
    Admin si colonne is_admin OU rôle 'admin' (insensible à la casse).
    Aligné avec la liste admin pour éviter 403 alors que l'UI affiche admin.
    """
    if getattr(u, "is_admin", False):
        return True
    role = (
        db.query(UserRole)
        .join(Role)
        .filter(UserRole.user_id == u.id, Role.name.ilike("admin"))
        .first()
    )
    return role is not None


def get_current_admin_user(current_user: User = Depends(get_current_user()), db: Session = Depends(get_db)) -> User:
    """Vérifie que l'utilisateur est administrateur (flag ou rôle)."""
    if not _effective_is_admin(db, current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required",
        )
    return current_user

def log_action(user: Optional[User], action: str, details: Optional[str], db: Session):
    """Enregistre une action dans les logs."""
    log = Log(
        user_id=user.id if user else None,
        action=action,
        details=details
    )
    db.add(log)
    db.commit()

# ─── Endpoint: Root ──────────────────────────────────────────────
@app.get("/")
async def root():
    return {"message": "Cyber Pentest Hub API", "version": "2.0.0", "status": "ok"}

# ─── Endpoints: Authentification ─────────────────────────────────
@app.post("/api/register", response_model=UserResponse)
async def register(user_data: UserCreate, db: Session = Depends(get_db)):
    """Inscription d'un nouvel utilisateur."""
    # Vérifier si l'email existe déjà
    existing = db.query(User).filter(
        (User.email == user_data.email) | (User.username == user_data.username)
    ).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email or username already registered")

    _validate_password_strength(user_data.password)

    require_code = _env_bool("REGISTER_EMAIL_CODE_REQUIRED", True)
    email_key = user_data.email.strip().lower()
    if require_code:
        submitted_code = str(user_data.verification_code or "").strip()
        if not submitted_code:
            raise HTTPException(status_code=400, detail="Verification code is required")
        code_entry = REGISTER_CODES.get(email_key)
        if not code_entry:
            raise HTTPException(status_code=400, detail="No verification code found for this email")
        expires_at = code_entry.get("expires_at")
        if not isinstance(expires_at, datetime) or datetime.utcnow() > expires_at:
            REGISTER_CODES.pop(email_key, None)
            raise HTTPException(status_code=400, detail="Verification code expired")
        if submitted_code != str(code_entry.get("code", "")):
            raise HTTPException(status_code=400, detail="Invalid verification code")
    
    # Créer l'utilisateur
    user = User(
        username=user_data.username,
        email=user_data.email,
        hashed_password=get_password_hash(user_data.password),
        is_active=True,
        is_admin=False,  # Les nouveaux utilisateurs ne sont pas admin par défaut
        plan="free",
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    # Vérification déjà faite par code email avant création du compte.
    _set_user_setting(db, user.id, "email_verified", "true")
    db.commit()
    REGISTER_CODES.pop(email_key, None)

    app_base_url = os.getenv("APP_BASE_URL", "http://localhost:5173").rstrip("/")
    sent = send_welcome_verification_email(user.email, user.username, f"{app_base_url}/login")
    if not sent:
        logger.warning("WELCOME_EMAIL_NOT_SENT user_id=%s email=%s", user.id, user.email)
    
    log_action(user, "USER_REGISTERED", f"New user registered: {user.username}", db)
    
    return _build_user_response(db, user, last_sess=None, include_plan_usage=True)


@app.post("/api/register/send-code")
async def send_register_code(payload: RegisterCodeRequest):
    email = str(payload.email or "").strip().lower()
    if not email:
        raise HTTPException(status_code=400, detail="Email is required")

    code = _generate_register_code()
    REGISTER_CODES[email] = {
        "code": code,
        "expires_at": datetime.utcnow() + timedelta(minutes=10),
    }
    sent = _send_register_code(email, code)
    if not sent:
        raise HTTPException(status_code=500, detail="Unable to send verification code email")
    return {"message": "Verification code sent"}


@app.get("/api/verify-email")
async def verify_email(token: str, db: Session = Depends(get_db)):
    setting = db.query(UserSetting).filter(
        UserSetting.key == "email_verify_token",
        UserSetting.value == token
    ).first()
    if not setting:
        raise HTTPException(status_code=400, detail="Invalid or expired verification token")

    user_id = setting.user_id
    _set_user_setting(db, user_id, "email_verified", "true")
    db.delete(setting)  # one-time token
    db.commit()
    return {"message": "Email verified successfully"}

# ─── Endpoints: User Settings/Profile ─────────────────────────────
from basedonnee.models import UserSetting

@app.get("/api/user/me", response_model=UserProfile)
async def get_user_profile(current_user: User = Depends(get_current_user()), db: Session = Depends(get_db)):
    settings = db.query(UserSetting).filter(UserSetting.user_id == current_user.id).all()
    notif = {s.key: s.value for s in settings if s.key.startswith("notif_")}
    api_key = next((s.value for s in settings if s.key == "api_key"), "")
    notifications = UserNotifications(
        criticalAlerts=notif.get("notif_criticalAlerts", "false") == "true",
        scanCompletion=notif.get("notif_scanCompletion", "false") == "true",
        weeklyDigest=notif.get("notif_weeklyDigest", "false") == "true",
    )
    return UserProfile(
        name=current_user.username,
        email=current_user.email,
        notifications=notifications,
        apiKey=api_key or ""
    )

@app.put("/api/user/me", response_model=UserProfile)
async def update_user_profile(update: UserProfileUpdate, current_user: User = Depends(get_current_user()), db: Session = Depends(get_db)):
    # Mettre à jour username/email
    if update.name:
        current_user.username = update.name
    if update.email:
        current_user.email = update.email
    db.commit()
    # Mettre à jour notifications
    if update.notifications:
        for key, value in update.notifications.dict().items():
            setting_key = f"notif_{key}"
            setting = db.query(UserSetting).filter_by(user_id=current_user.id, key=setting_key).first()
            if setting:
                setting.value = "true" if value else "false"
            else:
                db.add(UserSetting(user_id=current_user.id, key=setting_key, value="true" if value else "false"))
        db.commit()
    # Renvoyer le profil mis à jour
    return await get_user_profile(current_user, db)

@app.post("/api/user/regenerate-api-key")
async def regenerate_api_key(current_user: User = Depends(get_current_user()), db: Session = Depends(get_db)):
    import secrets
    new_key = secrets.token_urlsafe(32)
    setting = db.query(UserSetting).filter_by(user_id=current_user.id, key="api_key").first()
    if setting:
        setting.value = new_key
    else:
        db.add(UserSetting(user_id=current_user.id, key="api_key", value=new_key))
    db.commit()
    return {"apiKey": new_key}


# Nouvelle version login avec session
@app.post("/api/login")
async def login(
    request: Request,
    response: Response,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    from basedonnee.models import Session as DBSession
    user = db.query(User).filter(User.username == form_data.username).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
        )
    if not user.is_active:
        raise HTTPException(status_code=403, detail="User account is disabled")
    if _env_bool("REQUIRE_EMAIL_VERIFIED", False) and not _is_email_verified(db, user.id):
        raise HTTPException(status_code=403, detail="Email not verified. Please verify your account first.")

    # Créer une session
    import secrets
    session_token = secrets.token_urlsafe(32)
    expires_at = datetime.utcnow() + timedelta(hours=SESSION_EXPIRE_HOURS)
    client_ip = _extract_client_ip(request)
    user_agent = request.headers.get("user-agent")
    session = DBSession(
        user_id=user.id,
        token=session_token,
        ip_address=client_ip,
        user_agent=user_agent,
        created_at=datetime.utcnow(),
        expires_at=expires_at,
    )
    db.add(session)
    db.commit()

    # Définir le cookie HTTPOnly
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_token,
        httponly=True,
        max_age=SESSION_EXPIRE_HOURS * 3600,
        expires=SESSION_EXPIRE_HOURS * 3600,
        samesite="lax",
        secure=False  # à mettre True en production avec HTTPS
    )

    log_action(
        user,
        "USER_LOGIN",
        f"User logged in: {user.username} | ip={client_ip or 'unknown'} | ua={user_agent or 'unknown'}",
        db,
    )
    return {"user_id": user.id, "username": user.username, "is_admin": user.is_admin}
@app.post("/api/logout")
async def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    from basedonnee.models import Session as DBSession
    session_id = request.cookies.get(SESSION_COOKIE_NAME)
    if session_id:
        session = db.query(DBSession).filter(DBSession.token == session_id).first()
        if session:
            db.delete(session)
            db.commit()
    response.delete_cookie(SESSION_COOKIE_NAME)
    return {"message": "Logged out successfully"}

@app.get("/api/me", response_model=UserResponse)
async def get_me(request: Request, db: Session = Depends(get_db)):
    """Récupère les informations de l'utilisateur connecté via session."""
    user = get_current_user()(request, db)
    last_sess = (
        db.query(SessionORM)
        .filter(SessionORM.user_id == user.id)
        .order_by(SessionORM.created_at.desc())
        .first()
    )
    return _build_user_response(db, user, last_sess=last_sess, include_plan_usage=True)

# ─── Endpoints: Admin (Protégés) ─────────────────────────────────
@app.get("/api/admin/users", response_model=List[UserResponse])
async def get_all_users(current_user: User = Depends(get_current_admin_user), db: Session = Depends(get_db)):
    """[ADMIN] Liste tous les utilisateurs."""
    users = db.query(User).order_by(User.created_at.desc()).all()

    user_ids = [u.id for u in users]
    last_session_by_user: Dict[int, SessionORM] = {}
    if user_ids:
        sessions = (
            db.query(SessionORM)
            .filter(SessionORM.user_id.in_(user_ids))
            .order_by(SessionORM.user_id.asc(), SessionORM.created_at.desc())
            .all()
        )
        for sess in sessions:
            if sess.user_id not in last_session_by_user:
                last_session_by_user[sess.user_id] = sess

    log_action(current_user, "ADMIN_VIEW_USERS", "Viewed all users", db)
    return [
        _build_user_response(
            db,
            u,
            last_sess=last_session_by_user.get(u.id),
            include_plan_usage=False,
        )
        for u in users
    ]

@app.post("/api/admin/users", response_model=UserResponse)
async def create_user(
    user_data: AdminUserCreate,
    current_user: User = Depends(get_current_admin_user),
    db: Session = Depends(get_db)
):
    """[ADMIN] Crée un nouvel utilisateur (avec option admin)."""
    existing = db.query(User).filter(
        (User.email == user_data.email) | (User.username == user_data.username)
    ).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email or username already exists")

    _validate_password_strength(user_data.password)

    plan_val = _validate_plan_value(user_data.plan)
    user = User(
        username=user_data.username,
        email=user_data.email,
        hashed_password=get_password_hash(user_data.password),
        is_active=user_data.is_active,
        is_admin=user_data.is_admin,
        plan=plan_val,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    
    log_action(current_user, "ADMIN_CREATE_USER", f"Created user: {user.username}", db)
    
    return _build_user_response(db, user, last_sess=None, include_plan_usage=False)

@app.put("/api/admin/users/{user_id}", response_model=UserResponse)
async def update_user(
    user_id: int,
    updates: AdminUserUpdate,
    current_user: User = Depends(get_current_admin_user),
    db: Session = Depends(get_db)
):
    """[ADMIN] Met à jour un utilisateur."""
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    # Champs modifiables validés via Pydantic
    data = updates.model_dump(exclude_unset=True)
    allowed_fields = {"is_active", "is_admin", "email", "username", "password", "plan"}
    for field, value in data.items():
        if field not in allowed_fields:
            continue
        if field == "password":
            _validate_password_strength(str(value))
            user.hashed_password = get_password_hash(str(value))
        elif field == "plan":
            user.plan = _validate_plan_value(str(value))
        elif hasattr(user, field):
            setattr(user, field, value)
    
    db.commit()
    db.refresh(user)
    
    log_action(current_user, "ADMIN_UPDATE_USER", f"Updated user: {user.username}", db)
    
    return _build_user_response(db, user, last_sess=None, include_plan_usage=False)

@app.delete("/api/admin/users/{user_id}")
async def delete_user(
    user_id: int,
    current_user: User = Depends(get_current_admin_user),
    db: Session = Depends(get_db)
):
    """[ADMIN] Supprime un utilisateur."""
    if user_id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot delete yourself")
    
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    # Ne pas supprimer le dernier compte disposant de privilèges admin (flag ou rôle).
    if _effective_is_admin(db, user):
        others = db.query(User).filter(User.id != user_id).all()
        if not any(_effective_is_admin(db, u) for u in others):
            raise HTTPException(status_code=400, detail="Cannot delete the last admin account")

    username = user.username
    try:
        from basedonnee.models import UserSetting, File, Report, ScanTag

        # Nettoyage dépendances utilisateur
        db.query(SessionORM).filter(SessionORM.user_id == user_id).delete(synchronize_session=False)
        db.query(UserRole).filter(UserRole.user_id == user_id).delete(synchronize_session=False)
        db.query(UserSetting).filter(UserSetting.user_id == user_id).delete(synchronize_session=False)
        db.query(Log).filter(Log.user_id == user_id).delete(synchronize_session=False)
        db.query(AlertORM).filter(AlertORM.user_id == user_id).delete(synchronize_session=False)

        # Nettoyage scans attack-surface + dépendances
        as_scans = db.query(AttackSurfaceScan).filter(AttackSurfaceScan.user_id == user_id).all()
        as_scan_ids = [s.id for s in as_scans]
        if as_scan_ids:
            db.query(AlertORM).filter(AlertORM.scan_id.in_(as_scan_ids)).delete(synchronize_session=False)
            db.query(Report).filter(Report.scan_id.in_(as_scan_ids)).delete(synchronize_session=False)
            db.query(ScanTag).filter(ScanTag.scan_id.in_(as_scan_ids)).delete(synchronize_session=False)
            db.query(File).filter(File.scan_id.in_(as_scan_ids)).delete(synchronize_session=False)
            for scan in as_scans:
                db.delete(scan)

        # Nettoyage scans pentest (cascade ORM vers vuln/ports/technologies)
        p_scans = db.query(PentestScan).filter(PentestScan.user_id == user_id).all()
        for scan in p_scans:
            db.delete(scan)

        # Nettoyage targets du user
        db.query(TargetORM).filter(TargetORM.user_id == user_id).delete(synchronize_session=False)

        # FK vers users : annonces, fichiers utilisateur, runs d'outils (sinon erreur SQL)
        db.query(AnnouncementORM).filter(AnnouncementORM.created_by == user_id).update(
            {AnnouncementORM.created_by: None}, synchronize_session=False
        )
        db.query(File).filter(File.user_id == user_id).delete(synchronize_session=False)
        for tr in db.query(ToolRunORM).filter(ToolRunORM.user_id == user_id).all():
            db.delete(tr)

        db.delete(user)
        db.commit()
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Delete failed: {str(e)}")
    
    log_action(current_user, "ADMIN_DELETE_USER", f"Deleted user: {username}", db)
    
    return {"message": "User deleted successfully"}

@app.get("/api/admin/logs", response_model=List[dict])
async def get_logs(
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_admin_user),
    db: Session = Depends(get_db)
):
    """[ADMIN] Récupère les logs d'activité."""
    logs = db.query(Log).order_by(Log.timestamp.desc()).limit(limit).all()
    return [{
        "id": log.id,
        "user_id": log.user_id,
        "action": log.action,
        "details": log.details,
        "timestamp": log.timestamp
    } for log in logs]


@app.get("/api/admin/ip-lookup", response_model=IpLookupResponse)
async def admin_ip_lookup(
    ip: str = Query(..., min_length=3, max_length=64),
    current_user: User = Depends(get_current_admin_user),
):
    """[ADMIN] Géolocalise une IP via ipstack."""
    try:
        ip_clean = str(ip).strip()
        ip_obj = ipaddress.ip_address(ip_clean)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address")

    if ip_obj.is_loopback:
        raise HTTPException(status_code=400, detail="Loopback IP cannot be geolocated")

    access_key = os.getenv("IPSTACK_API_KEY", "2c9de28229de556739c872e6eaaccf11").strip()
    if not access_key:
        raise HTTPException(status_code=500, detail="IPSTACK_API_KEY is not configured")

    url = f"http://api.ipstack.com/{ip_clean}"
    try:
        with httpx.Client(timeout=8.0) as client:
            resp = client.get(url, params={"access_key": access_key})
            resp.raise_for_status()
            payload = resp.json()
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"ipstack request failed: {exc}")

    if isinstance(payload, dict) and payload.get("success") is False:
        err_info = payload.get("error", {})
        msg = err_info.get("info") or "ipstack error"
        raise HTTPException(status_code=400, detail=msg)

    return IpLookupResponse(
        ip=str(payload.get("ip") or ip_clean),
        country_name=payload.get("country_name"),
        region_name=payload.get("region_name"),
        city=payload.get("city"),
        zip=payload.get("zip"),
        latitude=payload.get("latitude"),
        longitude=payload.get("longitude"),
        continent_name=payload.get("continent_name"),
        location=payload.get("location") if isinstance(payload.get("location"), dict) else None,
    )


@app.get("/api/admin/stats")
async def admin_global_stats(
    current_user: User = Depends(get_current_admin_user),
    db: Session = Depends(get_db),
):
    """[ADMIN] Compteurs globaux (utilisateurs, scans, outils)."""
    return {
        "users_count": db.query(User).count(),
        "tool_runs_count": db.query(ToolRunORM).count(),
        "pentest_scans_count": db.query(PentestScan).count(),
        "attack_surface_scans_count": db.query(AttackSurfaceScan).filter(AttackSurfaceScan.scan_id.like("as_%")).count(),
    }


@app.get("/api/admin/pentest-scans")
async def admin_list_pentest_scans(
    current_user: User = Depends(get_current_admin_user),
    db: Session = Depends(get_db),
    limit: int = Query(200, ge=1, le=500),
):
    """[ADMIN] Tous les scans pentest (tous utilisateurs)."""
    scans = db.query(PentestScan).order_by(PentestScan.started_at.desc()).limit(limit).all()
    out: List[Dict[str, Any]] = []
    for scan in scans:
        uname = None
        if scan.user_id:
            u = db.query(User).filter(User.id == scan.user_id).first()
            uname = u.username if u else None
        meta = _read_json(_scan_meta_path(scan.scan_id), {})
        out.append(
            {
                "id": scan.id,
                "scan_id": scan.scan_id,
                "domain": scan.domain,
                "status": scan.status,
                "user_id": scan.user_id,
                "username": uname,
                "scan_type": meta.get("scan_type"),
                "started_at": scan.started_at.isoformat() if scan.started_at else None,
                "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
                "error": scan.error,
            }
        )
    return out


@app.get("/api/admin/attack-surface-scans")
async def admin_list_all_attack_surface(
    current_user: User = Depends(get_current_admin_user),
    db: Session = Depends(get_db),
    limit: int = Query(200, ge=1, le=500),
):
    """[ADMIN] Tous les scans surface d'attaque (tous utilisateurs)."""
    scans = (
        db.query(AttackSurfaceScan)
        .filter(AttackSurfaceScan.scan_id.like("as_%"))
        .order_by(AttackSurfaceScan.started_at.desc())
        .limit(limit)
        .all()
    )
    out: List[Dict[str, Any]] = []
    for scan in scans:
        uname = None
        if scan.user_id:
            u = db.query(User).filter(User.id == scan.user_id).first()
            uname = u.username if u else None
        out.append(
            {
                "id": scan.id,
                "scan_id": scan.scan_id,
                "domain": scan.domain,
                "status": scan.status,
                "user_id": scan.user_id,
                "username": uname,
                "started_at": scan.started_at.isoformat() if scan.started_at else None,
                "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
                "error": scan.error,
            }
        )
    return out


# ─── Endpoints: Dashboard ────────────────────────────────────────
@app.get("/api/dashboard", response_model=DashboardStats)
async def get_dashboard_stats(
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db)
):
    """Statistiques du tableau de bord (données réelles de la BDD)."""
    # Compter depuis la base de données
    total_scans = db.query(PentestScan).filter(PentestScan.user_id == current_user.id).count()
    total_vulnerabilities = (
        db.query(VulnerabilityORM)
        .join(PentestScan, VulnerabilityORM.scan_id == PentestScan.id)
        .filter(PentestScan.user_id == current_user.id)
        .count()
    )
    active_targets = db.query(TargetORM).filter(TargetORM.user_id == current_user.id).count()
    
    # Vulnérabilités critiques et hautes
    critical_vulns = (
        db.query(VulnerabilityORM)
        .join(PentestScan, VulnerabilityORM.scan_id == PentestScan.id)
        .filter(PentestScan.user_id == current_user.id, func.lower(VulnerabilityORM.severity) == "critical")
        .count()
    )
    high_vulns = (
        db.query(VulnerabilityORM)
        .join(PentestScan, VulnerabilityORM.scan_id == PentestScan.id)
        .filter(PentestScan.user_id == current_user.id, func.lower(VulnerabilityORM.severity) == "high")
        .count()
    )
    
    security_score = max(0.0, 100.0 - (critical_vulns * 5) - (high_vulns * 2))
    
    # Scans récents (5 derniers)
    recent_scans_objs = (
        db.query(PentestScan)
        .filter(PentestScan.user_id == current_user.id)
        .order_by(PentestScan.started_at.desc())
        .limit(5)
        .all()
    )
    
    recent_scans = [
        Scan(
            id=scan.id,
            scan_id=scan.scan_id,
            domain=scan.domain,
            status=scan.status,
            started_at=scan.started_at,
            completed_at=scan.completed_at,
            result_file=scan.result_file
        ) for scan in recent_scans_objs
    ]
    
    # Dernières vulnérabilités (5 dernières)
    latest_vulns_objs = (
        db.query(VulnerabilityORM)
        .join(PentestScan, VulnerabilityORM.scan_id == PentestScan.id)
        .filter(PentestScan.user_id == current_user.id)
        .order_by(VulnerabilityORM.found_at.desc())
        .limit(5)
        .all()
    )
    
    latest_vulnerabilities = [
        Vulnerability(
            id=v.id,
            scan_id=v.scan_id,
            name=v.name,
            description=v.description,
            severity=v.severity,
            found_at=v.found_at
        ) for v in latest_vulns_objs
    ]
    
    return DashboardStats(
        total_scans=total_scans,
        total_vulnerabilities=total_vulnerabilities,
        active_targets=active_targets,
        security_score=security_score,
        recent_scans=recent_scans,
        latest_vulnerabilities=latest_vulnerabilities
    )

# ─── Endpoints: Scans ────────────────────────────────────────────
@app.get("/api/scans", response_model=List[Scan])
async def get_scans(
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db)
):
    """Récupère tous les scans depuis la base de données."""
    scans = (
        db.query(PentestScan)
        .filter(PentestScan.user_id == current_user.id)
        .order_by(PentestScan.started_at.desc())
        .all()
    )
    
    results: List[Scan] = []
    for scan in scans:
        meta = _read_json(_scan_meta_path(scan.scan_id), {})
        results.append(
            Scan(
                id=scan.id,
                scan_id=scan.scan_id,
                domain=scan.domain,
                status=scan.status,
                scan_type=meta.get("scan_type"),
                started_at=scan.started_at,
                completed_at=scan.completed_at,
                result_file=scan.result_file,
                error=scan.error,
                progress=meta.get("progress"),
                current_engine=meta.get("current_engine"),
            )
        )
    return results


def _resolve_pentest_report_payload(
    db: Session,
    scan_id: str,
    current_user: User,
) -> Dict[str, Any]:
    """Charge le rapport depuis la BDD ou, à défaut, méta + JSON orchestrateur sur disque."""
    ctx = load_pentest_report_context(db, scan_id)
    if ctx:
        scan, vulns, ports, technologies = ctx
        if (not current_user.is_admin) and scan.user_id != current_user.id:
            raise HTTPException(status_code=403, detail="You can only export your own scans")
        meta = _read_json(_scan_meta_path(scan.scan_id), {})
        payload = build_pentest_report_dict(scan, vulns, ports, technologies, meta)
        payload = enrich_payload_from_orchestrator_if_empty(
            payload, scan.scan_id, scan.result_file
        )
        return payload

    meta_path = _scan_meta_path(scan_id)
    if not meta_path.exists():
        raise HTTPException(status_code=404, detail="Scan not found")
    meta = _read_json(meta_path, {})
    if not meta_allows_user(meta, current_user.id, bool(current_user.is_admin)):
        raise HTTPException(status_code=403, detail="You can only export your own scans")
    payload = build_report_from_disk(scan_id, SCANS_DIR)
    if not payload:
        raise HTTPException(status_code=404, detail="Scan not found")
    return payload


@app.get("/api/scans/{scan_id}/report/json")
async def export_pentest_scan_report_json(
    scan_id: str,
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db),
):
    """Export structuré JSON du scan pentest (admin ou propriétaire, ou repli disque)."""
    payload = _resolve_pentest_report_payload(db, scan_id, current_user)
    return JSONResponse(content=payload)


@app.get("/api/scans/{scan_id}/report/pdf")
async def export_pentest_scan_report_pdf(
    scan_id: str,
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db),
):
    """Rapport PDF (admin ou propriétaire, ou repli disque si méta présente)."""
    payload = _resolve_pentest_report_payload(db, scan_id, current_user)
    pdf_bytes = render_pentest_report_pdf(payload)
    sid = str(payload.get("scan", {}).get("scan_id") or scan_id)
    safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", sid) or "scan"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}_report.pdf"'},
    )


@app.get("/api/scans/{scan_id}", response_model=Scan)
async def get_scan(
    scan_id: str,
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db)
):
    """Récupère un scan spécifique."""
    scan = db.query(PentestScan).filter(
        PentestScan.scan_id == scan_id,
        PentestScan.user_id == current_user.id
    ).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    meta = _read_json(_scan_meta_path(scan.scan_id), {})
    return Scan(
        id=scan.id,
        scan_id=scan.scan_id,
        domain=scan.domain,
        status=scan.status,
        scan_type=meta.get("scan_type"),
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        result_file=scan.result_file,
        error=scan.error,
        progress=meta.get("progress"),
        current_engine=meta.get("current_engine"),
    )

@app.post("/api/scan")
async def trigger_scan(
    request: ScanRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db)
):
    """Lance un scan de sécurité (orchestrateur + moteurs OWASP) en arrière-plan."""
    target_url = request.target_url.strip()
    if not target_url:
        raise HTTPException(status_code=400, detail="target_url est requis")

    assert_can_trigger_pentest_scan(
        db,
        current_user,
        request.scan_type,
        request.engines,
    )
    
    scan_id = f"scan_{uuid.uuid4().hex[:12]}"
    started_at = datetime.now()
    
    scan = PentestScan(
        scan_id=scan_id,
        domain=target_url,
        status="queued",
        started_at=started_at,
        completed_at=None,
        result_file=None,
        error=None,
        user_id=current_user.id
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    _write_json(
        _scan_meta_path(scan_id),
        {
            "scan_id": scan_id,
            "user_id": current_user.id,
            "scan_type": (request.scan_type or "full").lower(),
            "engines": request.engines,
            "target_url": target_url,
            "created_at": started_at.isoformat(),
            "progress": 0,
            "current_engine": None,
            "status": "queued",
        },
    )
    
    log_action(current_user, "SCAN_STARTED", f"Started scan on {target_url}", db)
    
    background_tasks.add_task(
        run_pentest_scan_job,
        scan_id,
        target_url,
        request.scan_type or "full",
        request.engines,
        current_user.id,
        current_user.email,
        current_user.username,
    )
    
    return {
        "scan_id": scan_id,
        "status": "queued",
        "scan_type": (request.scan_type or "full").lower(),
        "target_url": target_url,
        "started_at": started_at.isoformat(),
        "message": "Scan lancé en arrière-plan (orchestrateur).",
    }


@app.get("/api/engines")
async def list_orchestrator_engines(current_user: User = Depends(get_current_user())):
    """Liste les moteurs OWASP enregistrés et leurs modules (pour l’UI)."""
    from orchestrator import ScanOrchestrator, load_orchestrator_config
    from orchestrator.adapters import ADAPTER_REGISTRY

    cfg = load_orchestrator_config()
    cfg.engines_enabled = list(ADAPTER_REGISTRY.keys())
    orch = ScanOrchestrator(cfg)
    return orch.list_all_engines()

@app.delete("/api/scans/{scan_id}")
async def delete_scan(
    scan_id: str,
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db)
):
    """Supprime un scan (admin ou propriétaire)."""
    scan = db.query(PentestScan).filter(PentestScan.scan_id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if (not current_user.is_admin) and scan.user_id != current_user.id:
        raise HTTPException(status_code=403, detail="You can only delete your own scans")
    
    meta_path = _scan_meta_path(scan.scan_id)
    if meta_path.exists():
        meta_path.unlink()

    db.delete(scan)
    db.commit()
    
    log_action(current_user, "SCAN_DELETED", f"Deleted scan: {scan_id}", db)
    
    return {"message": "Scan deleted successfully"}


# ─── Endpoints: Vulnerabilities ──────────────────────────────────
@app.get("/api/vulnerabilities", response_model=List[Vulnerability])
async def get_vulnerabilities(
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db)
):
    """Récupère toutes les vulnérabilités depuis la BDD."""
    storage_mode = str(os.getenv("VULN_STORAGE_MODE", "db")).strip().lower()

    if storage_mode == "json":
        scans = (
            db.query(PentestScan)
            .filter(PentestScan.user_id == current_user.id)
            .order_by(PentestScan.started_at.desc())
            .all()
        )

        def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
            if not ts:
                return None
            try:
                return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
            except Exception:
                return None

        dedup: Dict[str, Vulnerability] = {}
        synthetic_id = 1
        for scan in scans:
            if not scan.result_file:
                continue
            payload = _read_json(Path(scan.result_file), {})
            engines = payload.get("engines", []) if isinstance(payload, dict) else []
            if not isinstance(engines, list):
                continue

            for engine in engines:
                findings = engine.get("findings", []) if isinstance(engine, dict) else []
                if not isinstance(findings, list):
                    continue
                for finding in findings:
                    if not isinstance(finding, dict):
                        continue

                    severity = str(finding.get("severity") or "info").strip().lower()
                    name = str(finding.get("title") or finding.get("module_name") or "Finding").strip()
                    target = str(finding.get("endpoint") or scan.domain or "").strip()
                    key = "::".join(
                        [
                            (scan.scan_id or "").strip().lower(),
                            target.lower(),
                            name.lower(),
                            severity,
                        ]
                    )
                    existing = dedup.get(key)
                    if not existing:
                        dedup[key] = Vulnerability(
                            id=synthetic_id,
                            scan_id=scan.id,
                            scan_public_id=scan.scan_id,
                            target=target or scan.domain,
                            name=name,
                            description=str(finding.get("description") or "").strip() or None,
                            remediation=str(finding.get("remediation") or "").strip() or None,
                            severity=severity,
                            found_at=_parse_iso(str(finding.get("timestamp") or "")) or scan.completed_at or scan.started_at,
                            duplicates=1,
                        )
                        synthetic_id += 1
                        continue

                    existing.duplicates = (existing.duplicates or 1) + 1
                    f_desc = str(finding.get("description") or "")
                    if len(f_desc.strip()) > len((existing.description or "").strip()):
                        existing.description = f_desc.strip() or None
                    f_rem = str(finding.get("remediation") or "")
                    if len(f_rem.strip()) > len((existing.remediation or "").strip()):
                        existing.remediation = f_rem.strip() or None

        return sorted(
            dedup.values(),
            key=lambda x: x.found_at or datetime.min,
            reverse=True,
        )

    vulns = (
        db.query(VulnerabilityORM, PentestScan)
        .join(PentestScan, VulnerabilityORM.scan_id == PentestScan.id)
        .filter(PentestScan.user_id == current_user.id)
        .order_by(VulnerabilityORM.found_at.desc())
        .all()
    )
    
    dedup: Dict[str, Vulnerability] = {}
    for v, s in vulns:
        key = "::".join(
            [
                (s.scan_id or "").strip().lower(),
                (s.domain or "").strip().lower(),
                (v.name or "").strip().lower(),
                (v.severity or "info").strip().lower(),
            ]
        )

        existing = dedup.get(key)
        if not existing:
            dedup[key] = Vulnerability(
                id=v.id,
                scan_id=v.scan_id,
                scan_public_id=s.scan_id,
                target=s.domain,
                name=v.name,
                description=v.description,
                remediation=getattr(v, "remediation", None),
                severity=v.severity,
                found_at=v.found_at,
                duplicates=1,
            )
            continue

        existing.duplicates = (existing.duplicates or 1) + 1

        # Garde la description la plus riche si elle est plus longue
        if (v.description or "") and len(v.description or "") > len(existing.description or ""):
            existing.description = v.description

        vrem = getattr(v, "remediation", None) or ""
        erem = existing.remediation or ""
        if len(vrem) > len(erem):
            existing.remediation = getattr(v, "remediation", None)

    return list(dedup.values())

# ─── Endpoints: Targets ──────────────────────────────────────────
@app.get("/api/targets", response_model=List[Target])
async def get_targets(
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db)
):
    """Récupère toutes les cibles depuis la BDD."""
    targets = db.query(TargetORM).filter(
        TargetORM.user_id == current_user.id
    ).order_by(
        TargetORM.created_at.desc()
    ).all()
    
    return [
        Target(
            id=t.id,
            url=t.url,
            description=t.description,
            created_at=t.created_at
        ) for t in targets
    ]

@app.post("/api/targets", response_model=Target)
async def create_target(
    target_data: TargetCreate,
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db)
):
    """Crée une nouvelle cible."""
    # Vérifier si l'URL existe déjà pour CE user
    existing = db.query(TargetORM).filter(
        TargetORM.url == target_data.url,
        TargetORM.user_id == current_user.id
    ).first()
    if existing:
        raise HTTPException(status_code=400, detail="Target URL already exists for this user")

    assert_can_create_target(db, current_user)
    
    target = TargetORM(
        url=target_data.url,
        description=target_data.description,
        user_id=current_user.id
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    
    log_action(current_user, "TARGET_CREATED", f"Created target: {target.url}", db)
    
    return Target(
        id=target.id,
        url=target.url,
        description=target.description,
        created_at=target.created_at
    )

@app.delete("/api/targets/{target_id}")
async def delete_target(
    target_id: int,
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db)
):
    """Supprime une cible."""
    target = db.query(TargetORM).filter(
        TargetORM.id == target_id,
        TargetORM.user_id == current_user.id
    ).first()
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    
    target_url = target.url
    db.delete(target)
    db.commit()
    
    log_action(current_user, "TARGET_DELETED", f"Deleted target: {target_url}", db)
    
    return {"message": "Target deleted successfully"}

# ─── Endpoints: Alerts ───────────────────────────────────────────
@app.get("/api/alerts", response_model=List[Alert])
async def get_alerts(
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db)
):
    """Récupère toutes les alertes depuis la BDD."""
    alerts = (
        db.query(AlertORM)
        .filter((AlertORM.user_id == current_user.id) | (AlertORM.user_id.is_(None)))
        .order_by(AlertORM.timestamp.desc())
        .limit(50)
        .all()
    )
    
    return [
        Alert(
            id=a.id,
            type=a.type,
            title=a.title,
            message=a.message,
            timestamp=a.timestamp,
            read=a.read
        ) for a in alerts
    ]

@app.post("/api/alerts/{alert_id}/read")
async def mark_alert_read(
    alert_id: int,
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db)
):
    """Marque une alerte comme lue."""
    alert = db.query(AlertORM).filter(
        AlertORM.id == alert_id,
        ((AlertORM.user_id == current_user.id) | (AlertORM.user_id.is_(None)))
    ).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    
    alert.read = True
    db.commit()
    
    return {"message": "Alert marked as read"}

@app.post("/api/alerts/read-all")
async def mark_all_alerts_read(
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db)
):
    """Marque toutes les alertes comme lues."""
    db.query(AlertORM).filter(
        AlertORM.read == False,
        ((AlertORM.user_id == current_user.id) | (AlertORM.user_id.is_(None)))
    ).update({"read": True})
    db.commit()
    
    return {"message": "All alerts marked as read"}

@app.delete("/api/alerts/{alert_id}")
async def delete_alert(
    alert_id: int,
    current_user: User = Depends(get_current_admin_user),
    db: Session = Depends(get_db)
):
    """[ADMIN] Supprime une alerte."""
    alert = db.query(AlertORM).filter(AlertORM.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    
    db.delete(alert)
    db.commit()
    
    return {"message": "Alert deleted successfully"}


# ─── Endpoints: Announcements / News ─────────────────────────────
@app.get("/api/news/pinterest-preview")
async def pinterest_pin_thumbnail(url: str = Query(..., min_length=12, max_length=2048)):
    """
    Retourne l'URL de la miniature d'une épingle Pinterest (oEmbed).
    Permet au front d'afficher uniquement la photo, sans iframe / carte Pinterest.
    """
    raw = (url or "").strip()
    if not re.search(r"pinterest\.", raw, re.I):
        raise HTTPException(status_code=400, detail="URL Pinterest requise")
    if not re.search(r"/pin/\d+", raw):
        raise HTTPException(status_code=400, detail="URL d'épingle attendue (…/pin/1234567890…)")

    oembed_url = f"https://www.pinterest.com/oembed.json?url={quote(raw, safe='')}"
    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
            r = await client.get(
                oembed_url,
                headers={
                    "User-Agent": "Mozilla/5.0 (compatible; PentestAssistant/1.0)",
                    "Accept": "application/json",
                },
            )
    except Exception as e:
        _logger.warning("Pinterest oEmbed réseau: %s", e)
        raise HTTPException(status_code=502, detail="Impossible de joindre Pinterest")

    if r.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail="Pinterest n'a pas renvoyé d'aperçu pour cette URL",
        )
    try:
        data = r.json()
    except json.JSONDecodeError:
        raise HTTPException(status_code=502, detail="Réponse oEmbed invalide")

    thumb = data.get("thumbnail_url")
    if not thumb or not isinstance(thumb, str):
        raise HTTPException(status_code=404, detail="Miniature introuvable pour cette épingle")

    # Agrandit la résolution quand Pinterest renvoie une URL i.pinimg.com petite (236x → 736x).
    if "pinimg.com" in thumb and "/236x/" in thumb:
        thumb = thumb.replace("/236x/", "/736x/", 1)
    elif "pinimg.com" in thumb and "/474x/" in thumb:
        thumb = thumb.replace("/474x/", "/736x/", 1)

    return {"thumbnail_url": thumb}


@app.get("/api/news", response_model=List[Announcement])
async def get_announcements(db: Session = Depends(get_db)):
    items = (
        db.query(AnnouncementORM)
        .filter(AnnouncementORM.is_published == True)
        .order_by(AnnouncementORM.created_at.desc())
        .all()
    )
    author_ids = [a.created_by for a in items if a.created_by]
    authors_map = {}
    if author_ids:
        users = db.query(User).filter(User.id.in_(author_ids)).all()
        authors_map = {u.id: u.username for u in users}

    return [
        Announcement(
            id=a.id,
            title=a.title,
            content=a.content,
            excerpt=a.excerpt,
            media_type=a.media_type or "none",
            media_url=a.media_url,
            is_published=bool(a.is_published),
            author=authors_map.get(a.created_by, "Admin") if a.created_by else "Admin",
            created_at=a.created_at,
            updated_at=a.updated_at,
        )
        for a in items
    ]


@app.post("/api/admin/news", response_model=Announcement)
async def create_announcement(
    payload: AnnouncementCreate,
    current_user: User = Depends(get_current_admin_user),
    db: Session = Depends(get_db),
):
    media_type = (payload.media_type or "none").strip().lower()
    if media_type not in {"image", "video", "audio", "none"}:
        raise HTTPException(status_code=400, detail="media_type invalide")

    item = AnnouncementORM(
        title=payload.title.strip(),
        content=payload.content.strip(),
        excerpt=(payload.excerpt or "").strip() or None,
        media_type=media_type,
        media_url=(payload.media_url or "").strip() or None,
        is_published=payload.is_published,
        created_by=current_user.id,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return Announcement(
        id=item.id,
        title=item.title,
        content=item.content,
        excerpt=item.excerpt,
        media_type=item.media_type or "none",
        media_url=item.media_url,
        is_published=bool(item.is_published),
        author=current_user.username,
        created_at=item.created_at,
        updated_at=item.updated_at,
    )


@app.put("/api/admin/news/{announcement_id}", response_model=Announcement)
async def update_announcement(
    announcement_id: int,
    payload: AnnouncementUpdate,
    current_user: User = Depends(get_current_admin_user),
    db: Session = Depends(get_db),
):
    item = db.query(AnnouncementORM).filter(AnnouncementORM.id == announcement_id).first()
    if not item:
        raise HTTPException(status_code=404, detail="Annonce introuvable")

    if payload.title is not None:
        item.title = payload.title.strip()
    if payload.content is not None:
        item.content = payload.content.strip()
    if payload.excerpt is not None:
        item.excerpt = payload.excerpt.strip() or None
    if payload.media_type is not None:
        media_type = payload.media_type.strip().lower()
        if media_type not in {"image", "video", "audio", "none"}:
            raise HTTPException(status_code=400, detail="media_type invalide")
        item.media_type = media_type
    if payload.media_url is not None:
        item.media_url = payload.media_url.strip() or None
    if payload.is_published is not None:
        item.is_published = payload.is_published

    db.commit()
    db.refresh(item)
    return Announcement(
        id=item.id,
        title=item.title,
        content=item.content,
        excerpt=item.excerpt,
        media_type=item.media_type or "none",
        media_url=item.media_url,
        is_published=bool(item.is_published),
        author=current_user.username,
        created_at=item.created_at,
        updated_at=item.updated_at,
    )


@app.delete("/api/admin/news/{announcement_id}")
async def delete_announcement(
    announcement_id: int,
    current_user: User = Depends(get_current_admin_user),
    db: Session = Depends(get_db),
):
    item = db.query(AnnouncementORM).filter(AnnouncementORM.id == announcement_id).first()
    if not item:
        raise HTTPException(status_code=404, detail="Annonce introuvable")
    db.delete(item)
    db.commit()
    return {"message": "Annonce supprimée"}

# ─── Attack Surface API ──────────────────────────────────────────
@app.get("/api/attack-surface", response_model=List[dict])
async def get_attack_surface_scans(
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db)
):
    """Récupère les scans surface d'attaque (préfixe as_), pas les scans pentest."""
    scans = (
        db.query(AttackSurfaceScan)
        .filter(AttackSurfaceScan.scan_id.like("as_%"))
        .filter(AttackSurfaceScan.user_id == current_user.id)
        .order_by(AttackSurfaceScan.started_at.desc())
        .limit(50)
        .all()
    )
    
    enriched = []
    for scan in scans:
        row = {
            "id": scan.id,
            "scan_id": scan.scan_id,
            "domain": scan.domain,
            "target_domain": scan.domain,
            "status": scan.status,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "result_file": scan.result_file,
            "error": scan.error
        }
        if scan.result_file:
            result_path = BASE_DIR / scan.result_file
            payload = _read_json(result_path, {})
            if payload:
                summary = payload.get("summary")
                if not isinstance(summary, dict):
                    summary = {}
                else:
                    summary = dict(summary)
                ip_map = payload.get("ip_addresses") or {}
                if isinstance(ip_map, dict) and summary.get("total_ips") is None:
                    summary["total_ips"] = len(ip_map)
                row["summary"] = summary
                row["subdomains"] = payload.get("subdomains", [])
                row["ip_addresses"] = ip_map if isinstance(ip_map, dict) else {}
                row["open_ports"] = payload.get("open_ports", [])
                row["technologies"] = payload.get("technologies", [])
        enriched.append(row)
    return enriched


# Ajout du modèle Pydantic pour le body JSON
from pydantic import BaseModel

class AttackSurfaceScanRequest(BaseModel):
    domain: str
    scan_ports: bool = True
    scan_tech: bool = True


class ToolRunRequest(BaseModel):
    tool_slug: str
    target: str


class ToolRunResponse(BaseModel):
    run_id: str
    tool_slug: str
    target: str
    user_id: int
    status: str
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error: Optional[str] = None
    findings_count: int = 0


def _read_json(path: Path, default: Optional[dict] = None) -> dict:
    if not path.exists() or path.stat().st_size == 0:
        return default or {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else (default or {})
    except Exception:
        return default or {}


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def _slugify_domain(domain: str) -> str:
    return domain.replace(".", "_").replace(":", "_")


TOOLS_DIR = BASE_DIR / "Tools"
TOOLS_REPORTS_DIR = BASE_DIR / "data" / "tools" / "reports"

TOOL_SCRIPTS: Dict[str, str] = {
    # Scripts backend "natifs"
    "headers_audit": "headers_audit.py",
    "tls_audit": "tls_audit.py",
    "passive_crawl_audit": "passive_crawl_audit.py",
    "reflection_audit": "reflection_audit.py",
    "subdomain_finder": "subdomain_finder.py",
    "dns_lookup": "dns_lookup.py",
    "technology_lookup": "technology_lookup.py",
    "port_scanner": "port_scanner.py",
    "website_scanner": "website_scanner.py",
    "api_scanner": "api_scanner.py",
    "wordpress_scanner": "wordpress_scanner.py",
    "network_scanner": "network_scanner.py",
    "cloud_scanner": "cloud_scanner.py",
    # Slugs UI -> script défensif associé (mapping précis par outil)
    "website-scanner": "website_scanner.py",
    "api-scanner": "api_scanner.py",
    "wordpress-scanner": "wordpress_scanner.py",
    "ssl-scanner": "tls_audit.py",
    "technology-lookup": "technology_lookup.py",
    "subdomain-finder": "subdomain_finder.py",
    "dns-lookup": "dns_lookup.py",
    "network-scanner": "network_scanner.py",
    "cloud-scanner": "cloud_scanner.py",
    "port-scanner": "port_scanner.py",
}


def _validate_tool_target(raw: str) -> str:
    value = (raw or "").strip()
    if not value:
        raise HTTPException(status_code=400, detail="target requis")
    if len(value) > 2048:
        raise HTTPException(status_code=400, detail="target trop long")
    if "://" not in value:
        value = f"https://{value}"
    parsed = urlparse(value)
    if not parsed.scheme or not parsed.netloc:
        raise HTTPException(status_code=400, detail="target invalide")
    if parsed.scheme not in {"http", "https"}:
        raise HTTPException(status_code=400, detail="seuls http/https sont autorises")
    return value


def _serialize_tool_run_row(row: ToolRunORM) -> ToolRunResponse:
    return ToolRunResponse(
        run_id=row.run_id,
        tool_slug=row.tool_slug,
        target=row.target,
        user_id=int(row.user_id),
        status=row.status,
        created_at=row.created_at,
        started_at=row.started_at,
        completed_at=row.completed_at,
        error=row.error,
        findings_count=int(row.findings_count or 0),
    )


def _run_tool_job(run_id: str, tool_slug: str, target: str) -> None:
    from basedonnee.db import SessionLocal

    db = SessionLocal()
    try:
        db_run = db.query(ToolRunORM).filter(ToolRunORM.run_id == run_id).first()
        if not db_run:
            return

        db_run.status = "running"
        db_run.started_at = datetime.utcnow()
        db.commit()

        script_name = TOOL_SCRIPTS[tool_slug]
        script_path = TOOLS_DIR / script_name
        if not script_path.exists():
            raise RuntimeError(f"Script introuvable: {script_name}")
        db_run.script_name = script_name
        db.commit()

        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"

        proc = subprocess.run(
            [sys.executable, "-X", "utf8", str(script_path), "--target", target],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            cwd=str(BASE_DIR),
            env=env,
        )

        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()

        if proc.returncode != 0:
            db_run = db.query(ToolRunORM).filter(ToolRunORM.run_id == run_id).first()
            if db_run:
                db_run.status = "failed"
                db_run.error = stderr or f"Script failed with exit code {proc.returncode}"
                db_run.completed_at = datetime.utcnow()
                db.commit()
            return

        payload: Dict[str, Any]
        try:
            payload = json.loads(stdout) if stdout else {}
            if not isinstance(payload, dict):
                payload = {"raw_output": stdout}
        except Exception:
            payload = {"raw_output": stdout}

        # Rapport standardisé centralisé pour TOUS les scripts OWASP tools.
        # On ne bloque jamais le run si la génération de rapport échoue.
        try:
            generate_tool_run_reports(
                output_root=TOOLS_REPORTS_DIR,
                run_id=run_id,
                tool_slug=tool_slug,
                target=target,
                payload=payload,
            )
        except Exception:
            pass

        findings_count = int(payload.get("findings_count") or len(payload.get("findings", [])) or 0)
        db_run = db.query(ToolRunORM).filter(ToolRunORM.run_id == run_id).first()
        if db_run:
            db_run.status = "completed"
            db_run.script_name = script_name
            db_run.findings_count = findings_count
            db_run.error = None
            db_run.completed_at = datetime.utcnow()
            db.query(ToolRunFindingORM).filter(ToolRunFindingORM.tool_run_id == db_run.id).delete(synchronize_session=False)
            for f in payload.get("findings", []) if isinstance(payload, dict) else []:
                if not isinstance(f, dict):
                    continue
                db.add(
                    ToolRunFindingORM(
                        tool_run_id=db_run.id,
                        severity=str(f.get("severity") or "info"),
                        title=str(f.get("title") or "Finding"),
                        evidence=str(f.get("evidence") or ""),
                        recommendation=str(f.get("recommendation") or ""),
                        cwe=str(f.get("cwe") or "") or None,
                    )
                )
            db.commit()

        owner_id = int(db_run.user_id) if db_run else 0
        owner = db.query(User).filter(User.id == owner_id).first()
        if owner:
            log_action(
                owner,
                "TOOL_SCAN_COMPLETED",
                f"{tool_slug} completed on {target} with {findings_count} finding(s)",
                db,
            )
    except Exception as exc:
        db_run = db.query(ToolRunORM).filter(ToolRunORM.run_id == run_id).first()
        if db_run:
            db_run.status = "failed"
            db_run.error = str(exc)
            db_run.completed_at = datetime.utcnow()
            db.commit()
    finally:
        db.close()


@app.get("/api/tools/catalog")
async def tools_catalog(current_user: User = Depends(get_current_user())):
    """Catalogue des scripts défensifs disponibles."""
    return [
        {
            "slug": "headers_audit",
            "name": "HTTP Security Headers Audit",
            "description": "Vérifie CSP, HSTS, XFO, nosniff et autres en-têtes défensifs.",
            "category": "web",
        },
        {
            "slug": "tls_audit",
            "name": "TLS/SSL Audit",
            "description": "Analyse version TLS, certificat et suites cryptographiques faibles.",
            "category": "tls",
        },
        {
            "slug": "passive_crawl_audit",
            "name": "Passive Crawl Audit",
            "description": "Audit passif HTML/forms/robots pour repérer des expositions potentielles.",
            "category": "surface",
        },
        {
            "slug": "reflection_audit",
            "name": "Reflection Audit",
            "description": "Détection non intrusive de réflexion d'entrée (signal XSS potentiel).",
            "category": "xss",
        },
        {
            "slug": "website-scanner",
            "name": "Website Scanner",
            "description": "Scan web défensif agrégé (headers + crawl + reflection).",
            "category": "web",
        },
        {
            "slug": "api-scanner",
            "name": "API Scanner",
            "description": "Audit API ciblé (CORS, docs exposées, méthodes).",
            "category": "web",
        },
        {
            "slug": "wordpress-scanner",
            "name": "WordPress Scanner",
            "description": "Audit WordPress ciblé (xmlrpc, readme, users endpoint).",
            "category": "web",
        },
        {
            "slug": "ssl-scanner",
            "name": "SSL Scanner",
            "description": "Audit TLS/SSL défensif.",
            "category": "tls",
        },
        {
            "slug": "technology-lookup",
            "name": "Technology Lookup",
            "description": "Fingerprint technologique défensif (headers + HTML signatures).",
            "category": "surface",
        },
        {
            "slug": "subdomain-finder",
            "name": "Subdomain Finder",
            "description": "Découverte de sous-domaines actifs (wordlist défensive).",
            "category": "surface",
        },
        {
            "slug": "dns-lookup",
            "name": "DNS Lookup",
            "description": "Analyse DNS (A/AAAA/MX/TXT/NS/CNAME) et signaux d'hygiène.",
            "category": "surface",
        },
        {
            "slug": "network-scanner",
            "name": "Network Scanner",
            "description": "Analyse réseau safe (top ports + posture TLS).",
            "category": "xss",
        },
        {
            "slug": "cloud-scanner",
            "name": "Cloud Scanner",
            "description": "Audit cloud défensif (empreintes providers + stockage exposé).",
            "category": "xss",
        },
        {
            "slug": "port-scanner",
            "name": "Port Scanner",
            "description": "Scan safe des ports courants et signalement des ports sensibles.",
            "category": "xss",
        },
    ]


@app.post("/api/tools/run", response_model=ToolRunResponse)
async def run_tool_scan(
    payload: ToolRunRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db),
):
    tool_slug = (payload.tool_slug or "").strip().lower()
    if tool_slug not in TOOL_SCRIPTS:
        raise HTTPException(status_code=400, detail="tool_slug invalide")

    target = _validate_tool_target(payload.target)
    run_id = f"tool_{uuid.uuid4().hex[:12]}"
    created_at = datetime.utcnow()

    db_row = ToolRunORM(
        run_id=run_id,
        user_id=int(current_user.id),
        tool_slug=tool_slug,
        target=target,
        status="queued",
        findings_count=0,
        error=None,
        created_at=created_at,
    )
    db.add(db_row)
    db.commit()

    log_action(current_user, "TOOL_SCAN_STARTED", f"{tool_slug} started on {target}", db)
    background_tasks.add_task(_run_tool_job, run_id, tool_slug, target)

    return ToolRunResponse(
        run_id=run_id,
        tool_slug=tool_slug,
        target=target,
        user_id=int(current_user.id),
        status="queued",
        created_at=created_at,
        findings_count=0,
    )


@app.get("/api/tools/runs", response_model=List[ToolRunResponse])
async def list_tool_runs(
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db),
):
    query = db.query(ToolRunORM)
    if not current_user.is_admin:
        query = query.filter(ToolRunORM.user_id == current_user.id)
    db_rows = query.order_by(ToolRunORM.created_at.desc()).all()
    return [_serialize_tool_run_row(r) for r in db_rows]


@app.get("/api/tools/runs/{run_id}", response_model=ToolRunResponse)
async def get_tool_run(
    run_id: str,
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db),
):
    db_row = db.query(ToolRunORM).filter(ToolRunORM.run_id == run_id).first()
    if not db_row:
        raise HTTPException(status_code=404, detail="Tool run introuvable")
    if (not current_user.is_admin) and int(db_row.user_id) != int(current_user.id):
        raise HTTPException(status_code=403, detail="Accès refusé")
    return _serialize_tool_run_row(db_row)


@app.get("/api/tools/runs/{run_id}/output")
async def get_tool_run_output(
    run_id: str,
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db),
):
    db_row = db.query(ToolRunORM).filter(ToolRunORM.run_id == run_id).first()
    if not db_row:
        raise HTTPException(status_code=404, detail="Tool run introuvable")
    if (not current_user.is_admin) and int(db_row.user_id) != int(current_user.id):
        raise HTTPException(status_code=403, detail="Accès refusé")
    findings = (
        db.query(ToolRunFindingORM)
        .filter(ToolRunFindingORM.tool_run_id == db_row.id)
        .all()
    )
    report_json_abs = TOOLS_REPORTS_DIR / f"{run_id}_report.json"
    report_pdf_abs = TOOLS_REPORTS_DIR / f"{run_id}_report.pdf"
    report_json_rel = (
        str(report_json_abs.relative_to(BASE_DIR)).replace("\\", "/")
        if report_json_abs.exists()
        else None
    )
    report_pdf_rel = (
        str(report_pdf_abs.relative_to(BASE_DIR)).replace("\\", "/")
        if report_pdf_abs.exists()
        else None
    )
    return {
        "status": db_row.status,
        "tool_slug": db_row.tool_slug,
        "script_name": db_row.script_name,
        "target": db_row.target,
        "findings": [
            {
                "severity": f.severity,
                "title": f.title,
                "evidence": f.evidence,
                "recommendation": f.recommendation,
                "cwe": f.cwe,
            }
            for f in findings
        ],
        "summary": {
            "total_findings": int(db_row.findings_count or 0),
        },
        "report": {
            "json_file": report_json_rel,
            "pdf_file": report_pdf_rel,
        },
        "error": db_row.error,
    }


def _run_attack_surface_scan_job(scan_id: str, domain: str, scan_ports: bool, scan_tech: bool) -> None:
    """Exécute le scan Attack Surface en arrière-plan et met à jour la BDD."""
    from basedonnee.db import SessionLocal

    db = SessionLocal()
    try:
        scan = db.query(AttackSurfaceScan).filter(AttackSurfaceScan.scan_id == scan_id).first()
        if not scan:
            return

        scan.status = "running"
        db.commit()

        scanner = AttackSurfaceScanner(timeout=5, max_workers=50)
        report = scanner.scan(domain, scan_ports=scan_ports, scan_tech=scan_tech)

        domain_folder = ATTACK_SURFACE_DIR / _slugify_domain(domain)
        domain_folder.mkdir(parents=True, exist_ok=True)
        result_file = f"attack_surface_{scan_id}.json"
        result_path = domain_folder / result_file
        with open(result_path, "w", encoding="utf-8") as f:
            json.dump(report.to_dict(), f, ensure_ascii=False, indent=2)

        scan.status = "completed" if report.status != "error" else "failed"
        scan.completed_at = datetime.now()
        scan.result_file = str(result_path.relative_to(BASE_DIR)).replace("\\", "/")
        scan.error = "; ".join(report.errors) if report.errors else None
        db.commit()
    except Exception as exc:
        scan = db.query(AttackSurfaceScan).filter(AttackSurfaceScan.scan_id == scan_id).first()
        if scan:
            scan.status = "failed"
            scan.completed_at = datetime.now()
            scan.error = str(exc)
            db.commit()
    finally:
        db.close()

@app.post("/api/attack-surface/scan")
async def trigger_attack_surface_scan(
    req: AttackSurfaceScanRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db)
):
    """Lance un scan de surface d'attaque."""
    domain = req.domain.strip().replace("http://", "").replace("https://", "").split("/")[0]
    scan_ports, scan_tech = coerce_attack_surface_options(current_user, req.scan_ports, req.scan_tech)
    if not domain:
        raise HTTPException(status_code=400, detail="Domain is required")

    assert_can_trigger_attack_surface(db, current_user)
    
    scan_id = f"as_{uuid.uuid4().hex[:12]}"
    started_at = datetime.now()
    
    scan = AttackSurfaceScan(
        scan_id=scan_id,
        domain=domain,
        status="queued",
        started_at=started_at,
        completed_at=None,
        result_file=None,
        error=None,
        user_id=current_user.id
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    
    log_action(current_user, "ATTACK_SURFACE_SCAN", f"Started attack surface scan on {domain}", db)

    background_tasks.add_task(
        _run_attack_surface_scan_job,
        scan_id,
        domain,
        scan_ports,
        scan_tech,
    )
    
    return {
        "scan_id": scan_id,
        "status": "queued",
        "domain": domain,
        "started_at": started_at.isoformat(),
        "message": "Attack surface scan started."
    }

@app.delete("/api/attack-surface/{scan_id}")
async def delete_attack_surface_scan(
    scan_id: str,
    current_user: User = Depends(get_current_user()),
    db: Session = Depends(get_db)
):
    """[ADMIN] Supprime un scan de surface d'attaque."""
    scan = db.query(AttackSurfaceScan).filter(
        AttackSurfaceScan.scan_id == scan_id
    ).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if (not current_user.is_admin) and scan.user_id != current_user.id:
        raise HTTPException(status_code=403, detail="You can only delete your own attack-surface scans")

    if scan.result_file:
        result_path = BASE_DIR / scan.result_file
        if result_path.exists():
            result_path.unlink()
    
    db.delete(scan)
    db.commit()
    
    log_action(current_user, "ATTACK_SURFACE_SCAN_DELETED", f"Deleted scan: {scan_id}", db)
    
    return {"message": "Scan deleted successfully"}

# ─── Point d'entrée ──────────────────────────────────────────────
if __name__ == "__main__":
    print(f"[api_server] Lancement du serveur HTTP (port {PORT})…", flush=True)
    uvicorn.run(
        app,
        host=os.getenv("API_HOST", "0.0.0.0"),
        port=PORT,
        proxy_headers=_env_bool("TRUST_PROXY_HEADERS", True),
        forwarded_allow_ips=os.getenv("FORWARDED_ALLOW_IPS", "*"),
    )
