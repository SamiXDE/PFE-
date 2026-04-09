"""
Limites d’abonnement par plan (aligné marketing: Free / Pro / Enterprise).
Les administrateurs ne sont soumis à aucune limite (vérifié via user.is_admin).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime
from typing import Any, Dict, FrozenSet, List, Optional, TYPE_CHECKING

from sqlalchemy import cast, Date, func

if TYPE_CHECKING:
    from sqlalchemy.orm import Session
    from basedonnee.models import User

VALID_PLANS = frozenset({"free", "pro", "enterprise", "business"})


@dataclass(frozen=True)
class PlanLimits:
    max_targets: Optional[int]
    max_pentest_per_day: Optional[int]
    max_attack_surface_per_day: Optional[int]
    allowed_scan_types: Optional[FrozenSet[str]]
    allow_custom_engines: bool
    allow_attack_surface_ports_tech: bool


LIMITS: dict[str, PlanLimits] = {
    "free": PlanLimits(
        max_targets=1,
        max_pentest_per_day=2,
        max_attack_surface_per_day=2,
        allowed_scan_types=frozenset({"quick"}),
        allow_custom_engines=False,
        allow_attack_surface_ports_tech=False,
    ),
    "pro": PlanLimits(
        max_targets=10,
        max_pentest_per_day=None,
        max_attack_surface_per_day=None,
        allowed_scan_types=None,
        allow_custom_engines=True,
        allow_attack_surface_ports_tech=True,
    ),
    "enterprise": PlanLimits(
        max_targets=None,
        max_pentest_per_day=None,
        max_attack_surface_per_day=None,
        allowed_scan_types=None,
        allow_custom_engines=True,
        allow_attack_surface_ports_tech=True,
    ),
    "business": PlanLimits(
        max_targets=None,
        max_pentest_per_day=None,
        max_attack_surface_per_day=None,
        allowed_scan_types=None,
        allow_custom_engines=True,
        allow_attack_surface_ports_tech=True,
    ),
}


def normalize_plan(raw: Optional[str]) -> str:
    p = (raw or "free").strip().lower()
    if p == "business":
        return "business"
    if p in VALID_PLANS:
        return p
    return "free"


def effective_limits(user: "User") -> Optional[PlanLimits]:
    """None = pas de limites (admin)."""
    if getattr(user, "is_admin", False):
        return None
    return LIMITS.get(normalize_plan(getattr(user, "plan", None)), LIMITS["free"])


def _today_server() -> date:
    return datetime.now().date()


def count_user_targets(db: "Session", user_id: int) -> int:
    from basedonnee.models import Target

    return db.query(func.count(Target.id)).filter(Target.user_id == user_id).scalar() or 0


def count_pentest_scans_today(db: "Session", user_id: int) -> int:
    from basedonnee.models import PentestScan

    today = _today_server()
    return (
        db.query(func.count(PentestScan.id))
        .filter(
            PentestScan.user_id == user_id,
            cast(PentestScan.started_at, Date) == today,
        )
        .scalar()
        or 0
    )


def count_attack_surface_scans_today(db: "Session", user_id: int) -> int:
    from basedonnee.models import AttackSurfaceScan

    today = _today_server()
    return (
        db.query(func.count(AttackSurfaceScan.id))
        .filter(
            AttackSurfaceScan.user_id == user_id,
            cast(AttackSurfaceScan.started_at, Date) == today,
        )
        .scalar()
        or 0
    )


def assert_can_create_target(db: "Session", user: "User") -> None:
    from fastapi import HTTPException

    lim = effective_limits(user)
    if lim is None:
        return
    if lim.max_targets is None:
        return
    n = count_user_targets(db, user.id)
    if n >= lim.max_targets:
        raise HTTPException(
            status_code=403,
            detail=f"Limite du plan atteinte : maximum {lim.max_targets} cible(s). Passez à une offre supérieure.",
        )


def assert_can_trigger_pentest_scan(
    db: "Session",
    user: "User",
    scan_type: Optional[str],
    engines: Optional[str],
) -> None:
    from fastapi import HTTPException

    lim = effective_limits(user)
    if lim is None:
        return

    st = (scan_type or "full").strip().lower()
    if lim.allowed_scan_types is not None and st not in lim.allowed_scan_types:
        allowed = ", ".join(sorted(lim.allowed_scan_types))
        raise HTTPException(
            status_code=403,
            detail=f"Votre plan autorise uniquement les types de scan : {allowed}.",
        )

    eng = (engines or "").strip()
    if not lim.allow_custom_engines and eng:
        raise HTTPException(
            status_code=403,
            detail="La sélection de moteurs personnalisés n’est pas disponible sur votre plan.",
        )

    if lim.max_pentest_per_day is not None:
        n = count_pentest_scans_today(db, user.id)
        if n >= lim.max_pentest_per_day:
            raise HTTPException(
                status_code=403,
                detail=f"Quota journalier de scans pentest atteint ({lim.max_pentest_per_day}/jour). Réessayez demain ou changez de plan.",
            )


def coerce_attack_surface_options(user: "User", scan_ports: bool, scan_tech: bool) -> tuple[bool, bool]:
    """Plan Free : désactive ports / tech (scan léger) sans erreur."""
    lim = effective_limits(user)
    if lim is None or lim.allow_attack_surface_ports_tech:
        return scan_ports, scan_tech
    return False, False


def assert_can_trigger_attack_surface(db: "Session", user: "User") -> None:
    from fastapi import HTTPException

    lim = effective_limits(user)
    if lim is None:
        return

    if lim.max_attack_surface_per_day is not None:
        n = count_attack_surface_scans_today(db, user.id)
        if n >= lim.max_attack_surface_per_day:
            raise HTTPException(
                status_code=403,
                detail=f"Quota journalier de scans surface d’attaque atteint ({lim.max_attack_surface_per_day}/jour).",
            )


def plan_usage_as_dict(db: "Session", user: "User") -> Dict[str, Any]:
    """Données d’usage / plafonds pour l’UI (ex. GET /api/me)."""
    if getattr(user, "is_admin", False):
        return {
            "unlimited": True,
            "max_targets": None,
            "targets_count": count_user_targets(db, user.id),
            "max_pentest_per_day": None,
            "pentest_scans_today": count_pentest_scans_today(db, user.id),
            "max_attack_surface_per_day": None,
            "attack_surface_scans_today": count_attack_surface_scans_today(db, user.id),
            "allowed_scan_types": None,
            "allow_custom_engines": True,
            "allow_attack_surface_ports_tech": True,
        }
    lim = LIMITS.get(normalize_plan(getattr(user, "plan", None)), LIMITS["free"])
    allowed: Optional[List[str]] = None
    if lim.allowed_scan_types is not None:
        allowed = sorted(lim.allowed_scan_types)
    return {
        "unlimited": False,
        "max_targets": lim.max_targets,
        "targets_count": count_user_targets(db, user.id),
        "max_pentest_per_day": lim.max_pentest_per_day,
        "pentest_scans_today": count_pentest_scans_today(db, user.id),
        "max_attack_surface_per_day": lim.max_attack_surface_per_day,
        "attack_surface_scans_today": count_attack_surface_scans_today(db, user.id),
        "allowed_scan_types": allowed,
        "allow_custom_engines": lim.allow_custom_engines,
        "allow_attack_surface_ports_tech": lim.allow_attack_surface_ports_tech,
    }
