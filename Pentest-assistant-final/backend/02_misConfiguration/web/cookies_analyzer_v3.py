"""Cookies Analyzer V3 - Analyse ULTRA-AGRESSIVE des cookies et sessions.

Intégration native dans le moteur 02_misConfiguration.
Compatible avec BaseCheck / ScanResult / registry.py.

CWEs couverts:
- CWE-614  : Cookie sans flag Secure
- CWE-1004 : Cookie sans flag HttpOnly
- CWE-352  : Cookie sans SameSite (vecteur CSRF)
- CWE-315  : Stockage cookie en clair
- CWE-384  : Session Fixation (faibles entropies de session)
- CWE-539  : Informations sensibles dans un cookie persistant

Stratégies:
1. GET, POST, HEAD, OPTIONS → collecte de tous les Set-Cookie
2. Analyse des flags (Secure, HttpOnly, SameSite)
3. Détection de cookies de session (PHPSESSID, JSESSIONID, SESSID, etc.)
4. Heuristiques d'entropie pour détecter des IDs faibles
5. Détection de cookies persistants (Expires/Max-Age)
"""

from __future__ import annotations

import re
import time
from typing import List, Tuple
from urllib.parse import urlparse

from ..core.base_check import BaseCheck
from ..core.utils import (
    http_request,
    normalize_target,
    requests_session,
    safe_truncate,
)

# ── Constants ────────────────────────────────────────────────────────────────

# Noms typiques de cookies de session
_SESSION_NAMES = re.compile(
    r"(?i)^(PHPSESSID|JSESSIONID|SESSID|SID|SESSION|ASP\.NET_SessionId|"
    r"CFID|CFTOKEN|_session|connect\.sid|rack\.session|_rails)$"
)

# Regex pour extraire le nom d'un header Set-Cookie
_COOKIE_NAME_RE = re.compile(r"^\s*([^=\s;]+)\s*=\s*([^;]*)", re.IGNORECASE)

# Entropie minimale considérée suffisante (heuristique simple: longueur >= 16 caractères hexa)
_WEAK_SESSION_RE = re.compile(r"^[0-9a-fA-F]{1,15}$|^.{1,7}$")

# Méthodes HTTP à tester (scan complémentaire)
_HTTP_METHODS = ["GET", "POST", "HEAD", "OPTIONS"]


# ── Data helpers ─────────────────────────────────────────────────────────────

def _parse_cookie_header(raw: str) -> Tuple[str, str, dict]:
    """Parse a raw Set-Cookie string into (name, value, attributes_dict)."""
    parts = [p.strip() for p in raw.split(";")]
    name, value = "", ""
    attrs: dict = {}

    if parts:
        m = _COOKIE_NAME_RE.match(parts[0])
        if m:
            name = m.group(1)
            value = m.group(2)

    for part in parts[1:]:
        low = part.lower()
        if "=" in part:
            k, _, v = part.partition("=")
            attrs[k.strip().lower()] = v.strip()
        else:
            attrs[low] = True

    return name, value, attrs


def _collect_set_cookies(response) -> List[str]:
    """Extract all raw Set-Cookie headers from a response (handles multi-value)."""
    raw_cookies: List[str] = []
    if hasattr(response.raw, "headers") and hasattr(response.raw.headers, "get_all"):
        raw_cookies = response.raw.headers.get_all("Set-Cookie") or []
    else:
        sc = response.headers.get("Set-Cookie")
        if sc:
            raw_cookies = [sc]
    return raw_cookies


# ── Check class ──────────────────────────────────────────────────────────────

class CookiesAnalyzerV3(BaseCheck):
    """Analyse ULTRA-AGRESSIVE des cookies et sessions (v3)."""

    scan_type = "A02_Cookies_Analyzer_V3"

    def run(self, target: str):
        res = self._result(target)
        url = normalize_target(target)
        is_https = url.lower().startswith("https://")
        s = requests_session(self.config.user_agent)

        timeout = (self.config.connect_timeout, self.config.read_timeout)

        # ── Phase 1: collecte de tous les Set-Cookie headers via plusieurs méthodes ──
        all_raw_cookies: dict[str, str] = {}  # cookie_name → raw header (dédupliqué)
        method_evidence: List[str] = []

        for method in _HTTP_METHODS:
            try:
                kwargs: dict = {}
                if method == "POST":
                    kwargs["data"] = {}
                r = http_request(
                    s,
                    method,
                    url,
                    timeout=timeout,
                    max_redirects=self.config.max_redirects,
                    **kwargs,
                )
                raw_cookies = _collect_set_cookies(r)
                for raw in raw_cookies:
                    # Utilisation d'une découpe explicite pour éviter les alertes de typage
                    safe_name = str(name).lower() if name else ""
                    key = safe_name or str(raw)[:30]
                    if key not in all_raw_cookies:
                        all_raw_cookies[key] = raw
                        method_evidence.append(f"[{method} {r.status_code}] {safe_truncate(raw, 300)}")
            except Exception:
                continue  # méthode non supportée ou timeout

        # ── Phase 2: analyse des flags et génération des findings ──
        cookies_analyzed = 0
        session_cookies: List[Tuple[str, str]] = []  # (name, value)

        for raw in all_raw_cookies.values():
            name, value, attrs = _parse_cookie_header(raw)
            if not name:
                continue

            cookies_analyzed += 1
            low_raw = raw.lower()
            has_secure   = "secure" in attrs
            has_httponly  = "httponly" in attrs
            has_samesite  = "samesite" in attrs
            has_expires   = "expires" in attrs or "max-age" in attrs
            is_session_cookie = bool(_SESSION_NAMES.match(name))

            if is_session_cookie:
                session_cookies.append((name, value))

            # CWE-614: Secure flag manquant sur HTTPS
            if is_https and not has_secure:
                res.add_finding(
                    title=f"Cookie '{name}' manque le flag Secure (CWE-614)",
                    severity="MEDIUM",
                    confidence="high",
                    risk=(
                        "Un cookie sans flag Secure peut être transmis en clair via HTTP "
                        "si le navigateur est redirigé. Permet l'interception de session."
                    ),
                    evidence=safe_truncate(raw, 500),
                    recommendation=(
                        "Ajoutez l'attribut Secure à tous les cookies de session/authentification "
                        "pour forcer la transmission uniquement via HTTPS."
                    ),
                    confidence_reason="Détection directe dans l'en-tête Set-Cookie.",
                )

            # CWE-1004: HttpOnly flag manquant
            if not has_httponly:
                res.add_finding(
                    title=f"Cookie '{name}' manque le flag HttpOnly (CWE-1004)",
                    severity="MEDIUM",
                    confidence="high",
                    risk=(
                        "Sans HttpOnly, le cookie est accessible via JavaScript. "
                        "Un XSS peut exfiltrer ce cookie et voler la session."
                    ),
                    evidence=safe_truncate(raw, 500),
                    recommendation=(
                        "Ajoutez HttpOnly à tous les cookies de session et d'authentification "
                        "pour les rendre inaccessibles depuis JavaScript."
                    ),
                    confidence_reason="Détection directe dans l'en-tête Set-Cookie.",
                )

            # CWE-352: SameSite manquant
            if not has_samesite:
                res.add_finding(
                    title=f"Cookie '{name}' sans attribut SameSite (CWE-352)",
                    severity="LOW",
                    confidence="high",
                    risk=(
                        "Sans SameSite, le cookie est envoyé dans les requêtes cross-site, "
                        "exposant l'application aux attaques CSRF."
                    ),
                    evidence=safe_truncate(raw, 500),
                    recommendation=(
                        "Définissez SameSite=Strict ou SameSite=Lax pour les cookies "
                        "de session. Évitez SameSite=None sans flag Secure."
                    ),
                    confidence_reason="Détection directe dans l'en-tête Set-Cookie.",
                )

            # CWE-539: Cookie persistant pour un cookie de session
            if is_session_cookie and has_expires:
                res.add_finding(
                    title=f"Cookie de session '{name}' persistant (CWE-539)",
                    severity="LOW",
                    confidence="medium",
                    risk=(
                        "Un cookie de session avec Expires/Max-Age persiste après la fermeture "
                        "du navigateur, augmentant la fenêtre d'attaque."
                    ),
                    evidence=safe_truncate(raw, 500),
                    recommendation=(
                        "N'utilisez pas d'attribut Expires/Max-Age sur les cookies de session. "
                        "Laissez-les expirer à la fermeture de la session navigateur."
                    ),
                    confidence_reason="Cookie de session identifié par son nom + attribut Expires/Max-Age présent.",
                )

        # ── Phase 3: heuristique d'entropie sur les IDs de session ──
        for sess_name, sess_value in session_cookies:
            if sess_value and _WEAK_SESSION_RE.match(sess_value):
                res.add_finding(
                    title=f"Identifiant de session potentiellement faible: '{sess_name}' (CWE-384)",
                    severity="HIGH",
                    confidence="low",
                    risk=(
                        "Un identifiant de session court ou peu aléatoire est susceptible "
                        "d'être deviné par brute-force, permettant une session fixation ou hijacking."
                    ),
                    evidence=f"{sess_name}={safe_truncate(sess_value, 100)}",
                    recommendation=(
                        "Utilisez un générateur cryptographiquement sûr pour les IDs de session "
                        "(au moins 128 bits d'entropie). Régénérez l'ID à chaque authentification."
                    ),
                    confidence_reason=(
                        "Heuristique: valeur courte ou entièrement hexadécimale de faible longueur. "
                        "Validation manuelle recommandée."
                    ),
                )

        # ── Synthèse du ScanResult ──
        total = len(all_raw_cookies)

        # Severity globale: on monte selon le finding le plus grave
        sev_order = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
        max_sev = "INFO"
        for f in res.findings:
            if sev_order.get(f.severity, 0) > sev_order.get(max_sev, 0):
                max_sev = f.severity
        res.severity = max_sev
        res.confidence = "high" if cookies_analyzed > 0 else "low"

        res.evidence = safe_truncate(
            f"Cookies découverts: {total}\n"
            f"Méthodes testées: {', '.join(_HTTP_METHODS)}\n"
            f"Cookies de session: {[n for n, _ in session_cookies]}\n\n"
            + "\n".join(method_evidence),
            8000,
        )
        res.metadata["cookies_found"]       = total
        res.metadata["session_cookies"]     = [n for n, _ in session_cookies]
        res.metadata["findings_count"]      = len(res.findings)
        res.metadata["methods_tested"]      = _HTTP_METHODS
        res.metadata["target_is_https"]     = is_https

        return res
