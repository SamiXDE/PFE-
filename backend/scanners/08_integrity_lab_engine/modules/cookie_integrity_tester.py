"""
cookie_integrity_tester.py — Test d'Intégrité des Cookies de Session
CWE-565: Reliance on Cookies without Validation and Integrity Checking
CWE-784: Reliance on Cookies without Validation and Integrity Checking in a Security Decision

Vecteurs testés :
  1. Cookies contenant des données de sécurité modifiables sans invalidation
  2. Cookies de rôle/permissions manipulables
  3. Cookies sans HttpOnly / Secure / SameSite
  4. Cookies de session partagés entre HTTP et HTTPS
  5. Session fixation — réutilisation du même cookie avant/après login
  6. Cookies contenant des décisions de sécurité (authenticated=true, admin=1)
  7. Cookies avec algorithme de signature faible ou prévisible
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from typing import Optional

import requests as req_lib
import urllib3

from core.base_module import BaseModule
from core.result_models import Finding, Severity

urllib3.disable_warnings()


class CookieIntegrityTester(BaseModule):

    NAME        = "cookie_integrity_tester"
    DESCRIPTION = "Test d'intégrité des cookies de session — CWE-565, CWE-784"
    CWE_ID      = "CWE-565"
    VERSION     = "1.0.0"

    _REMEDIATION_SECURITY_COOKIE = (
        "Ne jamais stocker de décisions de sécurité dans des cookies non signés. "
        "Toutes les décisions d'autorisation doivent être effectuées côté serveur "
        "à partir d'une source fiable (BDD de sessions). "
        "Si des données doivent être dans un cookie, les signer avec HMAC-SHA256. "
        "Référence : OWASP Session Management Cheat Sheet, CWE-565."
    )

    _REMEDIATION_SESSION_FIXATION = (
        "Régénérer le session ID après chaque authentification réussie. "
        "Invalider l'ancien session ID. "
        "Ne pas accepter de session IDs soumis dans l'URL. "
        "Référence : OWASP Session Fixation, CWE-384."
    )

    _REMEDIATION_ATTRIBUTES = (
        "Configurer tous les cookies de session avec :\n"
        "  - HttpOnly: true (protège contre le vol via XSS)\n"
        "  - Secure: true (transmission HTTPS uniquement)\n"
        "  - SameSite=Strict ou Lax (protège contre CSRF)\n"
        "  - Path=/ (limiter la portée)\n"
        "  - Expiration appropriée\n"
        "Référence : OWASP Secure Cookie Attribute, CWE-1004."
    )

    def run(self) -> list[Finding]:
        findings: list[Finding] = []

        # ── Phase 1 : Cookies de décision de sécurité ────
        self.log.start(phase="security_decision_cookies")
        findings.extend(self._test_security_decision_cookies())

        # ── Phase 2 : Session Fixation ────────────────────
        self.log.start(phase="session_fixation")
        findings.extend(self._test_session_fixation())

        # ── Phase 3 : Attributs de sécurité ──────────────
        self.log.start(phase="cookie_attributes")
        findings.extend(self._test_cookie_attributes())

        # ── Phase 4 : Prédictibilité du session ID ───────
        self.log.start(phase="session_predictability")
        findings.extend(self._test_session_predictability())

        # ── Phase 5 : Cookie poisoning ────────────────────
        self.log.start(phase="cookie_poisoning")
        findings.extend(self._test_cookie_poisoning())

        # ── Phase 6 : Cookies partagés sous-domaines ─────
        self.log.start(phase="cookie_scope")
        findings.extend(self._test_cookie_scope())

        return findings

    def _make_session(self) -> req_lib.Session:
        s = req_lib.Session()
        s.verify = False
        s.headers.update({"User-Agent": self.config.scan.user_agent})
        return s

    def _login(self, session: req_lib.Session, username: str, password: str) -> Optional[dict]:
        """Login et retourne les données de session (cookies + token)."""
        try:
            resp = session.post(
                self.url("/api/auth/login"),
                json={"username": username, "password": password},
                timeout=self.config.target.timeout,
            )
            if resp.status_code == 200:
                return {
                    "cookies": dict(session.cookies),
                    "token": resp.json().get("token") or resp.json().get("access_token"),
                    "response": resp.json(),
                }
        except Exception as e:
            self.log.error("login_error", error=str(e))
        return None

    # ─────────────────────────────────────────────────────────
    # PHASE 1 : Cookies contenant des décisions de sécurité
    # ─────────────────────────────────────────────────────────

    def _test_security_decision_cookies(self) -> list[Finding]:
        """
        Détecte les cookies contenant des décisions de sécurité
        comme authenticated=true, role=user, admin=0, etc.
        """
        findings: list[Finding] = []

        for cred in self.config.scan.default_credentials[:2]:
            session = self._make_session()
            login_data = self._login(session, cred["username"], cred["password"])

            if not login_data:
                continue

            cookies = login_data["cookies"]
            self.log.success("cookies_for_analysis", user=cred["username"], count=len(cookies))

            for cookie_name, cookie_value in cookies.items():
                security_findings = self._analyze_security_cookie(cookie_name, cookie_value, session)
                findings.extend(security_findings)

        return findings

    def _analyze_security_cookie(
        self, name: str, value: str, session: req_lib.Session
    ) -> list[Finding]:
        """Analyse un cookie pour détecter des patterns de décision de sécurité."""
        findings = []

        # Pattern 1 : Noms de cookies suggérant des décisions de sécurité
        security_name_patterns = {
            r"auth(?:enticated)?":         "authentification",
            r"admin":                      "statut admin",
            r"role":                       "rôle utilisateur",
            r"is_admin":                   "statut admin",
            r"logged[_-]?in":             "statut de connexion",
            r"user[_-]?level":             "niveau utilisateur",
            r"permission":                 "permissions",
            r"access[_-]?level":          "niveau d'accès",
        }

        for pattern, description in security_name_patterns.items():
            if re.search(pattern, name, re.IGNORECASE):
                # Tenter de modifier ce cookie pour escalader les privilèges
                manipulations = self._generate_privilege_escalation_cookies(name, value)

                for manip_name, manip_value in manipulations:
                    new_session = self._make_session()
                    new_session.cookies.set(name, manip_value)

                    try:
                        resp_admin = new_session.get(
                            self.url("/api/admin/users"),
                            timeout=self.config.target.timeout,
                        )
                        resp_me = new_session.get(
                            self.url("/api/auth/me"),
                            timeout=self.config.target.timeout,
                        )

                        admin_access = resp_admin and resp_admin.status_code == 200
                        auth_access  = resp_me and resp_me.status_code == 200

                        if admin_access or auth_access:
                            try:
                                auth_data = resp_me.json() if auth_access else {}
                                auth_str  = json.dumps(auth_data).lower()
                                is_admin  = "admin" in auth_str
                            except (json.JSONDecodeError, TypeError):
                                is_admin = admin_access

                            severity = Severity.CRITICAL if is_admin else Severity.HIGH

                            findings.append(Finding(
                                module_name=self.NAME,
                                severity=severity,
                                title=f"Cookie de décision de sécurité '{name}' manipulable",
                                description=(
                                    f"Le cookie '{name}' (qui contrôle: {description}) "
                                    f"peut être manipulé pour élever les privilèges. "
                                    f"Manipulation '{manip_name}': le serveur a accepté "
                                    f"le cookie modifié et accordé l'accès "
                                    f"{'admin' if is_admin else 'authentifié'}."
                                ),
                                endpoint="/api/auth/me et /api/admin/users",
                                method="GET",
                                parameter=f"Cookie:{name}",
                                evidence=(
                                    f"Cookie original: {name}={value[:30]}...\n"
                                    f"Cookie manipulé ({manip_name}): {name}={manip_value[:30]}...\n"
                                    f"Admin access: {admin_access}\n"
                                    f"Auth access: {auth_access}"
                                ),
                                remediation=self._REMEDIATION_SECURITY_COOKIE,
                                cwe_id=self.CWE_ID,
                                cvss_score=9.8 if is_admin else 7.5,
                                extra={
                                    "cookie": name,
                                    "manipulation": manip_name,
                                    "original_value": value[:20],
                                    "admin_gained": is_admin,
                                }
                            ))
                            break

                    except Exception as e:
                        self.log.error("security_cookie_test_error", error=str(e))

        return findings

    def _generate_privilege_escalation_cookies(
        self, name: str, value: str
    ) -> list[tuple[str, str]]:
        """Génère des valeurs de cookies pour tenter une escalade de privilèges."""
        manipulations = []
        value_lower = value.lower()

        # Manipulation 1 : admin=0 → admin=1
        if value in ("0", "false", "no", "user", "False"):
            replacements = {"0": "1", "false": "true", "False": "True", "no": "yes", "user": "admin"}
            for old, new in replacements.items():
                if value == old or value_lower == old:
                    manipulations.append(("boolean_flip", new))

        # Manipulation 2 : Changer la valeur textuelle → "admin"
        if value.lower() in ("user", "viewer", "member", "standard", "guest", "normal"):
            manipulations.append(("role_to_admin", "admin"))
            manipulations.append(("role_to_superadmin", "superadmin"))

        # Manipulation 3 : Si JSON dans le cookie
        try:
            padding = 4 - (len(value) % 4 % 4)
            decoded = json.loads(base64.b64decode(value + "=" * padding).decode("utf-8"))
            for field in ["role", "is_admin", "admin", "level", "permissions"]:
                if field in decoded:
                    modified = dict(decoded)
                    modified[field] = "admin" if field != "is_admin" else True
                    encoded = base64.b64encode(json.dumps(modified).encode()).decode().rstrip("=")
                    manipulations.append((f"json_{field}_admin", encoded))
                    break
        except Exception:
            pass

        # Manipulation 4 : True/False direct
        if value == "1":
            manipulations.append(("increment", "99"))
        elif len(value) < 20:
            manipulations.append(("admin_literal", "admin"))

        return manipulations[:4]

    # ─────────────────────────────────────────────────────────
    # PHASE 2 : Session Fixation
    # ─────────────────────────────────────────────────────────

    def _test_session_fixation(self) -> list[Finding]:
        """
        Vérifie si les session IDs sont régénérés après authentification.
        """
        findings: list[Finding] = []
        cred = self.config.scan.default_credentials[0] if self.config.scan.default_credentials else None
        if not cred:
            return findings

        try:
            # Étape 1 : Session sans login → récupérer un session ID initial
            session_before = self._make_session()
            resp_init = session_before.get(
                self.url("/"),
                timeout=self.config.target.timeout,
            )
            cookies_before = dict(session_before.cookies)

            # Étape 2 : Login avec la même session
            resp_login = session_before.post(
                self.url("/api/auth/login"),
                json={"username": cred["username"], "password": cred["password"]},
                timeout=self.config.target.timeout,
            )

            if resp_login.status_code != 200:
                return findings

            cookies_after = dict(session_before.cookies)

            # Comparer les session cookies
            session_cookie_names = ["session", "sess", "PHPSESSID", "JSESSIONID", "sessionid"]

            for cookie_name in session_cookie_names:
                if cookie_name in cookies_before and cookie_name in cookies_after:
                    val_before = cookies_before[cookie_name]
                    val_after  = cookies_after[cookie_name]

                    if val_before == val_after:
                        # Session ID identique avant et après login = Session Fixation
                        findings.append(Finding(
                            module_name=self.NAME,
                            severity=Severity.HIGH,
                            title=f"Session Fixation — Session ID non régénéré après login (cookie: '{cookie_name}')",
                            description=(
                                f"Le cookie de session '{cookie_name}' a la même valeur "
                                f"avant et après l'authentification. "
                                f"Un attaquant peut fixer un session ID connu de la victime "
                                f"avant son login et détourner sa session après authentification."
                            ),
                            endpoint="/api/auth/login",
                            method="POST",
                            parameter=f"Cookie:{cookie_name}",
                            evidence=(
                                f"Session avant login: {cookie_name}={val_before[:20]}...\n"
                                f"Session après login: {cookie_name}={val_after[:20]}...\n"
                                f"Valeurs identiques: OUI → Session Fixation possible"
                            ),
                            remediation=self._REMEDIATION_SESSION_FIXATION,
                            cwe_id="CWE-384",
                            cvss_score=8.1,
                            extra={"cookie": cookie_name, "value_changed": False}
                        ))

        except Exception as e:
            self.log.error("session_fixation_test_error", error=str(e))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 3 : Attributs de sécurité des cookies
    # ─────────────────────────────────────────────────────────

    def _test_cookie_attributes(self) -> list[Finding]:
        """Vérifie les attributs HttpOnly, Secure, SameSite sur les cookies de session."""
        findings: list[Finding] = []
        cred = self.config.scan.default_credentials[0] if self.config.scan.default_credentials else None
        if not cred:
            return findings

        try:
            session = self._make_session()
            resp = session.post(
                self.url("/api/auth/login"),
                json={"username": cred["username"], "password": cred["password"]},
                timeout=self.config.target.timeout,
            )

            if resp.status_code != 200:
                return findings

            # Analyser les Set-Cookie headers bruts
            set_cookie_headers = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw, "headers") else []
            if not set_cookie_headers:
                # Fallback: utiliser les headers de réponse
                raw_cookies_str = resp.headers.get("set-cookie", "")
                if raw_cookies_str:
                    set_cookie_headers = [raw_cookies_str]

            for set_cookie in set_cookie_headers:
                cookie_lower = set_cookie.lower()

                # Parser le nom du cookie
                name_part = set_cookie.split(";")[0].strip()
                cookie_name = name_part.split("=")[0].strip() if "=" in name_part else name_part

                missing_attrs = []

                if "httponly" not in cookie_lower:
                    missing_attrs.append("HttpOnly")
                if "secure" not in cookie_lower:
                    missing_attrs.append("Secure")
                if "samesite" not in cookie_lower:
                    missing_attrs.append("SameSite")
                elif "samesite=none" in cookie_lower and "secure" not in cookie_lower:
                    missing_attrs.append("SameSite=None sans Secure")

                if missing_attrs:
                    severity = Severity.HIGH if "HttpOnly" in missing_attrs else Severity.MEDIUM
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=severity,
                        title=f"Cookie '{cookie_name}' — attributs de sécurité manquants: {missing_attrs}",
                        description=(
                            f"Le cookie '{cookie_name}' ne possède pas les attributs de sécurité "
                            f"suivants: {missing_attrs}.\n"
                            f"- HttpOnly manquant → vol du cookie via XSS possible\n"
                            f"- Secure manquant → transmission en HTTP possible\n"
                            f"- SameSite manquant → exposition aux attaques CSRF"
                        ),
                        endpoint="/api/auth/login",
                        method="POST",
                        parameter=f"Set-Cookie:{cookie_name}",
                        evidence=f"Set-Cookie header: {set_cookie[:200]}",
                        remediation=self._REMEDIATION_ATTRIBUTES,
                        cwe_id="CWE-1004" if "HttpOnly" in missing_attrs else "CWE-614",
                        cvss_score=6.5 if severity == Severity.HIGH else 4.3,
                        extra={"cookie": cookie_name, "missing": missing_attrs}
                    ))

        except Exception as e:
            self.log.error("cookie_attributes_test_error", error=str(e))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 4 : Prédictibilité du Session ID
    # ─────────────────────────────────────────────────────────

    def _test_session_predictability(self) -> list[Finding]:
        """
        Collecte plusieurs session IDs et analyse leur entropie/prédictibilité.
        """
        findings: list[Finding] = []
        session_ids = []
        cred = self.config.scan.default_credentials[0] if self.config.scan.default_credentials else None
        if not cred:
            return findings

        # Collecter 5 session IDs
        for _ in range(5):
            session = self._make_session()
            try:
                resp = session.post(
                    self.url("/api/auth/login"),
                    json={"username": cred["username"], "password": cred["password"]},
                    timeout=self.config.target.timeout,
                )
                if resp.status_code == 200:
                    for name, val in session.cookies.items():
                        if any(s in name.lower() for s in ["session", "sess", "token", "auth"]):
                            session_ids.append((name, val))
                            break
            except Exception:
                pass
            time.sleep(0.1)

        if len(session_ids) < 3:
            return findings

        # Analyse 1 : Tous identiques = pas de randomisation
        unique_values = set(v for _, v in session_ids)
        if len(unique_values) == 1:
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.CRITICAL,
                title="Session IDs identiques pour toutes les sessions — pas de randomisation",
                description=(
                    f"Le même session ID est retourné pour {len(session_ids)} sessions différentes. "
                    f"N'importe quel attaquant connaissant la valeur fixe peut usurper toute session."
                ),
                endpoint="/api/auth/login",
                method="POST",
                evidence=f"Session IDs collectés: tous égaux à '{list(unique_values)[0][:30]}...'",
                remediation="Utiliser un générateur de session ID cryptographiquement sûr (os.urandom, secrets.token_hex).",
                cwe_id="CWE-330",
                cvss_score=10.0,
            ))
            return findings

        # Analyse 2 : IDs séquentiels ou très courts
        short_ids = [(n, v) for n, v in session_ids if len(v) < 16]
        if short_ids:
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.HIGH,
                title=f"Session IDs trop courts ({len(short_ids[0][1])} chars) — entropie insuffisante",
                description=(
                    f"Les session IDs ont une longueur de {len(short_ids[0][1])} caractères, "
                    f"ce qui offre une entropie insuffisante. "
                    f"Les session IDs devraient avoir au minimum 128 bits d'entropie (32 chars hex)."
                ),
                endpoint="/api/auth/login",
                method="POST",
                evidence=f"Exemple session ID: {short_ids[0][1][:20]}... (longueur: {len(short_ids[0][1])})",
                remediation="Utiliser des session IDs d'au moins 128 bits (32 chars hex). Référence: OWASP Session Management.",
                cwe_id="CWE-331",
                cvss_score=7.5,
                extra={"sample_length": len(short_ids[0][1])}
            ))

        # Analyse 3 : IDs basés sur le temps (timestamp visible)
        import re as _re
        timestamp_pattern = _re.compile(r'\d{10,13}')  # Unix timestamp
        timestamped = [
            (n, v) for n, v in session_ids
            if timestamp_pattern.search(v)
        ]
        if len(timestamped) >= 2:
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.MEDIUM,
                title="Session IDs potentiellement basés sur timestamp Unix",
                description=(
                    "Les session IDs semblent contenir des timestamps Unix, "
                    "ce qui rend leur prédiction plus facile si d'autres informations sont connues."
                ),
                endpoint="/api/auth/login",
                method="POST",
                evidence=f"IDs avec pattern timestamp: {[v[:20] for _, v in timestamped[:3]]}",
                remediation="Utiliser uniquement des générateurs cryptographiques pour les session IDs.",
                cwe_id="CWE-330",
                cvss_score=5.3,
            ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 5 : Cookie Poisoning
    # ─────────────────────────────────────────────────────────

    def _test_cookie_poisoning(self) -> list[Finding]:
        """
        Tente d'injecter des valeurs malveillantes dans les cookies
        pour détecter des injections (header injection, XSS stocké via cookie).
        """
        findings: list[Finding] = []

        poison_payloads = [
            ("xss_payload",        "<script>alert(1)</script>"),
            ("header_injection",   "admin\r\nX-Injected: true"),
            ("sql_injection",      "' OR '1'='1"),
            ("template_injection", "{{7*7}}"),
            ("path_traversal",     "../../../etc/passwd"),
        ]

        client = self.get_client()

        for payload_name, payload_value in poison_payloads:
            self.report_progress(0, len(poison_payloads), f"Cookie poisoning: {payload_name}")

            import requests as _req
            poison_session = _req.Session()
            poison_session.verify = False

            # Injecter dans divers cookies courants
            for cookie_name in ["session", "user", "lang", "theme", "pref"]:
                poison_session.cookies.set(cookie_name, payload_value)

            try:
                resp = poison_session.get(
                    self.url("/api/auth/me"),
                    timeout=self.config.target.timeout,
                )

                if resp and resp.status_code == 200:
                    resp_text = resp.text

                    # Vérifier si le payload est reflété dans la réponse (XSS potentiel)
                    if payload_value in resp_text and payload_name in ("xss_payload", "template_injection"):
                        findings.append(Finding(
                            module_name=self.NAME,
                            severity=Severity.HIGH,
                            title=f"Cookie poisoning — payload '{payload_name}' reflété dans la réponse",
                            description=(
                                f"La valeur de cookie injectée ('{payload_value[:50]}') "
                                f"est reflétée directement dans la réponse sans sanitisation. "
                                f"Cela peut conduire à des attaques XSS stored ou reflected "
                                f"via poisoning de cookie."
                            ),
                            endpoint="/api/auth/me",
                            method="GET",
                            parameter=f"Cookie:{cookie_name}",
                            evidence=(
                                f"Payload: {payload_value}\n"
                                f"Reflété dans la réponse: OUI\n"
                                f"Extrait de réponse: {resp_text[:200]}"
                            ),
                            remediation=(
                                "Encoder/sanitiser toutes les valeurs de cookies avant de les utiliser dans les réponses. "
                                "Ne jamais refléter directement des valeurs de cookies dans les réponses HTML/JSON."
                            ),
                            cwe_id="CWE-79",
                            cvss_score=7.5,
                            extra={"payload_type": payload_name, "payload": payload_value}
                        ))

            except Exception as e:
                self.log.error("cookie_poisoning_error", error=str(e))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 6 : Portée des cookies (Domain/Path)
    # ─────────────────────────────────────────────────────────

    def _test_cookie_scope(self) -> list[Finding]:
        """
        Vérifie si les cookies ont une portée trop large
        (Domain=. → tous les sous-domaines, Path=/ OK mais Domain trop large).
        """
        findings: list[Finding] = []
        cred = self.config.scan.default_credentials[0] if self.config.scan.default_credentials else None
        if not cred:
            return findings

        try:
            session = self._make_session()
            resp = session.post(
                self.url("/api/auth/login"),
                json={"username": cred["username"], "password": cred["password"]},
                timeout=self.config.target.timeout,
            )

            if resp.status_code != 200:
                return findings

            set_cookie_raw = resp.headers.get("set-cookie", "")

            # Vérifier Domain= trop large
            domain_match = re.search(r'[Dd]omain=([^;,\s]+)', set_cookie_raw)
            if domain_match:
                domain_val = domain_match.group(1)
                # Si Domain commence par "." = tous les sous-domaines
                if domain_val.startswith("."):
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.MEDIUM,
                        title=f"Cookie avec Domain='{domain_val}' — portée trop large (tous les sous-domaines)",
                        description=(
                            f"Le cookie de session a Domain='{domain_val}', "
                            f"ce qui signifie qu'il est envoyé à TOUS les sous-domaines. "
                            f"Un sous-domaine compromis (ex: cdn.domain.com) peut voler ce cookie."
                        ),
                        endpoint="/api/auth/login",
                        method="POST",
                        parameter="Set-Cookie Domain",
                        evidence=f"Set-Cookie: {set_cookie_raw[:150]}",
                        remediation=(
                            "Définir Domain= uniquement au domaine exact nécessaire (sans le point initial). "
                            "Ne pas partager les cookies de session entre sous-domaines."
                        ),
                        cwe_id="CWE-1275",
                        cvss_score=5.3,
                        extra={"domain": domain_val}
                    ))

            # Vérifier Max-Age/Expires trop long
            age_match = re.search(r'Max-Age=(\d+)', set_cookie_raw, re.IGNORECASE)
            if age_match:
                max_age_seconds = int(age_match.group(1))
                max_age_days = max_age_seconds / 86400

                if max_age_days > 30:
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.LOW,
                        title=f"Cookie de session avec durée excessive ({max_age_days:.0f} jours)",
                        description=(
                            f"Le cookie de session a Max-Age={max_age_seconds}s "
                            f"({max_age_days:.0f} jours), une durée excessive. "
                            f"Un cookie volé reste utilisable pendant cette période."
                        ),
                        endpoint="/api/auth/login",
                        method="POST",
                        evidence=f"Max-Age: {max_age_seconds}s = {max_age_days:.0f} jours",
                        remediation=(
                            "Limiter la durée des cookies de session à quelques heures "
                            "ou utiliser des sessions côté serveur avec timeout d'inactivité."
                        ),
                        cwe_id="CWE-613",
                        cvss_score=3.1,
                        extra={"max_age_seconds": max_age_seconds, "max_age_days": max_age_days}
                    ))

        except Exception as e:
            self.log.error("cookie_scope_test_error", error=str(e))

        return findings
