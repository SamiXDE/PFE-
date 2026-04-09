# ============================================================
# BAC-Lab Engine — Module 6 : CSRF Detector
# Fichier: engine/modules/csrf_detector.py
#
# VULNÉRABILITÉ CIBLÉE : Cross-Site Request Forgery (CSRF)
# CWE     : CWE-352 (Cross-Site Request Forgery)
# OWASP   : A01:2025 — Broken Access Control
#
# DESCRIPTION TECHNIQUE :
# Le CSRF exploite la confiance qu'un serveur accorde aux
# navigateurs de ses utilisateurs. Un site malveillant peut
# déclencher des actions au nom d'un utilisateur authentifié.
#
# CONDITIONS pour un CSRF :
#   1. L'action change l'état du serveur (POST/PUT/DELETE)
#   2. L'authentification se fait via cookies (pas header auth)
#   3. Pas de token CSRF dans la requête
#   4. Pas de vérification du header Origin/Referer
#
# EXEMPLE CONCRET :
#   <form action="http://bank.com/transfer" method="POST">
#     <input name="amount" value="10000">
#     <input name="to" value="attacker">
#   </form>
#   <script>document.forms[0].submit()</script>
# ============================================================

from __future__ import annotations

import json

from core.base_module import BaseModule
from core.http_client import HTTPClient
from core.result_models import ScanResult, Severity


class CSRFDetector(BaseModule):
    """
    Détecte les vulnérabilités CSRF sur les endpoints
    qui modifient l'état du serveur.

    Tests réalisés :
    1. Absence de token CSRF dans les formulaires/requêtes
    2. Requêtes sans Origin/Referer acceptées
    3. Requêtes cross-origin acceptées (CORS ouvert + CSRF)
    4. Validation des headers de protection
    5. SameSite cookie attribute
    """

    NAME         = "csrf_detector"
    DISPLAY_NAME = "CSRF Detector"
    DESCRIPTION  = (
        "Détecte les vulnérabilités CSRF en testant les endpoints "
        "qui modifient l'état du serveur sans protection adéquate. "
        "CWE-352 | OWASP A01:2025"
    )

    def run(self) -> ScanResult:
        """Point d'entrée principal du module CSRF."""
        self._start()

        if not self._check_target_reachable():
            self.result.status = "failed"
            return self._finish()

        try:
            # Obtenir un token utilisateur normal
            user_token = self._authenticate_as("alice")

            self.log.info("ÉTAPE 1 — Test des endpoints sans token CSRF")
            self._test_missing_csrf_token(user_token)

            self.log.info("ÉTAPE 2 — Test avec Origin différent")
            self._test_cross_origin_requests(user_token)

            self.log.info("ÉTAPE 3 — Test sans header Origin/Referer")
            self._test_no_origin_header(user_token)

            self.log.info("ÉTAPE 4 — Vérification des cookies SameSite")
            self._check_cookie_samesite()

            self.log.info("ÉTAPE 5 — Test Content-Type bypass")
            self._test_content_type_bypass(user_token)

        except Exception as e:
            self.log.error(f"Erreur dans CSRF Detector: {e}", exc_info=True)
            self.result.add_error(str(e))

        return self._finish()

    # ─── ÉTAPE 1 : Absence de token CSRF ─────────────────────

    def _test_missing_csrf_token(self, token: str | None) -> None:
        """
        Envoie des requêtes modifiantes sans token CSRF.
        Si le serveur accepte → CSRF potentiel.
        """
        csrf_cfg   = self.config.csrf_config
        endpoints  = csrf_cfg.get("state_changing_endpoints", [])

        client = HTTPClient(self.config)
        if token:
            client.set_token(token)

        for ep in endpoints:
            method   = ep.get("method", "POST")
            url      = ep.get("url", "")
            body_str = ep.get("body", "{}")

            if not url:
                continue

            try:
                body = json.loads(body_str) if body_str else {}
            except json.JSONDecodeError:
                body = {}

            try:
                # Envoyer sans X-CSRF-Token header
                if method == "POST":
                    response = client.post(url, json=body)
                elif method == "PUT":
                    response = client.put(url, json=body)
                elif method == "DELETE":
                    response = client.delete(url)
                else:
                    continue

                self._count_request()

                # Analyser la réponse
                csrf_protected = self._is_csrf_protected(response)

                if not csrf_protected and response.status_code in (200, 201, 204):
                    self.add_finding(
                        title=f"CSRF: {method} {url} sans token CSRF accepté",
                        severity=Severity.HIGH,
                        description=(
                            f"L'endpoint {method} {url} accepte des requêtes "
                            f"modifiantes sans token CSRF. Un attaquant peut "
                            f"forcer un utilisateur authentifié à effectuer cette "
                            f"action à son insu via une page web malveillante."
                        ),
                        endpoint=f"{self.target_url}{url}",
                        method=method,
                        evidence=(
                            f"HTTP {response.status_code} sans X-CSRF-Token\n"
                            f"Réponse: {response.text[:300]}"
                        ),
                        remediation=(
                            "Implémenter des tokens CSRF (synchronizer token pattern):\n"
                            "1. Générer un token aléatoire côté serveur\n"
                            "2. Inclure le token dans chaque formulaire/requête\n"
                            "3. Vérifier le token à chaque requête modifiante\n"
                            "Alternative: Utiliser SameSite=Strict sur les cookies d'auth.\n"
                            "Bibliothèque recommandée: csurf (Express) ou django-csrf."
                        ),
                        cwe_id="CWE-352",
                        cvss_score=8.1,
                        request_sample=(
                            f"{method} {url} HTTP/1.1\n"
                            f"Authorization: Bearer <user_token>\n"
                            f"Content-Type: application/json\n"
                            f"# Pas de X-CSRF-Token\n\n"
                            f"{json.dumps(body, indent=2)}"
                        ),
                        response_sample=response.text[:400],
                    )
                elif csrf_protected:
                    self.log.info(f"  ✓ Protégé CSRF: {method} {url}")

            except Exception as e:
                self.log.debug(f"Erreur test CSRF {method} {url}: {e}")

        client.close()

    def _is_csrf_protected(self, response) -> bool:
        """
        Détecte si la réponse indique une protection CSRF active.
        """
        # Status 403 avec message CSRF
        if response.status_code == 403:
            text_lower = response.text.lower()
            if any(keyword in text_lower for keyword in [
                "csrf", "forbidden", "invalid token", "security token",
                "cross-site", "origin mismatch"
            ]):
                return True

        # Header de token CSRF attendu
        csrf_headers = [
            "x-csrf-token",
            "x-xsrf-token",
            "csrf-token",
        ]
        for header in csrf_headers:
            if header in response.headers:
                return True

        return False

    # ─── ÉTAPE 2 : Cross-Origin Requests ─────────────────────

    def _test_cross_origin_requests(self, token: str | None) -> None:
        """
        Simule une requête CSRF provenant d'un site malveillant
        avec un header Origin frauduleux.
        """
        csrf_cfg  = self.config.csrf_config
        endpoints = csrf_cfg.get("state_changing_endpoints", [])

        evil_origins = ["https://evil.com", "https://attacker.lab", "null"]

        client = HTTPClient(self.config)
        if token:
            client.set_token(token)

        for ep in endpoints[:2]:  # Limiter le nombre de tests
            url    = ep.get("url", "")
            method = ep.get("method", "POST")

            for evil_origin in evil_origins:
                try:
                    body_str = ep.get("body", "{}")
                    try:
                        body = json.loads(body_str) if body_str else {}
                    except json.JSONDecodeError:
                        body = {}

                    extra_headers = {
                        "Origin": evil_origin,
                        "Referer": f"{evil_origin}/csrf-attack.html",
                    }

                    if method == "POST":
                        response = client.post(url, json=body, headers=extra_headers)
                    elif method == "PUT":
                        response = client.put(url, json=body, headers=extra_headers)
                    else:
                        continue

                    self._count_request()

                    if response.status_code in (200, 201, 204):
                        self.add_finding(
                            title=f"CSRF: Requête cross-origin depuis '{evil_origin}' acceptée",
                            severity=Severity.HIGH,
                            description=(
                                f"L'endpoint {method} {url} accepte des requêtes "
                                f"provenant de l'origine '{evil_origin}' sans vérification. "
                                f"Un site attaquant peut déclencher cette action."
                            ),
                            endpoint=f"{self.target_url}{url}",
                            method=method,
                            payload_used=f"Origin: {evil_origin}",
                            evidence=(
                                f"HTTP {response.status_code} avec Origin: {evil_origin}\n"
                                f"Réponse: {response.text[:200]}"
                            ),
                            remediation=(
                                "Vérifier le header Origin sur toutes les requêtes modifiantes:\n"
                                "if (!allowedOrigins.includes(req.headers.origin)) {\n"
                                "  return res.status(403).json({error: 'Origin not allowed'});\n"
                                "}"
                            ),
                            cwe_id="CWE-352",
                            cvss_score=7.5,
                        )

                except Exception as e:
                    self.log.debug(f"Erreur cross-origin test {url}: {e}")

        client.close()

    # ─── ÉTAPE 3 : Pas de header Origin/Referer ──────────────

    def _test_no_origin_header(self, token: str | None) -> None:
        """
        Envoie des requêtes sans header Origin ni Referer.
        Un serveur sécurisé peut bloquer ces requêtes ambiguës.
        """
        csrf_cfg  = self.config.csrf_config
        endpoints = csrf_cfg.get("state_changing_endpoints", [])

        client = HTTPClient(self.config)
        if token:
            client.set_token(token)

        for ep in endpoints[:2]:
            url    = ep.get("url", "")
            method = ep.get("method", "POST")

            try:
                body_str = ep.get("body", "{}")
                try:
                    body = json.loads(body_str) if body_str else {}
                except json.JSONDecodeError:
                    body = {}

                # Forcer la suppression des headers Origin et Referer
                no_origin_headers = {
                    "Origin": "",
                    "Referer": "",
                }

                if method == "POST":
                    response = client.post(url, json=body, headers=no_origin_headers)
                elif method == "PUT":
                    response = client.put(url, json=body, headers=no_origin_headers)
                else:
                    continue

                self._count_request()

                if response.status_code in (200, 201, 204):
                    self.add_finding(
                        title=f"CSRF: Requête sans Origin acceptée sur {url}",
                        severity=Severity.MEDIUM,
                        description=(
                            f"L'endpoint {method} {url} accepte des requêtes sans "
                            f"header Origin ou Referer. Cette configuration permet "
                            f"des attaques CSRF depuis des contextes non-navigateur."
                        ),
                        endpoint=f"{self.target_url}{url}",
                        method=method,
                        evidence=f"HTTP {response.status_code} sans Origin ni Referer",
                        remediation=(
                            "Valider la présence et la valeur du header Origin. "
                            "Pour les SPA, s'assurer que les requêtes incluent toujours Origin."
                        ),
                        cwe_id="CWE-352",
                        cvss_score=5.4,
                    )

            except Exception as e:
                self.log.debug(f"Erreur no-origin test {url}: {e}")

        client.close()

    # ─── ÉTAPE 4 : Vérification SameSite Cookie ──────────────

    def _check_cookie_samesite(self) -> None:
        """
        Vérifie l'attribut SameSite des cookies de session.
        SameSite=None sans Secure = CSRF facilitée.
        SameSite absent = comportement navigateur-dépendant.
        """
        try:
            # Obtenir un cookie de session
            login_endpoint = self.config.endpoints.get("login", "/api/auth/login")
            account = self.config.get_account("alice")
            if not account:
                return

            response = self.client.post(
                login_endpoint,
                json={"username": account["username"], "password": account["password"]},
                authenticated=False
            )
            self._count_request()

            # Analyser les Set-Cookie headers
            set_cookie_headers = response.headers.get_list("set-cookie") \
                if hasattr(response.headers, "get_list") \
                else [response.headers.get("set-cookie", "")]

            if not set_cookie_headers or (len(set_cookie_headers) == 1 and not set_cookie_headers[0]):
                self.log.info("  Pas de cookies de session détectés (auth via Bearer token uniquement)")
                return

            for cookie_header in set_cookie_headers:
                if not cookie_header:
                    continue

                cookie_lower = cookie_header.lower()

                # Vérifier SameSite
                has_samesite = "samesite" in cookie_lower
                is_samesite_none = "samesite=none" in cookie_lower
                is_samesite_lax  = "samesite=lax" in cookie_lower
                is_samesite_strict = "samesite=strict" in cookie_lower
                has_secure   = "secure" in cookie_lower
                has_httponly = "httponly" in cookie_lower

                if not has_samesite:
                    self.add_finding(
                        title="Cookie de session sans attribut SameSite",
                        severity=Severity.MEDIUM,
                        description=(
                            "Le cookie de session n'a pas d'attribut SameSite défini. "
                            "Sans SameSite, le cookie est envoyé avec les requêtes "
                            "cross-site, facilitant les attaques CSRF sur les navigateurs anciens."
                        ),
                        endpoint=f"{self.target_url}{login_endpoint}",
                        method="POST",
                        evidence=f"Set-Cookie: {cookie_header[:200]}",
                        remediation=(
                            "Ajouter l'attribut SameSite=Strict ou SameSite=Lax aux cookies de session:\n"
                            "res.cookie('session', token, { sameSite: 'strict', httpOnly: true, secure: true })"
                        ),
                        cwe_id="CWE-1275",
                        cvss_score=5.4,
                    )

                elif is_samesite_none and not has_secure:
                    self.add_finding(
                        title="Cookie SameSite=None sans Secure flag",
                        severity=Severity.HIGH,
                        description=(
                            "Le cookie a SameSite=None mais pas l'attribut Secure. "
                            "Cette combinaison est refusée par les navigateurs modernes "
                            "mais peut être exploitée dans des contextes HTTP."
                        ),
                        endpoint=f"{self.target_url}{login_endpoint}",
                        method="POST",
                        evidence=f"Set-Cookie: {cookie_header[:200]}",
                        remediation=(
                            "Toujours combiner SameSite=None avec Secure. "
                            "Préférer SameSite=Strict pour les applications non cross-site."
                        ),
                        cwe_id="CWE-1275",
                        cvss_score=6.5,
                    )

                if not has_httponly:
                    self.add_finding(
                        title="Cookie de session sans HttpOnly flag",
                        severity=Severity.MEDIUM,
                        description=(
                            "Le cookie de session n'a pas l'attribut HttpOnly. "
                            "Il est accessible via JavaScript (document.cookie), "
                            "le rendant vulnérable au vol via XSS."
                        ),
                        endpoint=f"{self.target_url}{login_endpoint}",
                        method="POST",
                        evidence=f"Set-Cookie: {cookie_header[:200]}",
                        remediation="Ajouter HttpOnly à tous les cookies de session.",
                        cwe_id="CWE-1004",
                        cvss_score=5.4,
                    )

        except Exception as e:
            self.log.debug(f"Erreur check SameSite: {e}")

    # ─── ÉTAPE 5 : Content-Type Bypass ───────────────────────

    def _test_content_type_bypass(self, token: str | None) -> None:
        """
        Certaines protections CSRF ne vérifient que le Content-Type.
        On tente de bypasser avec text/plain (envoyable via form HTML).
        """
        csrf_cfg  = self.config.csrf_config
        endpoints = csrf_cfg.get("state_changing_endpoints", [])

        client = HTTPClient(self.config)
        if token:
            client.set_token(token)

        for ep in endpoints[:2]:
            url    = ep.get("url", "")

            try:
                body_str = ep.get("body", '{"amount": 1}')

                # Envoyer avec Content-Type: text/plain (bypass de certains parsers)
                response = client.post(
                    url,
                    headers={"Content-Type": "text/plain"},
                    data=body_str  # Envoyer comme texte brut
                )
                self._count_request()

                if response.status_code in (200, 201, 204):
                    self.add_finding(
                        title=f"CSRF Content-Type bypass: {url} accepte text/plain",
                        severity=Severity.MEDIUM,
                        description=(
                            f"L'endpoint {url} accepte des données avec Content-Type: text/plain. "
                            f"Un formulaire HTML peut envoyer du text/plain via une balise form, "
                            f"bypassant les restrictions CORS sur application/json."
                        ),
                        endpoint=f"{self.target_url}{url}",
                        method="POST",
                        payload_used=f"Content-Type: text/plain\n{body_str}",
                        evidence=f"HTTP {response.status_code} avec Content-Type: text/plain",
                        remediation=(
                            "Vérifier strictement le Content-Type des requêtes entrantes. "
                            "Rejeter tout Content-Type autre que application/json pour les API REST."
                        ),
                        cwe_id="CWE-352",
                        cvss_score=5.0,
                    )

            except Exception as e:
                self.log.debug(f"Erreur content-type bypass test {url}: {e}")

        client.close()
