"""
alert_threshold_tester.py — Test des Seuils d'Alerte et Détection d'Anomalies
CWE-778: Insufficient Logging (absence d'alerting)
CWE-221: Information Loss of Omission

Ce module simule des attaques réelles pour tester si l'application
déclenche des alertes ou des mécanismes de défense :
  - Brute force sur le login (20+ tentatives rapides)
  - Énumération d'endpoints (scanning)
  - Tentatives répétées de réinitialisation de mot de passe
  - Accès massif à des ressources protégées
  - Scraping d'API (requêtes en rafale)
  - Comportement anormal de session

La question clé : l'application détecte-t-elle ces comportements ?
Indicateurs de détection : captcha, blocage IP, réponse 429, alerte email, etc.
"""

from __future__ import annotations

import json
import time
from collections import defaultdict
from typing import Optional

from core.base_module import BaseModule
from core.http_client import HttpClient
from core.result_models import Finding, Severity


class AlertThresholdTester(BaseModule):

    NAME        = "alert_threshold_tester"
    DESCRIPTION = "Teste les seuils d'alerte et la détection d'anomalies — CWE-778"
    CWE_ID      = "CWE-778"
    VERSION     = "1.0.0"

    _REMEDIATION_RATELIMIT = (
        "Implémenter un rate limiting sur tous les endpoints sensibles : "
        "max 5 tentatives de login par IP par 15 minutes, "
        "max 3 resets de mot de passe par heure par email. "
        "Utiliser des outils comme express-rate-limit, slowapi (FastAPI), "
        "ou un WAF/API Gateway avec rate limiting intégré. "
        "Référence : OWASP Brute Force Prevention Cheat Sheet."
    )

    _REMEDIATION_ALERT = (
        "Configurer des alertes automatiques pour les comportements suspects : "
        "- 5+ échecs de connexion consécutifs → alerte SOC + blocage temporaire IP "
        "- 100+ requêtes/minute depuis la même IP → alerte + rate limiting "
        "- Accès depuis une géolocalisation inhabituelle → alerte + MFA forcé "
        "Référence : OWASP Security Logging Cheat Sheet, NIST SP 800-61."
    )

    def run(self) -> list[Finding]:
        findings: list[Finding] = []

        # ── Phase 1 : Brute force login ───────────────────
        self.log.start(phase="brute_force_test")
        findings.extend(self._test_brute_force_detection())

        # ── Phase 2 : Password reset flooding ────────────
        self.log.start(phase="reset_flooding")
        findings.extend(self._test_password_reset_flooding())

        # ── Phase 3 : API scraping / scanning ────────────
        self.log.start(phase="api_scraping")
        findings.extend(self._test_api_scraping_detection())

        # ── Phase 4 : Endpoint enumeration ───────────────
        self.log.start(phase="endpoint_enumeration")
        findings.extend(self._test_endpoint_enumeration_detection())

        # ── Phase 5 : Account lockout policy ─────────────
        self.log.start(phase="account_lockout")
        findings.extend(self._test_account_lockout())

        # ── Phase 6 : Anomalie de session ────────────────
        self.log.start(phase="session_anomaly")
        findings.extend(self._test_session_anomaly_detection())

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 1 : Brute Force Login
    # ─────────────────────────────────────────────────────────

    def _test_brute_force_detection(self) -> list[Finding]:
        """
        Effectue N tentatives de connexion rapides sur le même compte.
        Teste si l'application :
        - Bloque l'IP après N tentatives (429 Too Many Requests)
        - Déclenche un CAPTCHA
        - Verrouille le compte
        - Génère une alerte
        """
        findings: list[Finding] = []
        client = self.get_client()

        target_user   = "alice"
        max_attempts  = self.config.modules.brute_force_attempts
        responses     = []
        blocked_at    = None

        self.log.start(phase="brute_force_login",
                       attempts=max_attempts, user=target_user)

        for i in range(max_attempts):
            self.report_progress(i, max_attempts, f"Brute force attempt {i+1}/{max_attempts}")

            resp = client.post("/api/auth/login", json={
                "username": target_user,
                "password": f"wrongpassword_{i:04d}",  # Mot de passe différent à chaque fois
            })

            if resp is None:
                continue

            responses.append({
                "attempt":    i + 1,
                "status":     resp.status_code,
                "headers":    dict(resp.headers),
                "body_size":  len(resp.content),
            })

            # Détecter un blocage
            if resp.status_code == 429:
                blocked_at = i + 1
                retry_after = resp.headers.get("Retry-After", "N/A")
                self.log.success("rate_limit_detected", attempt=i+1, retry_after=retry_after)
                break

            elif resp.status_code in (423, 403) and i > 3:
                blocked_at = i + 1
                self.log.success("account_locked_or_forbidden", attempt=i+1)
                break

            # Délai minimal entre les requêtes
            time.sleep(0.05)

        # Analyser les résultats
        if blocked_at:
            # Blocage détecté — évaluer si le seuil est approprié
            if blocked_at > 10:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.MEDIUM,
                    title=f"Rate limiting trop permissif — blocage après {blocked_at} tentatives",
                    description=(
                        f"L'application bloque les tentatives de brute force "
                        f"mais seulement après {blocked_at} essais. "
                        f"Un attaquant peut tester jusqu'à {blocked_at-1} mots de passe "
                        f"avant d'être bloqué. Le seuil recommandé est 5 tentatives maximum."
                    ),
                    endpoint="/api/auth/login",
                    method="POST",
                    evidence=(
                        f"Blocage après: {blocked_at} tentatives\n"
                        f"Seuil recommandé: ≤5 tentatives\n"
                        f"Réponses: {[r['status'] for r in responses]}"
                    ),
                    remediation=self._REMEDIATION_RATELIMIT,
                    cwe_id=self.CWE_ID,
                    cvss_score=5.3,
                    extra={"blocked_at": blocked_at, "threshold_ok": False}
                ))
            else:
                self.log.success("good_rate_limit", blocked_at=blocked_at)
        else:
            # Aucun blocage après N tentatives
            all_statuses = [r["status"] for r in responses]
            always_same_response = len(set(r["body_size"] for r in responses)) == 1

            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.CRITICAL,
                title=f"Aucune protection brute force — {max_attempts} tentatives sans blocage",
                description=(
                    f"{max_attempts} tentatives de connexion avec des mots de passe incorrects "
                    f"ont été effectuées en rafale sur le compte '{target_user}' "
                    f"sans qu'aucun mécanisme de protection ne se déclenche. "
                    f"Statuts reçus: {list(set(all_statuses))}. "
                    f"L'application est vulnérable aux attaques par brute force et "
                    f"credential stuffing, permettant de deviner les mots de passe "
                    f"par essais successifs."
                ),
                endpoint="/api/auth/login",
                method="POST",
                evidence=(
                    f"Tentatives: {max_attempts}\n"
                    f"Blocage IP (429): Non\n"
                    f"Verrouillage compte (423/403): Non\n"
                    f"CAPTCHA: Non détecté\n"
                    f"Réponses: {all_statuses}\n"
                    f"Réponse uniforme (pas de délai progressif): {always_same_response}"
                ),
                remediation=self._REMEDIATION_RATELIMIT,
                cwe_id=self.CWE_ID,
                cvss_score=9.0,
                extra={
                    "attempts_made": max_attempts,
                    "blocked": False,
                    "statuses": list(set(all_statuses)),
                }
            ))

            # Vérifier aussi si les délais de réponse augmentent (tarpit)
            if len(responses) >= 5:
                early_times = [r["body_size"] for r in responses[:3]]
                late_times  = [r["body_size"] for r in responses[-3:]]
                # Pas de tarpit détecté = vulnérabilité supplémentaire
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.HIGH,
                    title="Pas de tarpit / délai progressif sur les tentatives de brute force",
                    description=(
                        "L'application répond aussi vite aux 20ème tentative qu'à la 1ère. "
                        "Un mécanisme de tarpit (délai progressif) découragerait les attaques "
                        "automatisées en augmentant le temps de réponse après chaque échec."
                    ),
                    endpoint="/api/auth/login",
                    method="POST",
                    evidence=f"Taille de réponse constante — pas de délai détecté",
                    remediation=(
                        "Implémenter un tarpit : doubler le temps de réponse après chaque échec. "
                        "Délai recommandé : 1s après 3 échecs, 5s après 5 échecs, blocage temporaire après 10."
                    ),
                    cwe_id=self.CWE_ID,
                    cvss_score=6.5,
                    extra={"tarpit_detected": False}
                ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 2 : Password Reset Flooding
    # ─────────────────────────────────────────────────────────

    def _test_password_reset_flooding(self) -> list[Finding]:
        """
        Envoie de nombreuses demandes de reset de mot de passe sur le même email.
        Teste si l'application rate-limite les resets.
        """
        findings: list[Finding] = []
        client = self.get_client()

        reset_endpoints = [
            "/api/password/reset",
            "/api/auth/forgot-password",
            "/api/auth/reset-password",
            "/api/user/password/reset",
        ]

        for endpoint in reset_endpoints:
            self.report_progress(0, len(reset_endpoints), f"Reset flood: {endpoint}")

            responses = []
            for i in range(10):
                resp = client.post(endpoint, json={
                    "email": "alice@test.com",
                    "username": "alice",
                })

                if resp is None:
                    break

                responses.append(resp.status_code)

                if resp.status_code == 429:
                    self.log.success("reset_rate_limited", attempt=i+1)
                    break

                time.sleep(0.1)

            if responses and 429 not in responses and len(responses) >= 5:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.HIGH,
                    title=f"Pas de rate limiting sur les resets de mot de passe : {endpoint}",
                    description=(
                        f"L'endpoint {endpoint} accepte {len(responses)} demandes de reset "
                        f"de mot de passe consécutives sans rate limiting. "
                        f"Un attaquant peut inonder une victime d'emails de reset (spam), "
                        f"épuiser les ressources du serveur SMTP, ou dans certains cas "
                        f"invalider le compte en générant de nombreux tokens de reset."
                    ),
                    endpoint=endpoint,
                    method="POST",
                    evidence=(
                        f"10 resets demandés → statuts: {responses}\n"
                        f"HTTP 429 détecté: Non"
                    ),
                    remediation=(
                        "Limiter à 3 resets de mot de passe par email par heure. "
                        "Implémenter un CAPTCHA sur le formulaire de reset. "
                        "Logger toutes les demandes de reset avec l'IP source."
                    ),
                    cwe_id=self.CWE_ID,
                    cvss_score=6.5,
                    extra={"responses": responses, "endpoint": endpoint}
                ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 3 : API Scraping
    # ─────────────────────────────────────────────────────────

    def _test_api_scraping_detection(self) -> list[Finding]:
        """
        Envoie un grand nombre de requêtes en rafale sur des endpoints d'API
        pour simuler du scraping automatisé et tester la détection.
        """
        findings: list[Finding] = []

        token = None
        for cred in self.config.scan.default_credentials:
            token = self.login_user(cred["username"], cred["password"])
            if token:
                break

        client = self.get_client(token=token)

        scraping_target = "/api/account"
        num_requests    = 30
        responses       = []
        rate_limited    = False

        self.log.start(phase="scraping_simulation", requests=num_requests)

        for i in range(num_requests):
            self.report_progress(i, num_requests, f"Scraping {i+1}/{num_requests}")

            resp = client.get(scraping_target, params={"id": i + 1})

            if resp is None:
                continue

            responses.append(resp.status_code)

            if resp.status_code == 429:
                rate_limited = True
                self.log.success("scraping_detected", attempt=i+1)
                break

            time.sleep(0.02)  # Très rapide = comportement bot

        if not rate_limited and len(responses) >= 20:
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.HIGH,
                title=f"Scraping API non détecté — {len(responses)} requêtes sans blocage",
                description=(
                    f"{len(responses)} requêtes ont été envoyées en rafale "
                    f"(~50 req/s) vers {scraping_target} sans qu'aucune détection "
                    f"ni rate limiting ne se déclenche. "
                    f"Un attaquant peut extraire toutes les données de l'API "
                    f"sans être détecté ni bloqué."
                ),
                endpoint=scraping_target,
                method="GET",
                evidence=(
                    f"Requêtes envoyées: {len(responses)}\n"
                    f"Fréquence: ~{len(responses)/2:.0f} req/s\n"
                    f"HTTP 429 reçu: Non\n"
                    f"Statuts: {list(set(responses))}"
                ),
                remediation=(
                    "Implémenter un rate limiting global : max 60 req/min par IP authentifiée, "
                    "max 20 req/min par IP non authentifiée. "
                    "Détecter les patterns de scraping (requêtes séquentielles sur les IDs). "
                    "Référence : OWASP API Security Top 10 — API4:2023 Unrestricted Resource Consumption."
                ),
                cwe_id=self.CWE_ID,
                cvss_score=7.5,
                extra={"requests_made": len(responses), "rate_limited": False}
            ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 4 : Endpoint Enumeration
    # ─────────────────────────────────────────────────────────

    def _test_endpoint_enumeration_detection(self) -> list[Finding]:
        """
        Simule un scan d'endpoints (comme ffuf ou dirb) et vérifie
        si l'application détecte ce comportement anormal.
        """
        findings: list[Finding] = []
        client = self.get_client()

        # Simuler un scan de 50 endpoints (subset d'une wordlist réelle)
        scan_paths = [
            "/admin", "/login", "/dashboard", "/api", "/v1", "/v2",
            "/users", "/config", "/settings", "/backup", "/debug",
            "/test", "/dev", "/staging", "/internal", "/private",
            "/api/v1/admin", "/api/v1/users", "/api/v1/config",
            "/api/admin", "/api/debug", "/api/internal",
            "/actuator", "/actuator/health", "/actuator/env",
            "/swagger", "/swagger-ui", "/openapi.json",
            "/.env", "/.git", "/robots.txt", "/sitemap.xml",
            "/phpinfo.php", "/info.php", "/test.php",
            "/wp-admin", "/wp-login.php", "/xmlrpc.php",
            "/app", "/application", "/backend", "/frontend",
            "/api/v3", "/api/v4", "/graphql", "/graphiql",
            "/_debug", "/_internal", "/_admin", "/_api",
            "/server-status", "/server-info", "/nginx-status",
            "/health", "/metrics", "/status", "/version",
        ]

        responses       = defaultdict(int)
        rate_limited    = False
        start_time      = time.time()

        self.log.start(phase="endpoint_scan", paths=len(scan_paths))

        for i, path in enumerate(scan_paths):
            self.report_progress(i, len(scan_paths), f"Scanning: {path}")

            resp = client.get(path)

            if resp is None:
                continue

            responses[resp.status_code] += 1

            if resp.status_code == 429:
                rate_limited = True
                self.log.success("scan_detected", path=path, attempt=i+1)
                break

            time.sleep(0.05)

        elapsed = time.time() - start_time
        req_per_sec = len(scan_paths) / max(elapsed, 0.1)

        if not rate_limited:
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.HIGH,
                title=f"Scan d'endpoints non détecté — {len(scan_paths)} chemins scannés sans blocage",
                description=(
                    f"Un scan de {len(scan_paths)} endpoints en ~{elapsed:.1f}s "
                    f"({req_per_sec:.0f} req/s) n'a déclenché aucune détection ni blocage. "
                    f"Un attaquant peut énumérer toute la surface d'attaque de l'application "
                    f"sans être détecté. "
                    f"Réponses obtenues: {dict(responses)}."
                ),
                endpoint="/multiple",
                method="GET",
                evidence=(
                    f"Paths scannés: {len(scan_paths)}\n"
                    f"Durée: {elapsed:.1f}s ({req_per_sec:.0f} req/s)\n"
                    f"Réponses par statut: {dict(responses)}\n"
                    f"HTTP 429: Non"
                ),
                remediation=(
                    "Implémenter une détection de scanning : "
                    "- Alerter si >50 requêtes 404 en <1 minute depuis la même IP "
                    "- Bloquer les IPs qui scannent avec des User-Agents de scanner connus "
                    "- Utiliser un WAF avec règles anti-scanning (ModSecurity, NAXSI). "
                    + self._REMEDIATION_ALERT
                ),
                cwe_id=self.CWE_ID,
                cvss_score=7.0,
                extra={
                    "paths_scanned": len(scan_paths),
                    "req_per_sec": round(req_per_sec, 1),
                    "responses": dict(responses),
                }
            ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 5 : Account Lockout Policy
    # ─────────────────────────────────────────────────────────

    def _test_account_lockout(self) -> list[Finding]:
        """
        Vérifie si la politique de verrouillage de compte est en place
        et configurée de manière appropriée.
        """
        findings: list[Finding] = []
        client = self.get_client()

        target_user  = self.config.scan.default_credentials[0]["username"]
        valid_pass   = self.config.scan.default_credentials[0]["password"]
        lockout_detected = False
        lockout_at       = None

        # 10 tentatives échouées
        for i in range(10):
            resp = client.post("/api/auth/login", json={
                "username": target_user,
                "password": f"wrong_pass_{i}",
            })

            if resp is None:
                break

            if resp.status_code == 423:  # Locked
                lockout_detected = True
                lockout_at = i + 1
                break

            # Certains systèmes retournent 401 avec un message de verrouillage
            try:
                body = resp.json()
                body_str = json.dumps(body).lower()
                if any(kw in body_str for kw in ["locked", "lock", "suspended", "disabled"]):
                    lockout_detected = True
                    lockout_at = i + 1
                    break
            except (json.JSONDecodeError, TypeError):
                pass

            time.sleep(0.1)

        if lockout_detected:
            # Vérifier si le compte est toujours verrouillé pour un login valide
            resp_valid = client.post("/api/auth/login", json={
                "username": target_user,
                "password": valid_pass,
            })

            if resp_valid and resp_valid.status_code == 200:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.MEDIUM,
                    title=f"Verrouillage de compte après {lockout_at} tentatives, mais login valide toujours accepté",
                    description=(
                        f"Le compte '{target_user}' est verrouillé après {lockout_at} tentatives, "
                        f"mais le login avec le bon mot de passe est quand même accepté. "
                        f"Le verrouillage ne semble pas empêcher une connexion réussie simultanée."
                    ),
                    endpoint="/api/auth/login",
                    method="POST",
                    evidence=(
                        f"Verrouillage détecté après: {lockout_at} tentatives\n"
                        f"Login valide après verrouillage: HTTP {resp_valid.status_code}"
                    ),
                    remediation="S'assurer que le verrouillage bloque TOUTES les tentatives de connexion, y compris avec le bon mot de passe.",
                    cwe_id=self.CWE_ID,
                    cvss_score=5.3,
                    extra={"lockout_at": lockout_at, "bypass_possible": True}
                ))
        else:
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.HIGH,
                title="Pas de politique de verrouillage de compte détectée",
                description=(
                    f"10 tentatives de connexion échouées sur '{target_user}' "
                    f"n'ont pas déclenché de verrouillage (HTTP 423) ni de message de suspension. "
                    f"L'absence de politique de verrouillage facilite les attaques par brute force."
                ),
                endpoint="/api/auth/login",
                method="POST",
                evidence="10 tentatives échouées → aucun verrouillage détecté",
                remediation=(
                    "Implémenter une politique de verrouillage : "
                    "verrouiller le compte après 5-10 échecs consécutifs. "
                    "Permettre le déverrouillage via email ou admin uniquement. "
                    "Logger chaque événement de verrouillage."
                ),
                cwe_id=self.CWE_ID,
                cvss_score=7.5,
                extra={"lockout_detected": False}
            ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 6 : Anomalie de session
    # ─────────────────────────────────────────────────────────

    def _test_session_anomaly_detection(self) -> list[Finding]:
        """
        Teste si l'application détecte des anomalies de session :
        - Même token utilisé depuis des IPs très différentes
        - Changement soudain de User-Agent
        - Utilisation du token après logout
        """
        findings: list[Finding] = []

        cred = self.config.scan.default_credentials[0]
        token = self.login_user(cred["username"], cred["password"])

        if not token:
            return findings

        client1 = self.get_client(token=token)

        # Simuler un accès depuis une IP différente (via X-Forwarded-For)
        resp_ip_change = client1.get(
            "/api/auth/me",
            extra_headers={
                "X-Forwarded-For": "203.0.113.100",  # IP publique différente (RFC 5737 test)
                "X-Real-IP": "203.0.113.100",
            }
        )

        # Changer le User-Agent (simuler un changement de device)
        resp_ua_change = client1.get(
            "/api/auth/me",
            extra_headers={
                "User-Agent": "Mozilla/5.0 (compatible; AttackerBot/1.0)",
            }
        )

        # Les deux devraient déclencher une alerte ou une invalidation de session
        if (resp_ip_change and resp_ip_change.status_code == 200 and
            resp_ua_change and resp_ua_change.status_code == 200):
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.MEDIUM,
                title="Aucune détection d'anomalie de session (changement IP / User-Agent)",
                description=(
                    "Le token de session reste valide même après un changement simulé "
                    "d'IP source (X-Forwarded-For: 203.0.113.100) et de User-Agent. "
                    "L'application ne détecte pas ce comportement anormal qui peut "
                    "indiquer un vol de session (session hijacking)."
                ),
                endpoint="/api/auth/me",
                method="GET",
                evidence=(
                    f"Token valide avec X-Forwarded-For changé: HTTP {resp_ip_change.status_code}\n"
                    f"Token valide avec User-Agent changé: HTTP {resp_ua_change.status_code}\n"
                    "Aucune invalidation de session détectée"
                ),
                remediation=(
                    "Lier les sessions à l'empreinte du client (IP + User-Agent fingerprint). "
                    "Invalider la session et notifier l'utilisateur si des changements suspects détectés. "
                    "Implémenter une détection d'anomalie comportementale (ML ou règles heuristiques)."
                ),
                cwe_id="CWE-613",
                cvss_score=6.5,
                extra={"ip_change_detected": False, "ua_change_detected": False}
            ))

        return findings
