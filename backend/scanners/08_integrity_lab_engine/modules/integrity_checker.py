"""
integrity_checker.py — Vérification de l'Intégrité des Données et du Code
CWE-345: Insufficient Verification of Data Authenticity
CWE-353: Missing Support for Integrity Check
CWE-565: Reliance on Cookies without Validation and Integrity Checking

Vecteurs testés :
  1. Réponses HTTP sans headers d'intégrité (ETag, Content-MD5)
  2. Endpoints d'import de données sans vérification de signature
  3. Manipulation de cookies de session sans signature HMAC
  4. Tokens sans vérification d'intégrité (non-JWT, base64 simple)
  5. Headers de sécurité manquants liés à l'intégrité (CSP, SRI)
  6. Endpoints d'upload de fichiers sans validation de type/intégrité
  7. Données critiques transmises sans protection en transit
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from typing import Optional

from core.base_module import BaseModule
from core.http_client import HttpClient
from core.result_models import Finding, Severity


class IntegrityChecker(BaseModule):

    NAME        = "integrity_checker"
    DESCRIPTION = "Vérifie l'intégrité des données et du code — CWE-345, CWE-353"
    CWE_ID      = "CWE-345"
    VERSION     = "1.0.0"

    _REMEDIATION_COOKIE = (
        "Signer les cookies avec HMAC-SHA256 côté serveur et vérifier la signature à chaque requête. "
        "Utiliser des sessions côté serveur plutôt que des cookies contenant des données. "
        "Si les cookies doivent contenir des données, utiliser un framework de cookie signing "
        "(ex: Flask signed cookies, Express cookie-session avec secret). "
        "Référence : CWE-565, OWASP Session Management Cheat Sheet."
    )

    _REMEDIATION_UPLOAD = (
        "Valider le type MIME des fichiers uploadés côté serveur (pas seulement l'extension). "
        "Calculer et vérifier un hash du fichier avant traitement. "
        "Scanner les fichiers uploadés avec un antivirus/sandbox. "
        "Stocker les uploads hors du webroot. "
        "Référence : OWASP File Upload Cheat Sheet, CWE-434."
    )

    _REMEDIATION_IMPORT = (
        "Vérifier la signature numérique des données importées. "
        "Implémenter un schéma de validation strict pour les données importées. "
        "Utiliser des checksums pour vérifier l'intégrité des fichiers importés. "
        "Référence : CWE-345, CWE-353."
    )

    def run(self) -> list[Finding]:
        findings: list[Finding] = []

        token = self._get_token()

        # ── Phase 1 : Manipulation de cookies ────────────
        self.log.start(phase="cookie_integrity")
        findings.extend(self._test_cookie_integrity(token))

        # ── Phase 2 : Endpoints d'import sans signature ──
        self.log.start(phase="import_integrity")
        findings.extend(self._test_import_endpoints(token))

        # ── Phase 3 : Upload de fichiers ──────────────────
        self.log.start(phase="file_upload")
        findings.extend(self._test_file_upload_integrity(token))

        # ── Phase 4 : Tokens non signés ───────────────────
        self.log.start(phase="unsigned_tokens")
        findings.extend(self._test_unsigned_tokens(token))

        # ── Phase 5 : Headers d'intégrité HTTP ───────────
        self.log.start(phase="http_integrity_headers")
        findings.extend(self._test_http_integrity_headers(token))

        # ── Phase 6 : Données critiques sans protection ──
        self.log.start(phase="critical_data_protection")
        findings.extend(self._test_critical_data_protection(token))

        return findings

    def _get_token(self) -> Optional[str]:
        for cred in self.config.scan.default_credentials:
            t = self.login_user(cred["username"], cred["password"])
            if t:
                return t
        return None

    # ─────────────────────────────────────────────────────────
    # PHASE 1 : Manipulation de cookies sans signature
    # ─────────────────────────────────────────────────────────

    def _test_cookie_integrity(self, token: Optional[str]) -> list[Finding]:
        """
        Teste si des cookies peuvent être modifiés sans être détectés.
        Un cookie sans signature HMAC peut être forgé par un attaquant.
        """
        findings: list[Finding] = []
        import requests as req_lib
        import urllib3
        urllib3.disable_warnings()

        for cred in self.config.scan.default_credentials[:2]:
            try:
                session = req_lib.Session()
                session.verify = False

                # Login pour obtenir les cookies
                resp = session.post(
                    self.url("/api/auth/login"),
                    json={"username": cred["username"], "password": cred["password"]},
                    timeout=self.config.target.timeout,
                )

                if resp.status_code != 200:
                    continue

                original_cookies = dict(session.cookies)
                if not original_cookies:
                    continue

                self.log.success("cookies_obtained", count=len(original_cookies), user=cred["username"])

                # Pour chaque cookie, tenter des manipulations
                for cookie_name, cookie_value in original_cookies.items():
                    manipulations = self._generate_cookie_manipulations(cookie_name, cookie_value)

                    for manip_name, manip_value in manipulations:
                        # Créer une nouvelle session avec le cookie manipulé
                        tampered_session = req_lib.Session()
                        tampered_session.verify = False
                        tampered_session.cookies.set(cookie_name, manip_value)

                        # Tester si le cookie manipulé est accepté
                        resp_tampered = tampered_session.get(
                            self.url("/api/auth/me"),
                            timeout=self.config.target.timeout,
                        )

                        if resp_tampered and resp_tampered.status_code == 200:
                            try:
                                original_user_data = resp.json()
                                tampered_user_data = resp_tampered.json()

                                # Si les données changent avec le cookie manipulé
                                if original_user_data != tampered_user_data:
                                    severity = Severity.CRITICAL
                                    title = f"Cookie '{cookie_name}' manipulable — données modifiées"
                                    desc = (
                                        f"La manipulation du cookie '{cookie_name}' ({manip_name}) "
                                        f"a changé les données de session retournées. "
                                        f"Le serveur n'effectue pas de vérification d'intégrité du cookie."
                                    )
                                else:
                                    severity = Severity.HIGH
                                    title = f"Cookie '{cookie_name}' manipulé accepté par le serveur"
                                    desc = (
                                        f"Le cookie '{cookie_name}' modifié ({manip_name}) "
                                        f"est accepté par le serveur sans être rejeté. "
                                        f"Absence de vérification HMAC sur le cookie."
                                    )

                                findings.append(Finding(
                                    module_name=self.NAME,
                                    severity=severity,
                                    title=title,
                                    description=desc,
                                    endpoint="/api/auth/me",
                                    method="GET",
                                    parameter=f"Cookie:{cookie_name}",
                                    evidence=(
                                        f"Cookie original: {cookie_name}={cookie_value[:30]}...\n"
                                        f"Cookie manipulé ({manip_name}): {cookie_name}={manip_value[:30]}...\n"
                                        f"Statut réponse: HTTP {resp_tampered.status_code}"
                                    ),
                                    remediation=self._REMEDIATION_COOKIE,
                                    cwe_id="CWE-565",
                                    cvss_score=9.1 if severity == Severity.CRITICAL else 7.5,
                                    extra={
                                        "cookie_name": cookie_name,
                                        "manipulation": manip_name,
                                        "data_changed": original_user_data != tampered_user_data,
                                    }
                                ))
                                break  # Un finding par cookie
                            except (json.JSONDecodeError, TypeError):
                                pass

            except Exception as e:
                self.log.error("cookie_integrity_error", error=str(e))

        return findings

    def _generate_cookie_manipulations(
        self, name: str, value: str
    ) -> list[tuple[str, str]]:
        """Génère des variantes manipulées d'un cookie."""
        manipulations = []

        # 1. Modifier un chiffre dans le cookie
        if any(c.isdigit() for c in value):
            for i, c in enumerate(value):
                if c.isdigit():
                    new_val = value[:i] + str((int(c) + 1) % 10) + value[i+1:]
                    manipulations.append(("digit_increment", new_val))
                    break

        # 2. Tenter de décoder base64 et modifier
        try:
            padding = 4 - (len(value) % 4 % 4)
            decoded = base64.b64decode(value + "=" * padding)
            try:
                obj = json.loads(decoded)
                # Modifier role → admin
                for key in ["role", "is_admin", "admin", "userRole"]:
                    if key in obj:
                        obj[key] = "admin" if key not in ("is_admin",) else True
                        new_payload = base64.b64encode(json.dumps(obj).encode()).decode().rstrip("=")
                        manipulations.append(("role_escalation_b64", new_payload))
                        break
            except (json.JSONDecodeError, AttributeError):
                pass
        except Exception:
            pass

        # 3. Inversion de booléen (true → false, 0 → 1)
        if "false" in value.lower():
            manipulations.append(("bool_flip", value.lower().replace("false", "true")))
        elif "true" in value.lower():
            manipulations.append(("bool_flip", value.lower().replace("true", "false")))

        # 4. Append d'un séparateur (poison null byte, etc.)
        manipulations.append(("null_append", value + "%00admin"))

        return manipulations[:3]  # Limiter à 3 manipulations

    # ─────────────────────────────────────────────────────────
    # PHASE 2 : Endpoints d'import
    # ─────────────────────────────────────────────────────────

    def _test_import_endpoints(self, token: Optional[str]) -> list[Finding]:
        """Teste les endpoints d'import de données pour détecter l'absence de vérification d'intégrité."""
        findings: list[Finding] = []
        client = self.get_client(token=token)

        import_endpoints = [
            "/api/import",
            "/api/data/import",
            "/api/batch/import",
            "/api/users/import",
            "/api/config/import",
            "/api/backup/restore",
        ]

        for endpoint in import_endpoints:
            self.report_progress(0, len(import_endpoints), f"Import endpoint: {endpoint}")

            # Test 1 : Import sans signature
            unsigned_payload = json.dumps({
                "version": "1.0",
                "data": [{"id": 1, "role": "admin", "username": "injected_admin"}],
                # Pas de signature ni de hash
            })

            resp = client.post(
                endpoint,
                data=unsigned_payload.encode(),
                headers={"Content-Type": "application/json"},
            )

            if resp and resp.status_code in (200, 201):
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.HIGH,
                    title=f"Endpoint d'import sans vérification d'intégrité : {endpoint}",
                    description=(
                        f"L'endpoint {endpoint} accepte des données importées sans "
                        f"vérifier de signature ou de hash d'intégrité. "
                        f"Un attaquant peut importer des données malveillantes "
                        f"(ex: créer des utilisateurs admin, modifier des données critiques)."
                    ),
                    endpoint=endpoint,
                    method="POST",
                    evidence=(
                        f"Payload importé sans signature → HTTP {resp.status_code}\n"
                        f"Payload: {unsigned_payload[:200]}"
                    ),
                    remediation=self._REMEDIATION_IMPORT,
                    cwe_id=self.CWE_ID,
                    cvss_score=8.1,
                ))

            # Test 2 : Import avec fausse signature
            fake_signed = {
                "version": "1.0",
                "data": [{"id": 1, "role": "admin"}],
                "signature": "fake_signature_abcdef1234567890",
                "checksum": "md5_fake_checksum",
            }

            resp_signed = client.post(endpoint, json=fake_signed)
            if resp_signed and resp_signed.status_code in (200, 201):
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.CRITICAL,
                    title=f"Fausse signature acceptée par {endpoint} — aucune validation de signature",
                    description=(
                        f"L'endpoint {endpoint} accepte un payload avec une signature manifestement "
                        f"fausse ('fake_signature_abcdef...'). "
                        f"Aucune validation de la signature n'est effectuée."
                    ),
                    endpoint=endpoint,
                    method="POST",
                    evidence=f"Signature 'fake_signature_abcdef...' acceptée → HTTP {resp_signed.status_code}",
                    remediation=self._REMEDIATION_IMPORT,
                    cwe_id=self.CWE_ID,
                    cvss_score=9.1,
                ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 3 : Upload de fichiers
    # ─────────────────────────────────────────────────────────

    def _test_file_upload_integrity(self, token: Optional[str]) -> list[Finding]:
        """
        Teste les endpoints d'upload pour détecter :
        - Upload sans validation de type MIME
        - Upload sans checksum
        - Upload de fichiers exécutables (polyglots)
        """
        findings: list[Finding] = []
        client = self.get_client(token=token)

        upload_endpoints = [
            "/api/upload",
            "/api/file/upload",
            "/api/avatar/upload",
            "/api/attachment/upload",
            "/api/document/upload",
        ]

        # Fichier test inoffensif qui ressemble à un JS mais est du texte
        fake_js_content = b"// INTEGRITY-LAB TEST FILE\nconsole.log('test');\n"
        php_disguised   = b"<?php /* INTEGRITY-LAB TEST */ echo 'test'; ?>"

        upload_tests = [
            ("test_script.js",   fake_js_content,  "application/javascript"),
            ("test.php",         php_disguised,     "application/octet-stream"),
            ("test.exe",         b"MZ" + b"\x00" * 10,  "application/octet-stream"),  # PE magic
            ("test.jpg.php",     php_disguised,     "image/jpeg"),   # Double extension
        ]

        for endpoint in upload_endpoints:
            for filename, content, content_type in upload_tests:
                self.report_progress(0, 1, f"Upload test: {filename} → {endpoint}")

                # Simuler un upload multipart
                import io
                files_data = {"file": (filename, io.BytesIO(content), content_type)}

                import requests as req_lib
                try:
                    resp = req_lib.post(
                        self.url(endpoint),
                        files=files_data,
                        headers={"Authorization": f"Bearer {token}"} if token else {},
                        verify=False,
                        timeout=self.config.target.timeout,
                    )

                    if resp.status_code in (200, 201):
                        try:
                            resp_data = resp.json()
                            resp_str  = json.dumps(resp_data)

                            # Si une URL de fichier est retournée = upload accepté
                            if any(k in resp_str.lower() for k in ["url", "path", "filename", "file"]):
                                findings.append(Finding(
                                    module_name=self.NAME,
                                    severity=Severity.HIGH,
                                    title=f"Upload de '{filename}' accepté sans validation d'intégrité",
                                    description=(
                                        f"L'endpoint {endpoint} accepte l'upload de '{filename}' "
                                        f"({'fichier exécutable' if filename.endswith(('.exe', '.php')) else 'script web'}) "
                                        f"sans validation du type réel ni checksum. "
                                        f"Un attaquant peut uploader des fichiers malveillants."
                                    ),
                                    endpoint=endpoint,
                                    method="POST",
                                    parameter="file",
                                    evidence=(
                                        f"Fichier: {filename} (Content-Type: {content_type}) → HTTP {resp.status_code}\n"
                                        f"Réponse: {resp_str[:200]}"
                                    ),
                                    remediation=self._REMEDIATION_UPLOAD,
                                    cwe_id="CWE-434",
                                    cvss_score=8.8,
                                    extra={"filename": filename, "content_type": content_type}
                                ))
                        except Exception:
                            resp_str = resp.text
                except Exception as e:
                    self.log.error("upload_test_error", error=str(e))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 4 : Tokens non signés
    # ─────────────────────────────────────────────────────────

    def _test_unsigned_tokens(self, token: Optional[str]) -> list[Finding]:
        """
        Détecte les tokens qui ne sont pas des JWT signés (juste du base64).
        """
        findings: list[Finding] = []
        if not token:
            return findings

        # Vérifier si c'est un JWT valide (3 parties séparées par .)
        parts = token.split(".")
        if len(parts) == 3:
            # C'est un JWT — vérifier si la signature est vide
            if not parts[2]:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.CRITICAL,
                    title="Token JWT avec signature vide (alg=none utilisé côté serveur)",
                    description=(
                        "Le token retourné par le serveur est un JWT avec une signature vide. "
                        "Le serveur génère lui-même des tokens non signés (alg=none), "
                        "ce qui permet à n'importe qui de forger des tokens valides."
                    ),
                    endpoint="/api/auth/login",
                    method="POST",
                    evidence=f"Token: {token[:50]}... (3ème partie vide)",
                    remediation="Utiliser HS256 ou RS256 avec un secret fort. Ne jamais générer de tokens avec alg=none.",
                    cwe_id="CWE-347",
                    cvss_score=10.0,
                ))
        elif len(parts) == 1:
            # Token simple — tenter de décoder base64
            try:
                padding = 4 - (len(token) % 4 % 4)
                decoded = base64.b64decode(token + "=" * padding)
                try:
                    decoded_obj = json.loads(decoded)
                    # Token JSON non signé
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.CRITICAL,
                        title="Token non signé — simple JSON encodé en base64",
                        description=(
                            f"Le token d'authentification est simplement un objet JSON "
                            f"encodé en base64, sans aucune signature cryptographique. "
                            f"N'importe qui peut modifier le payload et encoder en base64 "
                            f"pour forger un token valide."
                        ),
                        endpoint="/api/auth/login",
                        method="POST",
                        parameter="Authorization",
                        evidence=(
                            f"Token (base64): {token[:50]}...\n"
                            f"Décodé: {json.dumps(decoded_obj)[:200]}\n"
                            f"Pas de signature HMAC ni JWT"
                        ),
                        remediation=(
                            "Utiliser JWT (JSON Web Tokens) avec signature HMAC-SHA256 ou RSA. "
                            "Ne jamais utiliser du base64 simple comme mécanisme d'authentification."
                        ),
                        cwe_id="CWE-345",
                        cvss_score=10.0,
                        extra={"decoded_payload": decoded_obj}
                    ))
                except json.JSONDecodeError:
                    pass
            except Exception:
                pass

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 5 : Headers d'intégrité HTTP
    # ─────────────────────────────────────────────────────────

    def _test_http_integrity_headers(self, token: Optional[str]) -> list[Finding]:
        """Vérifie la présence de headers liés à l'intégrité."""
        findings: list[Finding] = []
        client = self.get_client(token=token)

        critical_endpoints = [
            "/api/auth/login",
            "/api/account",
            "/api/transfer",
        ]

        for endpoint in critical_endpoints:
            resp = client.get(endpoint)
            if resp is None:
                continue

            headers_lower = {k.lower(): v for k, v in resp.headers.items()}

            # Absence de Content-Security-Policy → risque XSS + intégrité du contenu
            if "content-security-policy" not in headers_lower:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.MEDIUM,
                    title=f"CSP (Content-Security-Policy) manquant sur {endpoint}",
                    description=(
                        f"L'endpoint {endpoint} ne retourne pas de header Content-Security-Policy. "
                        f"Sans CSP, le navigateur ne peut pas vérifier l'intégrité des scripts "
                        f"chargés et est vulnérable aux attaques XSS et supply chain."
                    ),
                    endpoint=endpoint,
                    method="GET",
                    evidence="Header Content-Security-Policy absent",
                    remediation=(
                        "Implémenter une politique CSP stricte avec "
                        "script-src 'nonce-...' ou 'sha256-...' pour vérifier l'intégrité des scripts inline."
                    ),
                    cwe_id="CWE-353",
                    cvss_score=5.4,
                ))
                break  # Un seul finding CSP suffit

            # Vérifier si le CSP contient unsafe-inline ou unsafe-eval
            csp_value = headers_lower.get("content-security-policy", "")
            if "'unsafe-inline'" in csp_value or "'unsafe-eval'" in csp_value:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.MEDIUM,
                    title="CSP avec 'unsafe-inline' ou 'unsafe-eval' — protection faible",
                    description=(
                        f"Le CSP utilise 'unsafe-inline' et/ou 'unsafe-eval', "
                        f"ce qui neutralise largement la protection contre les XSS et "
                        f"l'exécution de code non intègre."
                    ),
                    endpoint=endpoint,
                    method="GET",
                    evidence=f"CSP: {csp_value[:200]}",
                    remediation="Supprimer 'unsafe-inline' et 'unsafe-eval'. Utiliser des nonces ou hashes CSP.",
                    cwe_id="CWE-353",
                    cvss_score=4.3,
                    extra={"csp": csp_value[:200]}
                ))
                break

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 6 : Données critiques sans protection
    # ─────────────────────────────────────────────────────────

    def _test_critical_data_protection(self, token: Optional[str]) -> list[Finding]:
        """Vérifie si des données critiques sont transmises sans protection d'intégrité."""
        findings: list[Finding] = []
        client = self.get_client(token=token)

        # Vérifier si l'API utilise HTTP pur (pas HTTPS)
        if self.config.target.base_url.startswith("http://"):
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.HIGH,
                title="API exposée en HTTP pur (sans TLS) — intégrité des données non garantie",
                description=(
                    f"L'API cible ({self.config.target.base_url}) utilise HTTP pur sans TLS. "
                    f"Les données transmises peuvent être interceptées et modifiées en transit "
                    f"(MITM). L'intégrité et la confidentialité des données ne sont pas garanties."
                ),
                endpoint=self.config.target.base_url,
                method="GET",
                evidence=f"URL commence par 'http://' (non chiffré): {self.config.target.base_url}",
                remediation=(
                    "Déployer un certificat TLS (HTTPS) sur tous les endpoints. "
                    "Implémenter HSTS (HTTP Strict Transport Security). "
                    "Rediriger automatiquement HTTP vers HTTPS."
                ),
                cwe_id="CWE-319",
                cvss_score=7.5,
            ))

        # Vérifier si des endpoints sensibles retournent des données sans ETag/versioning
        sensitive_endpoints = ["/api/account", "/api/transfer", "/api/admin/config"]
        for endpoint in sensitive_endpoints:
            resp = client.get(endpoint)
            if resp and resp.status_code == 200:
                headers_lower = {k.lower(): v for k, v in resp.headers.items()}

                # Données financières/critiques sans aucun mécanisme d'intégrité
                if all(h not in headers_lower for h in ["etag", "content-md5", "digest"]):
                    try:
                        data = resp.json()
                        data_str = json.dumps(data)
                        # Si la réponse contient des montants ou données critiques
                        if any(k in data_str.lower() for k in ["balance", "amount", "transfer", "admin"]):
                            findings.append(Finding(
                                module_name=self.NAME,
                                severity=Severity.MEDIUM,
                                title=f"Données critiques sans en-tête d'intégrité : {endpoint}",
                                description=(
                                    f"L'endpoint {endpoint} retourne des données critiques "
                                    f"(financières/admin) sans ETag, Content-MD5 ni Digest. "
                                    f"Un MITM peut modifier la réponse sans être détecté par le client."
                                ),
                                endpoint=endpoint,
                                method="GET",
                                evidence="Aucun header ETag/Content-MD5/Digest sur réponse critique",
                                remediation=(
                                    "Ajouter des headers d'intégrité (ETag, Digest: SHA-256=...) "
                                    "sur les réponses contenant des données critiques. "
                                    "Le client doit vérifier ces valeurs."
                                ),
                                cwe_id="CWE-353",
                                cvss_score=5.3,
                            ))
                            break
                    except (json.JSONDecodeError, TypeError):
                        pass

        return findings
