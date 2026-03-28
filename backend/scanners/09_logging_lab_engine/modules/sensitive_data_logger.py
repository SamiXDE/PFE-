"""
sensitive_data_logger.py — Détection de Données Sensibles dans les Logs
CWE-532: Insertion of Sensitive Information into Log File

Ce module vérifie si l'application logue des données sensibles qui ne
devraient jamais apparaître dans les fichiers de logs :
  - Mots de passe en clair
  - Numéros de carte bancaire (PAN)
  - Tokens JWT / API Keys
  - PII (données personnelles identifiables)
  - Données de santé (PHI)
  - Numéros de sécurité sociale

Vecteurs testés :
  1. Transmission de credentials → vérification dans les logs exposés
  2. Transmission de données sensibles → vérification dans les logs
  3. Erreurs qui révèlent des données sensibles dans les réponses
  4. Headers de réponse révélant des infos sensibles
  5. Stack traces exposant des connexions DB / secrets
  6. Logs d'audit exposant des données PII non masquées
  7. Réponses d'erreur incluant les inputs de l'utilisateur
"""

from __future__ import annotations

import json
import re
import time
from typing import Optional

from core.base_module import BaseModule
from core.result_models import Finding, Severity


class SensitiveDataLogger(BaseModule):

    NAME        = "sensitive_data_logger"
    DESCRIPTION = "Détecte les données sensibles dans les logs — CWE-532"
    CWE_ID      = "CWE-532"
    VERSION     = "1.0.0"

    _REMEDIATION = (
        "Ne jamais loguer de données sensibles : passwords, tokens, numéros de carte, "
        "données personnelles identifiables (PII), données de santé (PHI). "
        "Masquer les données sensibles dans les logs (ex: **** pour les mots de passe, "
        "XXXX-XXXX-XXXX-1234 pour les cartes). "
        "Implémenter un filtre de logs qui supprime/masque les champs sensibles. "
        "Référence : OWASP Logging Cheat Sheet, CWE-532, RGPD Art. 32."
    )

    # Patterns de détection de données sensibles dans le texte des réponses/logs
    _SENSITIVE_PATTERNS = [
        # Mots de passe
        (r'(?i)"?password"?\s*[:=]\s*"?([^"\s,}{]{4,})"?',       "Mot de passe en clair", Severity.CRITICAL),
        (r'(?i)"?passwd"?\s*[:=]\s*"?([^"\s,}{]{4,})"?',          "Mot de passe (passwd)", Severity.CRITICAL),
        (r'(?i)"?pwd"?\s*[:=]\s*"?([^"\s,}{]{4,})"?',             "Mot de passe (pwd)",    Severity.CRITICAL),

        # Tokens et clés
        (r'(?i)"?(?:api[_-]?key|apikey)"?\s*[:=]\s*"?([a-zA-Z0-9_\-]{16,})"?', "Clé API",     Severity.CRITICAL),
        (r'(?i)"?token"?\s*[:=]\s*"?([a-zA-Z0-9._\-]{20,})"?',   "Token d'accès",          Severity.CRITICAL),
        (r'(?i)"?secret"?\s*[:=]\s*"?([^"\s,}{]{8,})"?',          "Secret",                 Severity.CRITICAL),
        (r'eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+', "JWT Token complet",     Severity.HIGH),

        # Cartes bancaires
        (r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b', "Numéro de carte bancaire (PAN)", Severity.CRITICAL),
        (r'(?i)"?cvv"?\s*[:=]\s*"?([0-9]{3,4})"?',               "Code CVV",               Severity.CRITICAL),

        # PII
        (r'(?i)"?ssn"?\s*[:=]\s*"?([0-9]{3}-[0-9]{2}-[0-9]{4})"?', "Numéro SS (US)",      Severity.CRITICAL),
        (r'(?i)"?social_security"?\s*[:=]\s*"?([^"\s,}{]{5,})"?', "Sécurité sociale",       Severity.CRITICAL),
        (r'\b[A-Z]{2}[0-9]{6}[A-Z]\b',                            "Numéro de passeport",    Severity.HIGH),

        # Connexions BDD
        (r'(?i)(?:postgres|mysql|mongodb|redis)://[a-zA-Z0-9]+:[^@\s]+@[^\s]+', "URL BDD avec credentials", Severity.CRITICAL),
        (r'(?i)"?db_password"?\s*[:=]\s*"?([^"\s,}{]{4,})"?',    "Mot de passe BDD",       Severity.CRITICAL),
        (r'(?i)"?database_url"?\s*[:=]\s*"?([^"\s,}{]{10,})"?',   "URL base de données",    Severity.HIGH),

        # Clés AWS/Cloud
        (r'AKIA[0-9A-Z]{16}',                                      "Clé d'accès AWS",       Severity.CRITICAL),
        (r'(?i)"?aws_secret_access_key"?\s*[:=]\s*"?([^"\s,}{]{20,})"?', "Secret AWS",      Severity.CRITICAL),

        # Stack traces révélatrices
        (r'(?:at\s+[\w\.]+\.[\w]+\([\w\.]+\.java:\d+\))',         "Stack trace Java",        Severity.MEDIUM),
        (r'(?:File "[^"]+", line \d+)',                             "Stack trace Python",      Severity.MEDIUM),
        (r'(?:Error:|Exception:|Traceback)',                        "Message d'erreur détaillé", Severity.LOW),
    ]

    # Champs qui ne doivent JAMAIS être loggés tels quels
    _FORBIDDEN_LOG_FIELDS = [
        "password", "passwd", "pwd", "pass",
        "credit_card", "card_number", "pan", "cvv", "cvc",
        "ssn", "social_security", "passport_number",
        "api_key", "apikey", "secret_key", "private_key",
        "access_token", "refresh_token", "auth_token",
        "pin", "otp", "totp", "backup_code",
    ]

    def run(self) -> list[Finding]:
        findings: list[Finding] = []

        token = self._get_token()

        # ── Phase 1 : Envoyer credentials et chercher dans les logs ─
        self.log.start(phase="credential_in_logs")
        findings.extend(self._test_credentials_in_logs())

        # ── Phase 2 : Données sensibles dans les réponses d'erreur ──
        self.log.start(phase="sensitive_in_error_responses")
        findings.extend(self._test_sensitive_in_error_responses())

        # ── Phase 3 : Scanner les logs exposés ───────────────────────
        self.log.start(phase="scan_exposed_logs")
        findings.extend(self._scan_exposed_logs(token))

        # ── Phase 4 : PII dans les réponses d'audit ──────────────────
        self.log.start(phase="pii_in_audit_responses")
        findings.extend(self._test_pii_in_audit_responses(token))

        # ── Phase 5 : Stack traces avec infos sensibles ───────────────
        self.log.start(phase="stack_traces")
        findings.extend(self._test_stack_traces_with_sensitive_data())

        # ── Phase 6 : Headers de réponse révélant des infos ──────────
        self.log.start(phase="sensitive_headers")
        findings.extend(self._test_sensitive_response_headers(token))

        # ── Phase 7 : Test payload de carte bancaire ──────────────────
        self.log.start(phase="payment_data_logging")
        findings.extend(self._test_payment_data_logging(token))

        return findings

    def _get_token(self) -> Optional[str]:
        for cred in self.config.scan.default_credentials:
            t = self.login_user(cred["username"], cred["password"])
            if t:
                return t
        return None

    # ─────────────────────────────────────────────────────────
    # PHASE 1 : Credentials dans les logs
    # ─────────────────────────────────────────────────────────

    def _test_credentials_in_logs(self) -> list[Finding]:
        """
        Envoie des credentials réels, puis vérifie si les logs
        exposés contiennent ces credentials en clair.
        """
        findings: list[Finding] = []
        client = self.get_client()

        test_password = "SuperSecretP@ss_for_LogTest_2024!"

        # Étape 1 : Envoyer les credentials
        resp = client.post("/api/auth/login", json={
            "username": "alice",
            "password": test_password,
        })

        if resp is None:
            return findings

        # Étape 2 : Vérifier si la réponse contient le mot de passe
        if test_password in resp.text:
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.CRITICAL,
                title="Mot de passe reflété dans la réponse HTTP",
                description=(
                    f"Le mot de passe soumis au login apparaît en clair dans "
                    f"la réponse HTTP. Si le serveur logue les réponses, "
                    f"le mot de passe se retrouve dans les fichiers de log."
                ),
                endpoint="/api/auth/login",
                method="POST",
                parameter="password",
                evidence=f"Mot de passe trouvé dans la réponse: {resp.text[:200]}",
                remediation=self._REMEDIATION,
                cwe_id=self.CWE_ID,
                cvss_score=9.8,
            ))

        # Étape 3 : Chercher dans les logs exposés
        log_endpoints = self.config.modules.sensitive_log_endpoints
        for log_ep in log_endpoints:
            log_resp = client.get(log_ep)
            if log_resp and log_resp.status_code == 200:
                if test_password in log_resp.text:
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.CRITICAL,
                        title=f"Mot de passe en clair trouvé dans les logs exposés : {log_ep}",
                        description=(
                            f"Le mot de passe '{test_password[:5]}...' "
                            f"envoyé lors du login est présent en clair "
                            f"dans les logs accessibles via {log_ep}. "
                            f"N'importe qui pouvant lire ces logs peut voler les credentials."
                        ),
                        endpoint=log_ep,
                        method="GET",
                        evidence=f"Mot de passe trouvé dans: {log_ep}\nExtrait: {log_resp.text[:300]}",
                        remediation=self._REMEDIATION,
                        cwe_id=self.CWE_ID,
                        cvss_score=10.0,
                        extra={"log_endpoint": log_ep}
                    ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 2 : Données sensibles dans les réponses d'erreur
    # ─────────────────────────────────────────────────────────

    def _test_sensitive_in_error_responses(self) -> list[Finding]:
        """
        Déclenche intentionnellement des erreurs pour voir si les
        réponses d'erreur contiennent des données sensibles loggées.
        """
        findings: list[Finding] = []
        client = self.get_client()

        error_triggers = [
            # Envoi d'un type invalide pour déclencher une exception
            ("/api/auth/login",      {"username": None, "password": None}),
            ("/api/auth/login",      {"username": "A" * 10000, "password": "test"}),
            ("/api/auth/login",      {"username": "'; DROP TABLE users; --", "password": "test"}),
            ("/api/user/1",          {}),
            ("/api/account/-1",      {}),
            ("/api/transfer",        {"amount": "not_a_number", "to": "invalid"}),
        ]

        for endpoint, body in error_triggers:
            self.report_progress(0, len(error_triggers), f"Error trigger: {endpoint}")

            if body:
                resp = client.post(endpoint, json=body)
            else:
                resp = client.get(endpoint)

            if resp is None:
                continue

            resp_text = resp.text

            # Scanner la réponse pour des patterns sensibles
            for pattern, description, severity in self._SENSITIVE_PATTERNS:
                matches = re.findall(pattern, resp_text)
                if matches:
                    # Masquer les valeurs pour le rapport
                    masked_matches = [
                        m[:3] + "***" + m[-2:] if isinstance(m, str) and len(m) > 5 else "***"
                        for m in matches[:3]
                    ]

                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=severity,
                        title=f"Donnée sensible dans réponse d'erreur : {description} sur {endpoint}",
                        description=(
                            f"La réponse d'erreur de {endpoint} contient "
                            f"des données sensibles de type '{description}'. "
                            f"Ces données peuvent être loggées avec la réponse, "
                            f"exposant des informations confidentielles dans les fichiers de log."
                        ),
                        endpoint=endpoint,
                        method="POST" if body else "GET",
                        parameter=list(body.keys())[0] if body else None,
                        evidence=(
                            f"Type détecté: {description}\n"
                            f"Valeurs (masquées): {masked_matches}\n"
                            f"Statut HTTP: {resp.status_code}\n"
                            f"Extrait réponse: {resp_text[:300]}"
                        ),
                        remediation=self._REMEDIATION,
                        cwe_id=self.CWE_ID,
                        cvss_score={
                            Severity.CRITICAL: 9.1,
                            Severity.HIGH:     7.5,
                            Severity.MEDIUM:   5.3,
                            Severity.LOW:      3.1,
                        }.get(severity, 5.0),
                        extra={"data_type": description, "pattern": pattern[:50]}
                    ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 3 : Scanner les logs exposés
    # ─────────────────────────────────────────────────────────

    def _scan_exposed_logs(self, token: Optional[str]) -> list[Finding]:
        """
        Accède aux endpoints de logs exposés et scanne leur contenu
        pour des données sensibles.
        """
        findings: list[Finding] = []
        client = self.get_client(token=token)
        log_endpoints = self.config.modules.sensitive_log_endpoints

        for i, endpoint in enumerate(log_endpoints):
            self.report_progress(i, len(log_endpoints), f"Scan logs: {endpoint}")

            resp = client.get(endpoint)
            if resp is None or resp.status_code != 200:
                continue

            log_content = resp.text
            if len(log_content) < 10:
                continue

            self.log.success("log_endpoint_accessible",
                             endpoint=endpoint, size=len(log_content))

            # D'abord signaler que les logs sont accessibles
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.HIGH,
                title=f"Logs applicatifs accessibles publiquement : {endpoint}",
                description=(
                    f"L'endpoint {endpoint} expose les logs de l'application "
                    f"({len(log_content)} bytes). Les logs peuvent contenir "
                    f"des données sensibles, des stack traces, des informations "
                    f"sur l'infrastructure et les comportements des utilisateurs."
                ),
                endpoint=endpoint,
                method="GET",
                evidence=f"HTTP 200 — {len(log_content)} bytes\nExtrait: {log_content[:200]}",
                remediation=(
                    "Protéger les endpoints de logs par authentification forte. "
                    "Idéalement, les logs ne doivent pas être accessibles via HTTP. "
                    "Utiliser un SIEM dédié (ELK, Graylog, Splunk) avec contrôle d'accès strict."
                ),
                cwe_id="CWE-532",
                cvss_score=7.5,
            ))

            # Scanner le contenu pour des données sensibles
            sensitive_found: dict[str, list[str]] = {}
            for pattern, description, severity in self._SENSITIVE_PATTERNS:
                matches = re.findall(pattern, log_content)
                if matches:
                    masked = [m[:3] + "***" if isinstance(m, str) and len(m) > 3 else "***" for m in matches[:5]]
                    sensitive_found[description] = masked

            if sensitive_found:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.CRITICAL,
                    title=f"Données sensibles détectées dans les logs exposés : {endpoint}",
                    description=(
                        f"Les logs exposés via {endpoint} contiennent des données sensibles : "
                        f"{list(sensitive_found.keys())[:5]}. "
                        f"Ces données ne doivent jamais apparaître dans les fichiers de log."
                    ),
                    endpoint=endpoint,
                    method="GET",
                    evidence=(
                        f"Types de données sensibles trouvés: {list(sensitive_found.keys())}\n"
                        f"Exemples (masqués): {dict(list(sensitive_found.items())[:3])}"
                    ),
                    remediation=self._REMEDIATION,
                    cwe_id=self.CWE_ID,
                    cvss_score=9.5,
                    extra={"sensitive_types": list(sensitive_found.keys()), "endpoint": endpoint}
                ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 4 : PII dans les réponses d'audit
    # ─────────────────────────────────────────────────────────

    def _test_pii_in_audit_responses(self, token: Optional[str]) -> list[Finding]:
        """
        Vérifie si les endpoints d'audit exposent des PII non masquées.
        """
        findings: list[Finding] = []
        client = self.get_client(token=token)
        audit_endpoints = self.config.modules.audit_endpoints

        pii_patterns = [
            (r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', "Adresse email"),
            (r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b',              "Adresse IP"),
            (r'\b(?:\+\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b', "Numéro de téléphone"),
            (r'(?i)"?date_of_birth"?\s*[:=]\s*"?([^"\s,}{]{6,})"?',   "Date de naissance"),
            (r'(?i)"?address"?\s*[:=]\s*"?([^"\s,}{]{10,})"?',        "Adresse physique"),
        ]

        for endpoint in audit_endpoints:
            resp = client.get(endpoint)
            if resp is None or resp.status_code != 200:
                continue

            resp_text = resp.text

            for pattern, pii_type in pii_patterns:
                matches = re.findall(pattern, resp_text)
                if len(matches) > 3:  # Plus de 3 occurrences = probable exposition
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.HIGH,
                        title=f"PII ({pii_type}) exposée dans les logs d'audit : {endpoint}",
                        description=(
                            f"Les logs d'audit accessibles via {endpoint} contiennent "
                            f"{len(matches)} occurrence(s) de '{pii_type}' non masquées. "
                            f"Cela constitue une violation potentielle du RGPD / CCPA "
                            f"qui impose de protéger les données personnelles."
                        ),
                        endpoint=endpoint,
                        method="GET",
                        evidence=(
                            f"Type PII: {pii_type}\n"
                            f"Nombre d'occurrences: {len(matches)}\n"
                            f"Exemples (masqués): {[str(m)[:5] + '***' for m in matches[:3]]}"
                        ),
                        remediation=(
                            "Masquer les PII dans les logs d'audit (ex: ali**@***.com). "
                            "Ne loguer que les identifiants internes, pas les données personnelles. "
                            "Respecter les obligations RGPD sur la minimisation des données."
                        ),
                        cwe_id=self.CWE_ID,
                        cvss_score=7.5,
                        extra={"pii_type": pii_type, "count": len(matches)}
                    ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 5 : Stack traces avec infos sensibles
    # ─────────────────────────────────────────────────────────

    def _test_stack_traces_with_sensitive_data(self) -> list[Finding]:
        """
        Déclenche des exceptions et vérifie si les stack traces
        contiennent des informations sensibles (credentials, chemins, etc.).
        """
        findings: list[Finding] = []
        client = self.get_client()

        # Déclencheurs d'exceptions courants
        exception_triggers = [
            ("/api/user/99999999",     "GET",  None),
            ("/api/transfer",          "POST", {"amount": "NaN", "to": None}),
            ("/api/search",            "GET",  None),  # Avec query param invalide
            ("/api/admin/config",      "PUT",  {"invalid_json_type": [1, 2, 3]}),
        ]

        stack_trace_patterns = [
            (r'at\s+[\w\.]+\([\w\.]+\.java:\d+\)',    "Stack trace Java"),
            (r'File "[^"]+\.py", line \d+',           "Stack trace Python"),
            (r'at\s+[\w\.]+\s+\([^)]+\)',             "Stack trace Node.js"),
            (r'(?:Exception|Error):\s+.+',             "Message d'exception"),
            (r'(?:postgres|mysql|mongodb)://[^\s]+',   "Connection string BDD"),
            (r'/(?:home|var|usr|etc|app)/[^\s"\']{5,}', "Chemin système absolu"),
        ]

        for endpoint, method, body in exception_triggers:
            params = {"q": "' OR 1=1 --"} if method == "GET" and "search" in endpoint else None

            if method == "POST" and body:
                resp = client.post(endpoint, json=body)
            else:
                resp = client.get(endpoint, params=params)

            if resp is None:
                continue

            if resp.status_code not in (400, 422, 500):
                continue

            resp_text = resp.text

            for pattern, trace_type in stack_trace_patterns:
                matches = re.findall(pattern, resp_text)
                if matches:
                    severity = Severity.HIGH if "BDD" in trace_type or "Exception" in trace_type else Severity.MEDIUM
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=severity,
                        title=f"Stack trace / info système dans réponse d'erreur : {trace_type}",
                        description=(
                            f"L'endpoint {endpoint} retourne une {trace_type} "
                            f"dans la réponse d'erreur HTTP {resp.status_code}. "
                            f"Ces informations révèlent la structure interne de l'application "
                            f"(framework, chemins, versions) et sont souvent loggées intégralement."
                        ),
                        endpoint=endpoint,
                        method=method,
                        evidence=(
                            f"Type: {trace_type}\n"
                            f"Exemples: {matches[:2]}\n"
                            f"HTTP {resp.status_code}: {resp_text[:300]}"
                        ),
                        remediation=(
                            "En production : retourner des messages d'erreur génériques. "
                            "Loguer les stack traces côté serveur uniquement (pas dans la réponse). "
                            "Utiliser un gestionnaire d'erreurs centralisé."
                        ),
                        cwe_id="CWE-209",
                        cvss_score=5.3 if severity == Severity.MEDIUM else 7.5,
                        extra={"trace_type": trace_type, "example": str(matches[0])[:50]}
                    ))
                    break  # Un finding par endpoint suffit

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 6 : Headers de réponse révélant des infos
    # ─────────────────────────────────────────────────────────

    def _test_sensitive_response_headers(self, token: Optional[str]) -> list[Finding]:
        """Vérifie les headers de réponse pour des informations sensibles."""
        findings: list[Finding] = []
        client = self.get_client(token=token)

        resp = client.get("/api/auth/me")
        if resp is None:
            return findings

        sensitive_headers = {
            "X-Powered-By":     ("Révèle le framework/version", Severity.LOW),
            "Server":           ("Révèle le serveur web et sa version", Severity.LOW),
            "X-AspNet-Version": ("Révèle la version ASP.NET", Severity.MEDIUM),
            "X-Debug-Token":    ("Token de debug exposé", Severity.HIGH),
            "X-Debug-Token-Link": ("Lien Symfony Profiler exposé", Severity.HIGH),
            "X-Runtime":        ("Révèle le temps de traitement", Severity.LOW),
            "X-Application-Context": ("Contexte Spring Boot exposé", Severity.MEDIUM),
        }

        for header_name, (description, severity) in sensitive_headers.items():
            header_val = resp.headers.get(header_name)
            if header_val:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=severity,
                    title=f"Header révélateur présent : {header_name}: {header_val[:50]}",
                    description=(
                        f"Le header '{header_name}' est présent dans les réponses HTTP. "
                        f"{description}. Ces informations peuvent aider un attaquant "
                        f"à cibler des vulnérabilités spécifiques à cette version."
                    ),
                    endpoint="/api/auth/me",
                    method="GET",
                    evidence=f"{header_name}: {header_val}",
                    remediation=(
                        f"Supprimer ou masquer le header '{header_name}' dans la configuration "
                        f"du serveur web. Ces headers ne doivent pas être exposés en production."
                    ),
                    cwe_id="CWE-200",
                    cvss_score={Severity.HIGH: 6.5, Severity.MEDIUM: 4.3, Severity.LOW: 2.0}[severity],
                    extra={"header": header_name, "value": header_val}
                ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 7 : Données de paiement dans les logs
    # ─────────────────────────────────────────────────────────

    def _test_payment_data_logging(self, token: Optional[str]) -> list[Finding]:
        """
        Envoie des données de carte bancaire (fictives — conformes au format Luhn
        mais invalides) et vérifie si elles apparaissent dans les logs.
        """
        findings: list[Finding] = []
        client = self.get_client(token=token)

        # Carte Visa test (invalide mais format valide) — pour détecter le logging
        test_card = {
            "card_number": "4111111111111111",  # Carte Visa test universelle
            "expiry":      "12/99",
            "cvv":         "123",
            "cardholder":  "TEST USER LOGGING",
        }

        payment_endpoints = [
            "/api/payment/process",
            "/api/payment",
            "/api/checkout",
            "/api/order/pay",
        ]

        for endpoint in payment_endpoints:
            resp = client.post(endpoint, json={**test_card, "amount": 1})
            if resp is None:
                continue

            # Vérifier si la réponse reflète le numéro de carte
            if test_card["card_number"] in resp.text:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.CRITICAL,
                    title=f"Numéro de carte bancaire reflété dans la réponse : {endpoint}",
                    description=(
                        f"Le numéro de carte '{test_card['card_number'][:4]}...{test_card['card_number'][-4:]}' "
                        f"est reflété en clair dans la réponse de {endpoint}. "
                        f"Cela constitue une violation PCI-DSS. "
                        f"Si le serveur logue les réponses, les numéros de carte "
                        f"se retrouvent dans les fichiers de log en clair."
                    ),
                    endpoint=endpoint,
                    method="POST",
                    parameter="card_number",
                    evidence=f"Carte {test_card['card_number'][:4]}...{test_card['card_number'][-4:]} dans la réponse",
                    remediation=(
                        "Ne jamais retourner ni loguer les données de carte bancaire complètes. "
                        "Masquer le PAN : afficher uniquement les 4 derniers chiffres (XXXX-XXXX-XXXX-1234). "
                        "Conformité PCI-DSS : utiliser un processeur de paiement certifié PCI-DSS. "
                        "Ne jamais stocker le CVV/CVC."
                    ),
                    cwe_id=self.CWE_ID,
                    cvss_score=10.0,
                    extra={"card_prefix": test_card["card_number"][:4], "pci_violation": True}
                ))

            # Chercher aussi dans les logs exposés
            for log_ep in self.config.modules.sensitive_log_endpoints[:5]:
                log_resp = client.get(log_ep)
                if log_resp and log_resp.status_code == 200:
                    if test_card["card_number"] in log_resp.text:
                        findings.append(Finding(
                            module_name=self.NAME,
                            severity=Severity.CRITICAL,
                            title=f"Numéro de carte bancaire trouvé dans les logs : {log_ep}",
                            description=(
                                f"Le numéro de carte test {test_card['card_number'][:4]}...{test_card['card_number'][-4:]} "
                                f"est présent dans les logs accessibles via {log_ep}. "
                                f"Violation grave PCI-DSS : les logs ne doivent jamais contenir de PAN complet."
                            ),
                            endpoint=log_ep,
                            method="GET",
                            evidence=f"PAN trouvé dans {log_ep}: {test_card['card_number'][:4]}...****",
                            remediation=(
                                "URGENCE : supprimer immédiatement les logs contenant des PAN. "
                                "Implémenter un filtre de PAN dans le système de logging. "
                                "Notifier les autorités compétentes (violation PCI-DSS)."
                            ),
                            cwe_id=self.CWE_ID,
                            cvss_score=10.0,
                            extra={"pci_violation": True, "log_endpoint": log_ep}
                        ))

        return findings
