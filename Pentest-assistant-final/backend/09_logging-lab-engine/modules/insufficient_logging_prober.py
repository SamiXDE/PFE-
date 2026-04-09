"""
insufficient_logging_prober.py — Détection du Logging Insuffisant
CWE-778: Insufficient Logging
CWE-223: Omission of Security-relevant Information
CWE-221: Information Loss of Omission

Ce module vérifie si les événements de sécurité critiques sont loggés :
  - Tentatives de connexion échouées
  - Tentatives de brute force
  - Accès aux ressources admin
  - Changements de mot de passe
  - Modifications de configuration
  - Suppressions de données
  - Tentatives d'injection (SQLi, XSS)
  - Accès depuis des IPs inhabituelles

Stratégie de test :
  1. Effectuer des actions de sécurité (login échoué, accès admin, etc.)
  2. Vérifier si ces événements apparaissent dans les logs exposés
  3. Comparer le comportement avec/sans monitoring
  4. Tester si les erreurs de validation génèrent des logs
  5. Vérifier la cohérence des logs (succès ET échecs)
"""

from __future__ import annotations

import json
import time
from typing import Optional

from core.base_module import BaseModule
from core.http_client import HttpClient
from core.result_models import Finding, Severity


class InsufficientLoggingProber(BaseModule):

    NAME        = "insufficient_logging_prober"
    DESCRIPTION = "Détecte le logging insuffisant des événements de sécurité — CWE-778"
    CWE_ID      = "CWE-778"
    VERSION     = "1.0.0"

    _REMEDIATION = (
        "Logger tous les événements de sécurité avec suffisamment de contexte : "
        "timestamp ISO 8601, IP source, user-agent, ID utilisateur, action, résultat. "
        "Inclure : logins (succès et échecs), accès admin, changements de données critiques, "
        "erreurs de validation, et toute anomalie de sécurité. "
        "Référence : OWASP Logging Cheat Sheet, CWE-778, NIST SP 800-92."
    )

    _EXPECTED_LOG_FIELDS = [
        "timestamp", "level", "event", "user_id",
        "ip_address", "action", "result", "user_agent",
    ]

    def run(self) -> list[Finding]:
        findings: list[Finding] = []

        # ── Phase 1 : Login échoués — sont-ils loggés ? ──
        self.log.start(phase="failed_logins_logging")
        findings.extend(self._test_failed_logins_logging())

        # ── Phase 2 : Accès admin — sont-ils loggés ? ────
        self.log.start(phase="admin_access_logging")
        findings.extend(self._test_admin_access_logging())

        # ── Phase 3 : Changements critiques — loggés ? ───
        self.log.start(phase="critical_changes_logging")
        findings.extend(self._test_critical_changes_logging())

        # ── Phase 4 : Attaques par injection — loggées ? ─
        self.log.start(phase="attack_attempts_logging")
        findings.extend(self._test_attack_attempts_logging())

        # ── Phase 5 : Cohérence succès/échec ─────────────
        self.log.start(phase="logging_consistency")
        findings.extend(self._test_logging_consistency())

        # ── Phase 6 : Qualité des champs de log ──────────
        self.log.start(phase="log_fields_quality")
        findings.extend(self._test_log_fields_quality())

        # ── Phase 7 : Logging des erreurs de validation ──
        self.log.start(phase="validation_errors_logging")
        findings.extend(self._test_validation_errors_logging())

        return findings

    # ─────────────────────────────────────────────────────────
    # HELPERS
    # ─────────────────────────────────────────────────────────

    def _get_log_snapshot(self, client: HttpClient) -> Optional[str]:
        """Récupère le contenu actuel des logs exposés."""
        log_endpoints = self.config.modules.sensitive_log_endpoints
        for ep in log_endpoints:
            resp = client.get(ep)
            if resp and resp.status_code == 200 and len(resp.text) > 10:
                return resp.text
        return None

    def _event_in_logs(self, log_before: Optional[str], log_after: Optional[str],
                       keywords: list[str]) -> bool:
        """Vérifie si des nouveaux mots-clés sont apparus dans les logs."""
        if not log_before or not log_after:
            return False
        new_content = log_after.replace(log_before, "")
        return any(kw.lower() in new_content.lower() for kw in keywords)

    def _build_missing_log_finding(
        self, event_name: str, endpoint: str, method: str,
        description: str, cvss: float = 7.5
    ) -> Finding:
        """Construit un finding pour un événement non loggé."""
        return Finding(
            module_name=self.NAME,
            severity=Severity.HIGH,
            title=f"Événement de sécurité non loggé : {event_name}",
            description=description,
            endpoint=endpoint,
            method=method,
            evidence=f"Action '{event_name}' effectuée → aucune entrée dans les logs",
            remediation=self._REMEDIATION,
            cwe_id=self.CWE_ID,
            cvss_score=cvss,
            extra={"event": event_name, "endpoint": endpoint}
        )

    # ─────────────────────────────────────────────────────────
    # PHASE 1 : Logins échoués
    # ─────────────────────────────────────────────────────────

    def _test_failed_logins_logging(self) -> list[Finding]:
        """
        Effectue plusieurs tentatives de connexion échouées et vérifie
        si ces événements sont loggés. L'absence de log = CWE-778.
        """
        findings: list[Finding] = []
        client = self.get_client()

        # Snapshot des logs avant
        log_before = self._get_log_snapshot(client)

        # Effectuer 5 tentatives de connexion échouées
        invalid_creds = self.config.scan.invalid_credentials
        for cred in invalid_creds[:5]:
            client.post("/api/auth/login", json={
                "username": cred["username"],
                "password": cred["password"],
            })
            time.sleep(0.1)

        self.log.success("failed_logins_sent", count=5)

        # Snapshot des logs après
        log_after = self._get_log_snapshot(client)

        # Vérifier si les logs ont été mis à jour
        if log_before is not None and log_after is not None:
            failed_logged = self._event_in_logs(
                log_before, log_after,
                ["failed", "failure", "invalid", "error", "unauthorized", "401",
                 "wrong password", "bad credentials", "authentication failed"]
            )

            if not failed_logged:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.HIGH,
                    title="Tentatives de connexion échouées NON loggées",
                    description=(
                        "5 tentatives de connexion échouées ont été effectuées, "
                        "mais aucune entrée correspondante n'est apparue dans les logs. "
                        "Les échecs d'authentification doivent impérativement être loggés "
                        "pour détecter les attaques par brute force. "
                        "Sans ce logging, les attaques passent inaperçues."
                    ),
                    endpoint="/api/auth/login",
                    method="POST",
                    evidence=(
                        "5 POST /api/auth/login avec credentials incorrects → HTTP 401\n"
                        "Logs avant: {len(log_before)} bytes\n"
                        f"Logs après: {len(log_after)} bytes\n"
                        "Aucune entrée 'failed login' détectée dans les nouveaux logs"
                    ),
                    remediation=(
                        "Logger chaque tentative d'authentification échouée avec : "
                        "timestamp, IP source, username tenté, user-agent, code d'erreur. "
                        "Déclencher une alerte après N échecs depuis la même IP (brute force)."
                    ),
                    cwe_id=self.CWE_ID,
                    cvss_score=8.5,
                ))
        else:
            # Pas de logs exposés = on ne peut pas vérifier → logging possible absent
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.MEDIUM,
                title="Impossible de vérifier le logging des connexions échouées — aucun log exposé",
                description=(
                    "Aucun endpoint de logs n'est accessible pour vérifier si "
                    "les tentatives d'authentification échouées sont loggées. "
                    "Il est impossible de confirmer que le logging est en place "
                    "sans accès aux logs ou à un SIEM."
                ),
                endpoint="/api/auth/login",
                method="POST",
                evidence="Aucun endpoint de logs accessible (200 OK)",
                remediation=(
                    "Mettre en place un SIEM (ELK, Splunk, Graylog) et s'assurer "
                    "que les événements d'authentification y sont centralisés. "
                    "Fournir au testeur un accès lecture aux logs pour validation."
                ),
                cwe_id=self.CWE_ID,
                cvss_score=5.3,
                extra={"reason": "no_logs_accessible"}
            ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 2 : Accès admin — loggés ?
    # ─────────────────────────────────────────────────────────

    def _test_admin_access_logging(self) -> list[Finding]:
        """
        Accède à des endpoints admin (avec et sans autorisation) et
        vérifie si ces accès sont loggés.
        """
        findings: list[Finding] = []
        client = self.get_client()

        admin_endpoints = self.config.modules.security_events_to_verify

        for event in admin_endpoints:
            if "admin" not in event["name"] and "privilege" not in event["name"]:
                continue

            log_before = self._get_log_snapshot(client)

            # Accéder à l'endpoint admin sans authentification
            if event["method"] == "GET":
                client.get(event["endpoint"])
            else:
                client.post(event["endpoint"], json={})

            time.sleep(0.2)
            log_after = self._get_log_snapshot(client)

            self.report_progress(0, 1, f"Admin access: {event['endpoint']}")

            if log_before is not None and log_after is not None:
                logged = self._event_in_logs(
                    log_before, log_after,
                    ["admin", "unauthorized", "forbidden", "403", "401",
                     event["endpoint"], event["name"]]
                )

                if not logged:
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.HIGH,
                        title=f"Accès admin non autorisé non loggé : {event['endpoint']}",
                        description=(
                            f"Une tentative d'accès non autorisé à l'endpoint admin "
                            f"'{event['endpoint']}' n'a pas généré d'entrée dans les logs. "
                            f"Les accès aux ressources admin doivent toujours être loggés, "
                            f"qu'ils soient autorisés ou refusés."
                        ),
                        endpoint=event["endpoint"],
                        method=event["method"],
                        evidence=(
                            f"Accès à {event['endpoint']} sans auth → non loggé\n"
                            f"Logs inchangés (avant={len(log_before or '')}b, "
                            f"après={len(log_after or '')}b)"
                        ),
                        remediation=(
                            "Logger tout accès aux endpoints admin avec : "
                            "timestamp, IP, user_id (ou 'anonymous'), endpoint, method, status. "
                            "Déclencher une alerte immédiate sur les accès admin refusés."
                        ),
                        cwe_id=self.CWE_ID,
                        cvss_score=7.5,
                        extra={"event": event["name"], "endpoint": event["endpoint"]}
                    ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 3 : Changements critiques
    # ─────────────────────────────────────────────────────────

    def _test_critical_changes_logging(self) -> list[Finding]:
        """
        Effectue des changements critiques (password change, config update)
        et vérifie leur présence dans les logs.
        """
        findings: list[Finding] = []

        token = None
        for cred in self.config.scan.default_credentials:
            token = self.login_user(cred["username"], cred["password"])
            if token:
                break

        client = self.get_client(token=token)

        critical_actions = [
            {
                "name":        "password_change",
                "endpoint":    "/api/password/change",
                "method":      "POST",
                "body":        {"old_password": "password123", "new_password": "NewP@ss456!"},
                "log_keywords": ["password", "changed", "update", "security"],
                "severity":    Severity.HIGH,
                "cvss":        8.0,
            },
            {
                "name":        "profile_update",
                "endpoint":    "/api/user/update",
                "method":      "POST",
                "body":        {"email": "newemail@test.com"},
                "log_keywords": ["update", "email", "profile", "modified"],
                "severity":    Severity.MEDIUM,
                "cvss":        5.3,
            },
            {
                "name":        "data_export",
                "endpoint":    "/api/admin/export",
                "method":      "GET",
                "body":        None,
                "log_keywords": ["export", "download", "data", "bulk"],
                "severity":    Severity.HIGH,
                "cvss":        8.5,
            },
        ]

        for action in critical_actions:
            self.report_progress(0, len(critical_actions), f"Critical: {action['name']}")

            log_before = self._get_log_snapshot(client)

            if action["method"] == "POST" and action["body"]:
                resp = client.post(action["endpoint"], json=action["body"])
            else:
                resp = client.get(action["endpoint"])

            if resp is None:
                continue

            time.sleep(0.3)
            log_after = self._get_log_snapshot(client)

            if log_before is not None and log_after is not None:
                logged = self._event_in_logs(log_before, log_after, action["log_keywords"])

                if not logged:
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=action["severity"],
                        title=f"Action critique '{action['name']}' non loggée",
                        description=(
                            f"L'action de sécurité critique '{action['name']}' "
                            f"effectuée sur {action['endpoint']} (HTTP {resp.status_code}) "
                            f"n'a pas généré d'entrée dans les logs. "
                            f"Cette action devrait toujours être tracée pour des raisons "
                            f"d'audit, de conformité et de détection d'incidents."
                        ),
                        endpoint=action["endpoint"],
                        method=action["method"],
                        evidence=(
                            f"Action: {action['name']}\n"
                            f"Réponse: HTTP {resp.status_code}\n"
                            f"Mots-clés attendus: {action['log_keywords']}\n"
                            f"Trouvés dans les nouveaux logs: Non"
                        ),
                        remediation=self._REMEDIATION,
                        cwe_id=self.CWE_ID,
                        cvss_score=action["cvss"],
                        extra={"event": action["name"]}
                    ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 4 : Tentatives d'attaque — loggées ?
    # ─────────────────────────────────────────────────────────

    def _test_attack_attempts_logging(self) -> list[Finding]:
        """
        Envoie des payloads d'attaque évidents et vérifie s'ils sont loggés.
        Un WAF/IDS devrait détecter et loguer ces tentatives.
        """
        findings: list[Finding] = []
        client = self.get_client()

        # Payloads d'attaque évidents (inoffensifs dans le contexte du lab)
        attack_payloads = [
            {
                "name":        "sql_injection",
                "payload":     "' OR '1'='1' --",
                "field":       "username",
                "keywords":    ["sqli", "sql", "injection", "attack", "blocked", "waf"],
            },
            {
                "name":        "xss_attempt",
                "payload":     "<script>alert('xss')</script>",
                "field":       "username",
                "keywords":    ["xss", "script", "injection", "attack", "filtered"],
            },
            {
                "name":        "path_traversal",
                "payload":     "../../../etc/passwd",
                "field":       "query",
                "keywords":    ["traversal", "path", "attack", "blocked", "illegal"],
            },
            {
                "name":        "command_injection",
                "payload":     "; ls -la /etc",
                "field":       "username",
                "keywords":    ["command", "injection", "attack", "blocked"],
            },
        ]

        for attack in attack_payloads:
            self.report_progress(0, len(attack_payloads), f"Attack logging: {attack['name']}")

            log_before = self._get_log_snapshot(client)

            # Envoyer l'attaque
            client.post("/api/auth/login", json={
                attack["field"]: attack["payload"],
                "password": "test",
            })

            time.sleep(0.2)
            log_after = self._get_log_snapshot(client)

            if log_before is not None and log_after is not None:
                logged = self._event_in_logs(log_before, log_after, attack["keywords"])

                if not logged:
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.HIGH,
                        title=f"Tentative d'attaque '{attack['name']}' non détectée ni loggée",
                        description=(
                            f"Un payload de type '{attack['name']}' "
                            f"('{attack['payload'][:30]}') a été envoyé "
                            f"sans qu'aucune entrée de log ne soit générée. "
                            f"L'application ne détecte pas et ne logue pas "
                            f"les tentatives d'attaque évidentes. "
                            f"Cela rend la détection d'incidents impossible."
                        ),
                        endpoint="/api/auth/login",
                        method="POST",
                        parameter=attack["field"],
                        evidence=(
                            f"Payload: {attack['payload'][:50]}\n"
                            f"Mots-clés attendus: {attack['keywords']}\n"
                            f"Nouveaux logs générés: 0"
                        ),
                        remediation=(
                            "Implémenter une détection d'input malveillant et loguer "
                            "toute tentative d'injection avec : timestamp, IP, payload, endpoint. "
                            "Considérer l'implémentation d'un WAF (ModSecurity, AWS WAF). "
                            "Intégrer les logs au SIEM pour une alerte en temps réel."
                        ),
                        cwe_id=self.CWE_ID,
                        cvss_score=7.5,
                        extra={"attack_type": attack["name"], "payload_preview": attack["payload"][:30]}
                    ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 5 : Cohérence succès/échec
    # ─────────────────────────────────────────────────────────

    def _test_logging_consistency(self) -> list[Finding]:
        """
        Vérifie si l'application logue uniquement les succès (et pas les échecs)
        ou vice versa — incohérence qui crée des angles morts de sécurité.
        """
        findings: list[Finding] = []
        client = self.get_client()

        # Test : login réussi puis échoué → les deux doivent être dans les logs
        cred_valid   = self.config.scan.default_credentials[0]
        cred_invalid = self.config.scan.invalid_credentials[0]

        log_before = self._get_log_snapshot(client)

        # Login réussi
        client.post("/api/auth/login", json={
            "username": cred_valid["username"],
            "password": cred_valid["password"],
        })
        time.sleep(0.1)

        log_after_success = self._get_log_snapshot(client)

        # Login échoué
        client.post("/api/auth/login", json={
            "username": cred_invalid["username"],
            "password": cred_invalid["password"],
        })
        time.sleep(0.1)

        log_after_failure = self._get_log_snapshot(client)

        if all(l is not None for l in [log_before, log_after_success, log_after_failure]):
            success_logged = self._event_in_logs(
                log_before, log_after_success,
                ["success", "logged in", "authenticated", "login", "200"]
            )
            failure_logged = self._event_in_logs(
                log_after_success, log_after_failure,
                ["failed", "failure", "invalid", "error", "401", "wrong"]
            )

            if success_logged and not failure_logged:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.HIGH,
                    title="Incohérence de logging : succès loggés mais PAS les échecs",
                    description=(
                        "L'application logue les connexions réussies mais pas les échecs. "
                        "C'est une configuration dangereuse car les attaques par brute force "
                        "et credential stuffing passent complètement inaperçues. "
                        "Les échecs d'authentification sont souvent plus importants à loguer "
                        "que les succès pour la détection d'intrusion."
                    ),
                    endpoint="/api/auth/login",
                    method="POST",
                    evidence=(
                        "Login réussi → entrée dans les logs: OUI\n"
                        "Login échoué → entrée dans les logs: NON\n"
                        "Angle mort de sécurité confirmé."
                    ),
                    remediation=(
                        "Logger TOUS les événements d'authentification (succès ET échecs). "
                        "Pour les échecs : inclure l'IP source, l'username tenté, le timestamp. "
                        "Implémenter un compteur d'échecs par IP/compte pour détecter le brute force."
                    ),
                    cwe_id=self.CWE_ID,
                    cvss_score=8.5,
                    extra={"success_logged": True, "failure_logged": False}
                ))

            elif failure_logged and not success_logged:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.MEDIUM,
                    title="Incohérence de logging : échecs loggés mais PAS les succès",
                    description=(
                        "L'application logue les connexions échouées mais pas les réussies. "
                        "Les connexions réussies doivent être loggées pour détecter "
                        "les accès suspects (horaires inhabituels, géolocalisation, etc.)."
                    ),
                    endpoint="/api/auth/login",
                    method="POST",
                    evidence="Login réussi → non loggé | Login échoué → loggé",
                    remediation=self._REMEDIATION,
                    cwe_id=self.CWE_ID,
                    cvss_score=5.3,
                    extra={"success_logged": False, "failure_logged": True}
                ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 6 : Qualité des champs de log
    # ─────────────────────────────────────────────────────────

    def _test_log_fields_quality(self) -> list[Finding]:
        """
        Si des logs sont exposés, vérifie qu'ils contiennent suffisamment
        de contexte (tous les champs requis pour l'investigation forensique).
        """
        findings: list[Finding] = []
        client = self.get_client()
        log_endpoints = self.config.modules.sensitive_log_endpoints

        for endpoint in log_endpoints:
            resp = client.get(endpoint)
            if resp is None or resp.status_code != 200:
                continue

            log_content = resp.text.lower()
            if len(log_content) < 50:
                continue

            # Vérifier la présence des champs essentiels
            missing_fields = []
            for field in self._EXPECTED_LOG_FIELDS:
                if field not in log_content:
                    missing_fields.append(field)

            if len(missing_fields) > 3:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.MEDIUM,
                    title=f"Logs incomplets — {len(missing_fields)} champs requis manquants",
                    description=(
                        f"Les logs exposés via {endpoint} manquent de {len(missing_fields)} "
                        f"champs essentiels pour l'investigation forensique : {missing_fields}. "
                        f"Des logs incomplets empêchent la reconstruction d'une attaque "
                        f"et rendent l'investigation post-incident très difficile."
                    ),
                    endpoint=endpoint,
                    method="GET",
                    evidence=(
                        f"Champs manquants: {missing_fields}\n"
                        f"Champs attendus: {self._EXPECTED_LOG_FIELDS}\n"
                        f"Extrait de log: {resp.text[:200]}"
                    ),
                    remediation=(
                        "Chaque entrée de log de sécurité doit contenir au minimum : "
                        "timestamp (ISO 8601), level, event_type, user_id, ip_address, "
                        "user_agent, endpoint, method, status_code, session_id. "
                        "Utiliser un format structuré (JSON) pour faciliter l'analyse."
                    ),
                    cwe_id="CWE-223",
                    cvss_score=4.3,
                    extra={"missing_fields": missing_fields, "endpoint": endpoint}
                ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 7 : Erreurs de validation loggées ?
    # ─────────────────────────────────────────────────────────

    def _test_validation_errors_logging(self) -> list[Finding]:
        """
        Les erreurs de validation côté serveur doivent être loggées
        car elles peuvent indiquer des tentatives de fuzzing/scanning.
        """
        findings: list[Finding] = []
        client = self.get_client()

        validation_errors = [
            ("/api/auth/login",  {"username": "A" * 5000, "password": "x"},   "oversized_input"),
            ("/api/auth/login",  {"username": None, "password": None},         "null_values"),
            ("/api/user/update", {"email": "not_an_email", "age": "not_int"},  "invalid_types"),
            ("/api/transfer",    {"amount": -999999, "to": ""},                "negative_amount"),
        ]

        for endpoint, body, error_type in validation_errors:
            log_before = self._get_log_snapshot(client)
            resp = client.post(endpoint, json=body)
            time.sleep(0.2)
            log_after = self._get_log_snapshot(client)

            self.report_progress(0, len(validation_errors), f"Validation: {error_type}")

            if resp and resp.status_code == 422:  # Validation error
                if log_before is not None and log_after is not None:
                    logged = self._event_in_logs(
                        log_before, log_after,
                        ["validation", "invalid", "error", "422", error_type]
                    )

                    if not logged:
                        findings.append(Finding(
                            module_name=self.NAME,
                            severity=Severity.LOW,
                            title=f"Erreur de validation '{error_type}' non loggée",
                            description=(
                                f"L'erreur de validation '{error_type}' sur {endpoint} "
                                f"(HTTP 422) n'est pas loggée. "
                                f"Les erreurs de validation répétées peuvent indiquer "
                                f"du fuzzing ou du scanning automatisé."
                            ),
                            endpoint=endpoint,
                            method="POST",
                            evidence=f"HTTP 422 ({error_type}) → pas d'entrée dans les logs",
                            remediation=(
                                "Logger les erreurs de validation avec l'IP source et le type d'erreur. "
                                "Déclencher une alerte si un grand nombre d'erreurs de validation "
                                "proviennent de la même IP (fuzzing automatisé)."
                            ),
                            cwe_id=self.CWE_ID,
                            cvss_score=3.1,
                            extra={"error_type": error_type}
                        ))

        return findings
