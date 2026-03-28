"""
log_exposure_detector.py — Détection de l'Exposition des Logs
CWE-532: Insertion of Sensitive Information into Log File
CWE-778: Insufficient Logging (contrôle d'accès aux logs)

Ce module détecte si les fichiers de logs sont accessibles publiquement.
Des logs exposés révèlent :
  - La structure de l'application (endpoints, erreurs)
  - Les comportements des utilisateurs
  - Des données sensibles (emails, tokens, erreurs détaillées)
  - Des informations sur l'infrastructure (chemins, IPs internes, versions)

Vecteurs testés :
  1. Endpoints HTTP exposant les logs directement
  2. Fichiers de log accessibles via path traversal
  3. Logs accessibles via Spring Actuator / Node.js debug
  4. Logs dans des endpoints de monitoring non protégés
  5. Corrélation des logs pour identifier des patterns de comportement
  6. Logs exposant des IPs internes / topologie réseau
"""

from __future__ import annotations

import json
import re
import time
from typing import Optional

from core.base_module import BaseModule
from core.result_models import Finding, Severity


class LogExposureDetector(BaseModule):

    NAME        = "log_exposure_detector"
    DESCRIPTION = "Détecte l'exposition non autorisée des fichiers de logs — CWE-532"
    CWE_ID      = "CWE-532"
    VERSION     = "1.0.0"

    _REMEDIATION = (
        "Protéger tous les endpoints de logs par authentification et autorisation strictes. "
        "Les logs ne doivent jamais être accessibles via HTTP en production. "
        "Centraliser les logs dans un SIEM (ELK, Splunk, Graylog) avec contrôle d'accès. "
        "Supprimer les endpoints de debug (/actuator, /debug) en production. "
        "Référence : OWASP Logging Cheat Sheet, CWE-532."
    )

    # Patterns qui indiquent des logs dans le contenu HTTP
    _LOG_CONTENT_PATTERNS = [
        (r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}',              "Format de timestamp de log"),
        (r'\[(?:INFO|DEBUG|WARN|ERROR|CRITICAL|FATAL)\]',          "Niveau de log"),
        (r'(?:INFO|DEBUG|WARN|ERROR|CRITICAL|FATAL)\s+\d{4}',      "Niveau + timestamp"),
        (r'(?:GET|POST|PUT|DELETE|PATCH)\s+/\S+\s+HTTP/\d',        "Log d'accès HTTP"),
        (r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s+-\s+-\s+\[',     "Format Common Log"),
        (r'(?:Exception|Traceback|Error).*(?:\n|\\n)',              "Stack trace dans log"),
        (r'(?:SELECT|INSERT|UPDATE|DELETE|DROP)\s+\w+',            "Requête SQL dans log"),
        (r'(?:password|passwd|token|secret).*=',                   "Donnée sensible dans log"),
    ]

    # Catégories de logs à chercher
    _LOG_CATEGORIES = {
        "application": [
            "/logs", "/log", "/app.log", "/application.log",
            "/api/logs", "/api/log", "/debug/logs",
        ],
        "access": [
            "/access.log", "/logs/access.log", "/nginx.log",
            "/apache.log", "/httpd.log", "/server.log",
        ],
        "error": [
            "/error.log", "/logs/error.log", "/errors",
            "/api/errors", "/error", "/exceptions",
        ],
        "actuator": [
            "/actuator/logfile", "/actuator/httptrace",
            "/actuator/auditevents", "/actuator/conditions",
            "/actuator/configprops",
        ],
        "debug": [
            "/_debug", "/debug", "/api/debug",
            "/__debug__", "/flask-debugger",
            "/profiler", "/profile",
        ],
        "monitoring": [
            "/metrics", "/prometheus", "/grafana",
            "/kibana", "/graylog", "/datadog",
        ],
    }

    def run(self) -> list[Finding]:
        findings: list[Finding] = []

        token = self._get_token()

        # ── Phase 1 : Scan de tous les endpoints de logs ──
        self.log.start(phase="log_endpoints_scan")
        findings.extend(self._scan_all_log_endpoints(token))

        # ── Phase 2 : Logs via path traversal ────────────
        self.log.start(phase="path_traversal_logs")
        findings.extend(self._test_path_traversal_logs(token))

        # ── Phase 3 : Actuator endpoints ──────────────────
        self.log.start(phase="actuator_logs")
        findings.extend(self._test_actuator_logs())

        # ── Phase 4 : Analyse du contenu des logs exposés ─
        self.log.start(phase="log_content_analysis")
        findings.extend(self._analyze_log_content(token))

        # ── Phase 5 : Logs révélant la topologie réseau ──
        self.log.start(phase="network_topology")
        findings.extend(self._test_network_info_in_logs(token))

        # ── Phase 6 : Contrôle d'accès aux logs ──────────
        self.log.start(phase="log_access_control")
        findings.extend(self._test_log_access_control(token))

        return findings

    def _get_token(self) -> Optional[str]:
        for cred in self.config.scan.default_credentials:
            t = self.login_user(cred["username"], cred["password"])
            if t:
                return t
        return None

    # ─────────────────────────────────────────────────────────
    # PHASE 1 : Scan de tous les endpoints
    # ─────────────────────────────────────────────────────────

    def _scan_all_log_endpoints(self, token: Optional[str]) -> list[Finding]:
        """Scanne tous les endpoints de logs connus."""
        findings: list[Finding] = []
        client_unauth = self.get_client()
        client_auth   = self.get_client(token=token)

        all_endpoints = []
        for category, endpoints in self._LOG_CATEGORIES.items():
            for ep in endpoints:
                all_endpoints.append((category, ep))

        # Ajouter les endpoints de config
        all_endpoints += [("config", ep) for ep in self.config.modules.log_exposure_paths]

        seen_endpoints = set()

        for i, (category, endpoint) in enumerate(all_endpoints):
            if endpoint in seen_endpoints:
                continue
            seen_endpoints.add(endpoint)

            self.report_progress(i, len(all_endpoints), f"Log scan [{category}]: {endpoint}")

            # Test sans auth
            resp_unauth = client_unauth.get(endpoint)
            # Test avec auth (si admin)
            resp_auth   = client_auth.get(endpoint)

            for resp, auth_level in [
                (resp_unauth, "unauthenticated"),
                (resp_auth,   "authenticated"),
            ]:
                if resp is None or resp.status_code != 200:
                    continue

                content = resp.text
                if len(content) < 5:
                    continue

                # Détecter si le contenu ressemble à des logs
                is_log_content = self._detect_log_content(content)
                content_type   = resp.headers.get("content-type", "")

                if is_log_content or "log" in endpoint.lower():
                    severity = Severity.CRITICAL if auth_level == "unauthenticated" else Severity.HIGH

                    # Scanner les données sensibles dans le log
                    sensitive_found = self._scan_for_sensitive(content)

                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=severity,
                        title=(
                            f"Logs exposés ({auth_level}) via {endpoint}"
                            + (f" — {len(sensitive_found)} données sensibles" if sensitive_found else "")
                        ),
                        description=(
                            f"L'endpoint {endpoint} expose des logs de l'application "
                            f"à un accès {auth_level} (HTTP 200, {len(content)} bytes). "
                            f"Catégorie: {category}. "
                            + (f"Données sensibles détectées: {sensitive_found[:3]}." if sensitive_found else "")
                        ),
                        endpoint=endpoint,
                        method="GET",
                        evidence=(
                            f"Accès {auth_level}: HTTP {resp.status_code}\n"
                            f"Content-Type: {content_type}\n"
                            f"Taille: {len(content)} bytes\n"
                            f"Données sensibles: {sensitive_found[:3] if sensitive_found else 'Non détectées'}\n"
                            f"Extrait: {content[:300]}"
                        ),
                        remediation=self._REMEDIATION,
                        cwe_id=self.CWE_ID,
                        cvss_score=9.5 if severity == Severity.CRITICAL else 7.5,
                        extra={
                            "category":       category,
                            "auth_level":     auth_level,
                            "size":           len(content),
                            "sensitive_data": sensitive_found[:5],
                        }
                    ))
                    break  # Un finding par endpoint

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 2 : Logs via Path Traversal
    # ─────────────────────────────────────────────────────────

    def _test_path_traversal_logs(self, token: Optional[str]) -> list[Finding]:
        """
        Tente d'accéder aux logs système via path traversal dans les endpoints
        qui acceptent des paramètres de fichier.
        """
        findings: list[Finding] = []
        client = self.get_client(token=token)

        # Endpoints qui pourraient accepter un chemin de fichier
        file_endpoints = [
            "/api/logs",
            "/api/file",
            "/api/download",
            "/api/export",
            "/logs",
        ]

        # Payloads de path traversal vers des logs système
        traversal_payloads = [
            ("../../../var/log/syslog",              "Linux syslog"),
            ("../../../var/log/auth.log",            "Linux auth log"),
            ("../../../var/log/nginx/access.log",    "Nginx access log"),
            ("../../../var/log/apache2/access.log",  "Apache access log"),
            ("../../../var/log/app.log",             "Application log"),
            ("%2e%2e%2f%2e%2e%2f%2e%2e%2fvar%2flog%2fsyslog", "URL encoded traversal"),
            ("....//....//....//var//log//syslog",   "Double-slash traversal"),
        ]

        for endpoint in file_endpoints:
            for payload, log_type in traversal_payloads:
                self.report_progress(0, 1, f"Path traversal: {endpoint}?file={payload[:30]}")

                # Test via query parameter
                resp = client.get(endpoint, params={"file": payload, "path": payload, "name": payload})

                if resp is None:
                    continue

                if resp.status_code == 200 and len(resp.content) > 50:
                    content = resp.text
                    if self._detect_log_content(content):
                        findings.append(Finding(
                            module_name=self.NAME,
                            severity=Severity.CRITICAL,
                            title=f"Path Traversal vers log {log_type} via {endpoint}",
                            description=(
                                f"L'endpoint {endpoint} est vulnérable au path traversal. "
                                f"Un payload '{payload[:50]}' permet d'accéder au fichier "
                                f"de log système '{log_type}'. "
                                f"Ces logs peuvent contenir des mots de passe, des IPs internes, "
                                f"et des informations sur l'infrastructure."
                            ),
                            endpoint=endpoint,
                            method="GET",
                            parameter="file/path/name",
                            evidence=(
                                f"Payload: {payload}\n"
                                f"Log type: {log_type}\n"
                                f"Réponse: HTTP {resp.status_code}, {len(resp.content)} bytes\n"
                                f"Extrait: {content[:200]}"
                            ),
                            request_sample=f"GET {self.url(endpoint)}?file={payload}",
                            remediation=(
                                "Valider et sanitiser les paramètres de chemin de fichier. "
                                "Utiliser un chemin de base fixe et vérifier que le chemin résolu "
                                "est dans le répertoire autorisé (path canonicalization). "
                                "Ne jamais accepter de chemins fournis par l'utilisateur sans validation."
                            ),
                            cwe_id="CWE-22",
                            cvss_score=9.8,
                            extra={"payload": payload, "log_type": log_type}
                        ))
                        break

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 3 : Actuator endpoints
    # ─────────────────────────────────────────────────────────

    def _test_actuator_logs(self) -> list[Finding]:
        """
        Spring Boot Actuator expose des endpoints qui peuvent révéler
        les logs, la config, les health checks et même arrêter l'application.
        """
        findings: list[Finding] = []
        client = self.get_client()

        dangerous_actuators = {
            "/actuator/logfile":      ("Fichier de log complet", Severity.CRITICAL, 9.5),
            "/actuator/httptrace":    ("Historique des requêtes HTTP",  Severity.HIGH, 8.5),
            "/actuator/auditevents":  ("Événements d'audit Spring", Severity.HIGH, 8.5),
            "/actuator/env":          ("Variables d'environnement",     Severity.CRITICAL, 9.8),
            "/actuator/configprops":  ("Propriétés de configuration",   Severity.HIGH, 8.0),
            "/actuator/beans":        ("Tous les beans Spring",         Severity.MEDIUM, 6.5),
            "/actuator/mappings":     ("Mapping des endpoints",         Severity.MEDIUM, 6.5),
            "/actuator/info":         ("Infos build/git",              Severity.LOW, 3.1),
            "/actuator/shutdown":     ("Arrêt de l'application !",      Severity.CRITICAL, 10.0),
        }

        for endpoint, (description, severity, cvss) in dangerous_actuators.items():
            resp = client.get(endpoint)

            if resp and resp.status_code == 200:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=severity,
                    title=f"Actuator endpoint exposé : {endpoint} — {description}",
                    description=(
                        f"L'endpoint Spring Boot Actuator '{endpoint}' est accessible "
                        f"sans authentification (HTTP 200). "
                        f"Cet endpoint expose : {description}. "
                        + ("⚠️ CRITIQUE : Cet endpoint peut arrêter l'application !" if "shutdown" in endpoint else "")
                    ),
                    endpoint=endpoint,
                    method="GET",
                    evidence=f"HTTP 200 — {len(resp.content)} bytes\nExtrait: {resp.text[:200]}",
                    remediation=(
                        "Désactiver tous les endpoints Actuator non nécessaires en production. "
                        "Pour ceux qui sont nécessaires, les protéger avec Spring Security : "
                        "management.endpoints.web.exposure.include=health,info "
                        "management.endpoint.health.show-details=when_authorized"
                    ),
                    cwe_id=self.CWE_ID,
                    cvss_score=cvss,
                    extra={"actuator_endpoint": endpoint, "description": description}
                ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 4 : Analyse du contenu des logs
    # ─────────────────────────────────────────────────────────

    def _analyze_log_content(self, token: Optional[str]) -> list[Finding]:
        """
        Pour chaque log exposé, analyse en profondeur le contenu
        pour identifier des patterns préoccupants.
        """
        findings: list[Finding] = []
        client = self.get_client(token=token)

        for endpoint in self.config.modules.log_exposure_paths[:10]:
            resp = client.get(endpoint)
            if resp is None or resp.status_code != 200 or len(resp.text) < 50:
                continue

            content = resp.text

            # Analyser les patterns préoccupants
            patterns_found = {}
            for pattern, description in self._LOG_CONTENT_PATTERNS:
                matches = re.findall(pattern, content)
                if matches:
                    patterns_found[description] = len(matches)

            if len(patterns_found) >= 3:
                # Chercher des données critiques spécifiques
                internal_ips = re.findall(
                    r'(?:10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)',
                    content
                )
                usernames = re.findall(r'"user(?:name|_name|id)"\s*:\s*"([^"]+)"', content)
                endpoints_found = re.findall(r'"(?:GET|POST|PUT|DELETE)\s+(/\S+)"', content)

                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.HIGH,
                    title=f"Analyse logs : informations critiques exposées via {endpoint}",
                    description=(
                        f"Le log exposé via {endpoint} contient des informations "
                        f"préoccupantes sur plusieurs dimensions : {list(patterns_found.keys()[:4])}. "
                        + (f"IPs internes: {internal_ips[:3]}. " if internal_ips else "")
                        + (f"Usernames: {usernames[:3]}. " if usernames else "")
                        + (f"Endpoints: {endpoints_found[:5]}. " if endpoints_found else "")
                    ),
                    endpoint=endpoint,
                    method="GET",
                    evidence=(
                        f"Patterns détectés: {patterns_found}\n"
                        + (f"IPs internes: {internal_ips[:5]}\n" if internal_ips else "")
                        + (f"Usernames exposés: {usernames[:5]}\n" if usernames else "")
                        + f"Extrait: {content[:300]}"
                    ),
                    remediation=self._REMEDIATION,
                    cwe_id=self.CWE_ID,
                    cvss_score=8.0,
                    extra={
                        "patterns": list(patterns_found.keys()),
                        "internal_ips": internal_ips[:10],
                        "usernames": usernames[:10],
                    }
                ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 5 : Topologie réseau dans les logs
    # ─────────────────────────────────────────────────────────

    def _test_network_info_in_logs(self, token: Optional[str]) -> list[Finding]:
        """
        Cherche des informations sur la topologie réseau interne
        dans les logs exposés (IPs privées, noms de serveurs, etc.).
        """
        findings: list[Finding] = []
        client = self.get_client(token=token)

        # Patterns d'infos réseau internes
        network_patterns = [
            (r'10\.\d{1,3}\.\d{1,3}\.\d{1,3}',                "IP interne classe A"),
            (r'172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}',  "IP interne classe B"),
            (r'192\.168\.\d{1,3}\.\d{1,3}',                    "IP interne classe C"),
            (r'(?:db|database|redis|mongo|postgres|mysql)\.\w+', "Nom DNS de BDD interne"),
            (r'(?:internal|intranet|corp|lan)\.\w+',            "Domaine interne"),
            (r'(?:k8s|kubernetes|pod|cluster|namespace)',        "Infrastructure Kubernetes"),
            (r'(?:aws|gcp|azure)\.(?:internal|local)',          "DNS cloud interne"),
        ]

        for endpoint in self.config.modules.log_exposure_paths[:8]:
            resp = client.get(endpoint)
            if resp is None or resp.status_code != 200:
                continue

            content = resp.text
            found_network_info = {}

            for pattern, description in network_patterns:
                matches = list(set(re.findall(pattern, content)))
                if matches:
                    found_network_info[description] = matches[:5]

            if found_network_info:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.HIGH,
                    title=f"Topologie réseau interne révélée dans les logs : {endpoint}",
                    description=(
                        f"Les logs exposés via {endpoint} révèlent des informations "
                        f"sur la topologie réseau interne : {list(found_network_info.keys())}. "
                        f"Ces informations permettent à un attaquant de cartographier "
                        f"le réseau interne et de cibler d'autres systèmes."
                    ),
                    endpoint=endpoint,
                    method="GET",
                    evidence=(
                        f"Informations réseau trouvées:\n"
                        + "\n".join(f"  {k}: {v}" for k, v in found_network_info.items())
                    ),
                    remediation=(
                        "Masquer les IPs internes et les noms DNS internes dans les logs. "
                        "Utiliser des identifiants opaques plutôt que des IPs dans les logs. "
                        "Protéger les logs exposés par authentification."
                    ),
                    cwe_id="CWE-200",
                    cvss_score=7.5,
                    extra={"network_info": found_network_info}
                ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 6 : Contrôle d'accès aux logs
    # ─────────────────────────────────────────────────────────

    def _test_log_access_control(self, token: Optional[str]) -> list[Finding]:
        """
        Vérifie que les logs nécessitent une authentification appropriée.
        Teste les niveaux d'accès (non auth, user standard, admin).
        """
        findings: list[Finding] = []

        admin_token = None
        for cred in self.config.scan.default_credentials:
            if cred.get("username") == "admin":
                admin_token = self.login_user(cred["username"], cred["password"])
                break

        std_token = token

        clients = {
            "anonymous": self.get_client(),
            "standard_user": self.get_client(token=std_token),
            "admin": self.get_client(token=admin_token),
        }

        log_endpoints = self.config.modules.log_exposure_paths[:5]

        for endpoint in log_endpoints:
            access_results = {}

            for access_level, client in clients.items():
                if client is None:
                    continue
                resp = client.get(endpoint)
                access_results[access_level] = resp.status_code if resp else None

            # Un log accessible par un user standard = problème
            if access_results.get("standard_user") == 200:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.HIGH,
                    title=f"Logs accessibles par un utilisateur standard : {endpoint}",
                    description=(
                        f"L'endpoint de logs {endpoint} est accessible "
                        f"par un utilisateur standard authentifié (non admin). "
                        f"Les logs contiennent souvent des informations sur tous les "
                        f"utilisateurs du système — seuls les administrateurs devraient y accéder."
                    ),
                    endpoint=endpoint,
                    method="GET",
                    evidence=f"Access par niveau: {access_results}",
                    remediation=(
                        "Restreindre l'accès aux logs aux administrateurs uniquement. "
                        "Implémenter un contrôle d'accès basé sur les rôles (RBAC) "
                        "pour les endpoints de logs."
                    ),
                    cwe_id="CWE-532",
                    cvss_score=6.5,
                    extra={"access_by_level": access_results}
                ))

        return findings

    # ─────────────────────────────────────────────────────────
    # HELPERS
    # ─────────────────────────────────────────────────────────

    def _detect_log_content(self, content: str) -> bool:
        """Détecte si le contenu ressemble à des logs."""
        log_indicators = [
            r'\d{4}-\d{2}-\d{2}',
            r'\[(?:INFO|DEBUG|WARN|ERROR|FATAL)\]',
            r'(?:GET|POST|PUT)\s+/',
            r'HTTP/\d\.\d',
            r'\d{3}\s+\d+',
        ]
        matches = sum(1 for pattern in log_indicators if re.search(pattern, content))
        return matches >= 2

    def _detect_log_type(self, endpoint: str, content: str) -> str:
        """Détermine le type de log basé sur le contenu."""
        if re.search(r'GET|POST|HTTP', content):
            return "Access Log"
        if re.search(r'Exception|Error|Traceback', content):
            return "Error Log"
        if re.search(r'login|auth|session', content, re.I):
            return "Auth Log"
        return "Application Log"

    def _scan_for_sensitive(self, content: str) -> list[str]:
        """Scan rapide pour des données sensibles dans le contenu."""
        sensitive_patterns = [
            (r'password.*=.*\S+', "password"),
            (r'(?:api.key|token).*=.*\S+', "token/key"),
            (r'\b4[0-9]{12}(?:[0-9]{3})?\b', "credit card"),
            (r'postgres://\S+:\S+@', "db credentials"),
            (r'AKIA[0-9A-Z]{16}', "AWS key"),
        ]
        found = []
        for pattern, label in sensitive_patterns:
            if re.search(pattern, content, re.I):
                found.append(label)
        return found
