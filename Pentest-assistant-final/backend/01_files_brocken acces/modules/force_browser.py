# ============================================================
# BAC-Lab Engine — Module 5 : Force Browser
# Fichier: engine/modules/force_browser.py
#
# VULNÉRABILITÉ CIBLÉE : Forced Browsing / Directory Enumeration
# CWE     : CWE-425 (Direct Request 'Forced Browsing')
# OWASP   : A01:2025 — Broken Access Control
#
# DESCRIPTION TECHNIQUE :
# Le force browsing consiste à deviner des URLs non liées dans
# l'application pour accéder à des ressources cachées :
#   - Pages d'administration non référencées
#   - Fichiers de configuration exposés (.env, config.json)
#   - Routes API non documentées
#   - Fichiers de backup (.bak, .old, ~)
#   - Répertoires sensibles (.git, .svn)
# ============================================================

from __future__ import annotations

import threading
from pathlib import Path
from queue import Queue

from core.base_module import BaseModule
from core.http_client import HTTPClient
from core.result_models import ScanResult, Severity


class ForceBrowser(BaseModule):
    """
    Effectue un scan de force browsing pour découvrir des
    ressources cachées ou non protégées.

    Sources de paths :
    1. Wordlist admin_paths.txt (routes admin communes)
    2. Wordlist sensitive_files.txt (fichiers sensibles)
    3. Patterns générés dynamiquement (backup, config)
    """

    NAME         = "force_browser"
    DISPLAY_NAME = "Force Browser"
    DESCRIPTION  = (
        "Découvre des ressources cachées ou non protégées en testant "
        "des chemins courants (admin, backup, config, .git, etc.). "
        "CWE-425 | OWASP A01:2025"
    )

    # Fichiers/dossiers classés par sévérité
    HIGH_SEVERITY_PATTERNS = {
        ".env", "config.json", "config.yaml", ".git/config",
        "package.json", "docker-compose.yml", "id_rsa", "id_rsa.pub",
        "admin", "administrator", "admin/", "wp-admin",
        "backup", "backup.sql", "dump.sql", "database.sql",
        "phpinfo.php", "info.php", "test.php", "debug",
        ".htaccess", "web.config", "nginx.conf",
        "api/v1/internal", "api/internal", "api/debug",
        "api/admin", "api/admin/users", "api/admin/config",
    }

    MEDIUM_SEVERITY_PATTERNS = {
        "logs", "log", "error.log", "access.log",
        "old", "backup", "bak", "tmp", "temp",
        "uploads", "files", "documents",
        "swagger", "swagger-ui", "api-docs", "openapi.json",
        "health", "status", "metrics", "actuator",
        "console", "shell", "terminal",
    }

    def run(self) -> ScanResult:
        """Point d'entrée principal du module Force Browser."""
        self._start()

        if not self._check_target_reachable():
            self.result.status = "failed"
            return self._finish()

        try:
            # Construire la liste complète des paths à tester
            paths = self._build_path_list()
            self.log.info(f"  {len(paths)} chemins à tester")

            # ÉTAPE 1 : Test non authentifié (chemins publics dangereux)
            self.log.info("ÉTAPE 1 — Scan non authentifié")
            self._scan_paths(paths, authenticated=False)

            # ÉTAPE 2 : Test authentifié (chemins nécessitant auth)
            self.log.info("ÉTAPE 2 — Scan authentifié (compte user)")
            user_token = self._authenticate_as("alice")
            if user_token:
                # Tester surtout les routes admin
                admin_paths = [p for p in paths if "admin" in p.lower()]
                self._scan_paths(admin_paths, authenticated=True, token=user_token)

            # ÉTAPE 3 : Patterns de fichiers sensibles
            self.log.info("ÉTAPE 3 — Recherche de fichiers de config exposés")
            self._scan_sensitive_files()

        except Exception as e:
            self.log.error(f"Erreur dans Force Browser: {e}", exc_info=True)
            self.result.add_error(str(e))

        return self._finish()

    def _build_path_list(self) -> list[str]:
        """
        Construit la liste complète des chemins à tester.
        Sources : wordlists + patterns hardcodés.
        """
        paths: set[str] = set()

        # Ajouter nos patterns haute/moyenne sévérité
        paths.update(f"/{p}" if not p.startswith("/") else p
                     for p in self.HIGH_SEVERITY_PATTERNS)
        paths.update(f"/{p}" if not p.startswith("/") else p
                     for p in self.MEDIUM_SEVERITY_PATTERNS)

        # Charger la wordlist admin depuis le fichier
        fb_cfg = self.config.force_browser_config
        wordlist_path = Path(__file__).parent.parent / fb_cfg.get(
            "wordlist_admin", "wordlists/admin_paths.txt"
        )

        if wordlist_path.exists():
            with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        paths.add(f"/{line}" if not line.startswith("/") else line)
            self.log.debug(f"  Wordlist chargée: {wordlist_path} ({len(paths)} paths)")
        else:
            self.log.warning(f"  Wordlist non trouvée: {wordlist_path}")

        # Patterns dynamiques (extensions de fichiers courants)
        base_names = ["config", "backup", "admin", "database", "db", "app", "server"]
        extensions = [".json", ".yaml", ".yml", ".bak", ".old", ".sql", ".tar.gz", "~"]

        for base in base_names:
            for ext in extensions:
                paths.add(f"/{base}{ext}")

        return sorted(list(paths))

    def _scan_paths(
        self,
        paths: list[str],
        authenticated: bool = False,
        token: str | None = None,
    ) -> None:
        """
        Scanne une liste de chemins et détecte les accès non autorisés.
        """
        fb_cfg          = self.config.force_browser_config
        interesting_codes = set(fb_cfg.get("status_codes_interesting", [200, 201, 301, 302, 403]))

        client = HTTPClient(self.config)
        if authenticated and token:
            client.set_token(token)
        elif not authenticated:
            client.clear_auth()

        found_count = 0

        for path in paths:
            try:
                response = client.get(path, authenticated=authenticated)
                self._count_request()

                status = response.status_code

                if status in interesting_codes:
                    found_count += 1
                    severity = self._determine_severity(path, status, authenticated)

                    if severity:
                        title_prefix = "Non-Auth: " if not authenticated else "Auth User: "
                        self.add_finding(
                            title=f"Force Browse: {title_prefix}{path} → HTTP {status}",
                            severity=severity,
                            description=self._describe_finding(path, status, authenticated),
                            endpoint=f"{self.target_url}{path}",
                            method="GET",
                            parameter="URL path",
                            evidence=(
                                f"HTTP {status} — "
                                f"Content-Type: {response.headers.get('Content-Type', 'unknown')}\n"
                                f"Body (extrait): {response.text[:200]}"
                            ),
                            remediation=self._remediation_for_path(path),
                            cwe_id="CWE-425",
                            cvss_score=self._cvss_for_path(path, status),
                            request_sample=f"GET {path} HTTP/1.1\nHost: {self.target_url}",
                            response_sample=response.text[:300],
                        )
                    else:
                        # Intéressant mais pas forcément une vuln
                        self.log.debug(f"  [{status}] {path}")

            except Exception as e:
                self.log.debug(f"  Erreur sur {path}: {e}")

        self.log.info(f"  → {found_count} chemins intéressants trouvés sur {len(paths)} testés")
        client.close()

    def _scan_sensitive_files(self) -> None:
        """Scanne spécifiquement les fichiers de configuration dangereux."""
        sensitive = [
            "/.env",
            "/.env.local",
            "/.env.production",
            "/config.json",
            "/config.yaml",
            "/.git/config",
            "/.git/HEAD",
            "/.git/COMMIT_EDITMSG",
            "/package.json",
            "/package-lock.json",
            "/docker-compose.yml",
            "/Dockerfile",
            "/.htpasswd",
            "/id_rsa",
            "/backup.sql",
            "/dump.sql",
        ]

        client = HTTPClient(self.config)
        client.clear_auth()

        for path in sensitive:
            try:
                response = client.get(path, authenticated=False)
                self._count_request()

                if response.status_code == 200 and len(response.text) > 5:
                    # Détecter si le contenu semble sensible
                    content = response.text.lower()
                    is_sensitive = any(keyword in content for keyword in [
                        "password", "secret", "key", "token", "database",
                        "postgresql", "mysql", "mongodb", "redis",
                        "private", "credential"
                    ])

                    severity = Severity.CRITICAL if is_sensitive else Severity.HIGH

                    self.add_finding(
                        title=f"Fichier sensible exposé: {path}",
                        severity=severity,
                        description=(
                            f"Le fichier '{path}' est accessible publiquement et "
                            f"{'contient des données potentiellement sensibles (passwords, keys, secrets)' if is_sensitive else 'expose la structure interne de l application'}."
                        ),
                        endpoint=f"{self.target_url}{path}",
                        method="GET",
                        evidence=(
                            f"HTTP 200 — Fichier accessible sans auth\n"
                            f"Contenu: {response.text[:400]}"
                        ),
                        remediation=(
                            f"Supprimer {path} de la racine web. "
                            "Configurer nginx/apache pour interdire l'accès aux fichiers cachés. "
                            "Ne jamais committer de fichiers .env dans git."
                        ),
                        cwe_id="CWE-538",
                        cvss_score=9.8 if is_sensitive else 7.5,
                    )

            except Exception as e:
                self.log.debug(f"  Erreur {path}: {e}")

        client.close()

    def _determine_severity(
        self,
        path: str,
        status: int,
        authenticated: bool,
    ) -> Severity | None:
        """Détermine la sévérité d'un finding basé sur le path et le status."""
        path_lower = path.lower()

        # 403 sans auth = ressource existe mais protégée → INFO only
        if status == 403 and not authenticated:
            if any(p in path_lower for p in ["admin", "internal", ".env", ".git"]):
                return Severity.INFO

        # 200 non authentifié sur admin = CRITICAL
        if status == 200 and not authenticated:
            if any(p in path_lower for p in ["admin", ".env", ".git", "config", "backup"]):
                return Severity.CRITICAL
            if any(p in path_lower for p in self.HIGH_SEVERITY_PATTERNS):
                return Severity.HIGH
            if any(p in path_lower for p in self.MEDIUM_SEVERITY_PATTERNS):
                return Severity.MEDIUM

        # 200 authentifié user sur admin = HIGH
        if status == 200 and authenticated:
            if "admin" in path_lower:
                return Severity.HIGH

        return None

    def _describe_finding(self, path: str, status: int, authenticated: bool) -> str:
        auth_context = "sans authentification" if not authenticated else "avec un compte utilisateur standard"
        return (
            f"Le chemin '{path}' est accessible {auth_context} (HTTP {status}). "
            f"Cette ressource ne devrait pas être accessible dans ce contexte."
        )

    def _remediation_for_path(self, path: str) -> str:
        path_lower = path.lower()
        if ".env" in path_lower or "config" in path_lower:
            return "Supprimer ce fichier de la racine web. Utiliser des variables d'environnement système."
        if ".git" in path_lower:
            return "Configurer nginx/apache pour bloquer l'accès à .git: deny from all"
        if "admin" in path_lower:
            return "Implémenter une vérification de rôle admin sur cet endpoint."
        if "backup" in path_lower or "sql" in path_lower:
            return "Ne jamais stocker les backups dans le dossier web public."
        return "Restreindre l'accès à cette ressource via la configuration du serveur web."

    def _cvss_for_path(self, path: str, status: int) -> float:
        path_lower = path.lower()
        if any(p in path_lower for p in [".env", "config", ".git", "backup.sql"]):
            return 9.1
        if "admin" in path_lower:
            return 8.5
        return 5.3
