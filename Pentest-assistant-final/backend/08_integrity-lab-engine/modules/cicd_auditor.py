"""
cicd_auditor.py — Audit de la Sécurité du Pipeline CI/CD
CWE-506: Embedded Malicious Code (dans les pipelines)
CWE-829: Inclusion of Functionality from Untrusted Control Sphere

Vecteurs testés :
  1. Exposition de fichiers de configuration CI/CD (Jenkinsfile, .gitlab-ci.yml, etc.)
  2. Détection de secrets dans les fichiers de pipeline exposés
  3. Endpoints de déploiement non protégés (webhooks CI/CD)
  4. Exposition de fichiers Docker (Dockerfile, docker-compose.yml)
  5. Variables d'environnement exposées dans les réponses
  6. Endpoints de health/debug révélant des infos de build/déploiement
  7. Actions GitHub sans version pinning (SHA) — typosquat d'actions
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

from core.base_module import BaseModule
from core.result_models import Finding, Severity


class CICDAuditor(BaseModule):

    NAME        = "cicd_auditor"
    DESCRIPTION = "Audit de la sécurité CI/CD et pipelines — CWE-506, CWE-829"
    CWE_ID      = "CWE-506"
    VERSION     = "1.0.0"

    _REMEDIATION_EXPOSED_CICD = (
        "Ne jamais exposer les fichiers de configuration CI/CD via le serveur web. "
        "Configurer le serveur pour bloquer l'accès aux fichiers .github/, .gitlab-ci.yml, etc. "
        "Ajouter ces fichiers aux règles de blocage du serveur web (nginx deny, .htaccess)."
    )

    _REMEDIATION_SECRETS = (
        "Ne jamais stocker de secrets (tokens, passwords, API keys) dans les fichiers de pipeline. "
        "Utiliser les variables d'environnement sécurisées du CI/CD (GitHub Secrets, GitLab CI Variables). "
        "Scanner automatiquement le code avec git-secrets, truffleHog ou detect-secrets. "
        "Référence : OWASP Secrets Management Cheat Sheet."
    )

    _REMEDIATION_WEBHOOK = (
        "Protéger les webhooks CI/CD avec une signature HMAC (GitHub: X-Hub-Signature-256). "
        "Restreindre les webhooks par IP ou token secret. "
        "Ne pas exposer les endpoints de déploiement sur Internet sans authentification."
    )

    # Patterns de secrets dans les fichiers de pipeline
    _SECRET_PATTERNS = [
        (r'(?i)(password|passwd|pwd)\s*[:=]\s*["\']?([^\s"\']{6,})', "Mot de passe"),
        (r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\']?([^\s"\']{10,})',  "Clé API"),
        (r'(?i)(secret[_-]?key|secretkey)\s*[:=]\s*["\']?([^\s"\']{10,})', "Clé secrète"),
        (r'(?i)(token)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})',         "Token"),
        (r'(?i)(aws[_-]?access[_-]?key|aws[_-]?secret)\s*[:=]\s*["\']?([A-Z0-9/+=]{16,})', "Credentials AWS"),
        (r'ghp_[a-zA-Z0-9]{36}',                                       "GitHub Personal Access Token"),
        (r'glpat-[a-zA-Z0-9\-_]{20}',                                 "GitLab Personal Access Token"),
        (r'(?i)DB_PASSWORD\s*=\s*["\']?([^\s"\']{4,})',               "Mot de passe BDD"),
        (r'(?i)DATABASE_URL\s*=\s*["\']?postgresql://[^\s"\']+',      "URL BDD avec credentials"),
        (r'-----BEGIN (?:RSA|EC|OPENSSH) PRIVATE KEY-----',            "Clé privée"),
    ]

    def run(self) -> list[Finding]:
        findings: list[Finding] = []

        # ── Phase 1 : Fichiers CI/CD exposés ─────────────
        self.log.start(phase="exposed_cicd_files")
        findings.extend(self._check_exposed_cicd_files())

        # ── Phase 2 : Secrets dans les fichiers locaux ───
        self.log.start(phase="secrets_in_files")
        findings.extend(self._scan_local_files_for_secrets())

        # ── Phase 3 : Webhooks CI/CD exposés ─────────────
        self.log.start(phase="exposed_webhooks")
        findings.extend(self._check_exposed_webhooks())

        # ── Phase 4 : Infos de build exposées ────────────
        self.log.start(phase="build_info_exposure")
        findings.extend(self._check_build_info_exposure())

        # ── Phase 5 : Actions GitHub sans SHA ────────────
        self.log.start(phase="github_actions_pinning")
        findings.extend(self._check_github_actions_pinning())

        # ── Phase 6 : Variables d'env exposées ───────────
        self.log.start(phase="env_vars_exposure")
        findings.extend(self._check_env_vars_exposure())

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 1 : Fichiers CI/CD exposés via HTTP
    # ─────────────────────────────────────────────────────────

    def _check_exposed_cicd_files(self) -> list[Finding]:
        """Vérifie si des fichiers de pipeline CI/CD sont accessibles via HTTP."""
        findings: list[Finding] = []
        client = self.get_client()
        cicd_files = self.config.modules.cicd_exposed_files

        for i, endpoint in enumerate(cicd_files):
            self.report_progress(i, len(cicd_files), f"CI/CD file: {endpoint}")

            resp = client.get(endpoint)
            if resp is None:
                continue

            if resp.status_code == 200 and len(resp.content) > 0:
                content = resp.text

                # Analyser le contenu pour des secrets
                secrets_found = self._extract_secrets_from_text(content)

                severity = Severity.CRITICAL if secrets_found else Severity.HIGH
                cvss = 9.5 if secrets_found else 7.5

                findings.append(Finding(
                    module_name=self.NAME,
                    severity=severity,
                    title=f"Fichier CI/CD exposé : {endpoint}" + (" — Secrets détectés !" if secrets_found else ""),
                    description=(
                        f"Le fichier de configuration CI/CD '{endpoint}' est accessible "
                        f"publiquement via HTTP (HTTP {resp.status_code}). "
                        f"Ce fichier peut révéler la structure du pipeline, "
                        f"les serveurs de déploiement, les credentials et les secrets. "
                        + (f"⚠️ {len(secrets_found)} secret(s) potentiel(s) détecté(s) !" if secrets_found else "")
                    ),
                    endpoint=endpoint,
                    method="GET",
                    evidence=(
                        f"HTTP {resp.status_code} — {len(resp.content)} bytes\n"
                        f"Contenu (début): {content[:300]}\n"
                        + (f"Secrets détectés: {[s[0] for s in secrets_found[:3]]}" if secrets_found else "")
                    ),
                    response_sample=content[:500],
                    remediation=self._REMEDIATION_EXPOSED_CICD,
                    cwe_id=self.CWE_ID,
                    cvss_score=cvss,
                    extra={"endpoint": endpoint, "size": len(resp.content), "secrets": [s[0] for s in secrets_found]}
                ))

        return findings

    def _extract_secrets_from_text(self, text: str) -> list[tuple[str, str]]:
        """Extrait les secrets potentiels d'un texte avec les patterns définis."""
        found = []
        for pattern, secret_type in self._SECRET_PATTERNS:
            matches = re.findall(pattern, text)
            if matches:
                # Masquer la valeur pour ne pas l'afficher en clair
                for match in matches[:2]:
                    val = match[1] if isinstance(match, tuple) and len(match) > 1 else str(match)
                    masked = val[:3] + "***" + val[-2:] if len(val) > 5 else "***"
                    found.append((secret_type, masked))
        return found

    # ─────────────────────────────────────────────────────────
    # PHASE 2 : Secrets dans les fichiers locaux
    # ─────────────────────────────────────────────────────────

    def _scan_local_files_for_secrets(self) -> list[Finding]:
        """Scanne les fichiers du projet pour détecter des secrets en clair."""
        findings: list[Finding] = []

        project_path = Path(self.config.modules.supply_chain_project_path).resolve()

        # Fichiers à scanner
        target_extensions = [
            ".yml", ".yaml", ".json", ".env", ".sh", ".bat",
            ".tf", ".tfvars", ".conf", ".config", ".ini",
            ".properties", ".xml", ".toml",
        ]
        target_names = [
            "Jenkinsfile", "Dockerfile", "Makefile",
            ".travis.yml", ".drone.yml", "Procfile",
        ]

        files_to_scan: list[Path] = []
        for ext in target_extensions:
            files_to_scan.extend(project_path.rglob(f"*{ext}"))
        for name in target_names:
            files_to_scan.extend(project_path.rglob(name))

        # Exclure node_modules, .git, venv, etc.
        exclude_dirs = {"node_modules", ".git", "venv", "__pycache__", "dist", "build", ".tox"}
        files_to_scan = [
            f for f in files_to_scan
            if not any(d in f.parts for d in exclude_dirs)
        ]

        self.log.success("files_to_scan", count=len(files_to_scan))

        for i, file_path in enumerate(files_to_scan[:100]):  # Limiter à 100 fichiers
            self.report_progress(i, min(len(files_to_scan), 100), f"Scanning: {file_path.name}")

            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
                secrets = self._extract_secrets_from_text(content)

                if secrets:
                    # Trouver les lignes concernées (pour le contexte)
                    secret_lines = []
                    lines = content.splitlines()
                    for line_no, line in enumerate(lines, 1):
                        for pattern, _ in self._SECRET_PATTERNS:
                            if re.search(pattern, line):
                                # Masquer la valeur
                                masked_line = re.sub(r'([:=]\s*["\']?)([^\s"\']{4,})', r'\1***', line)
                                secret_lines.append(f"  L.{line_no}: {masked_line.strip()[:80]}")

                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.CRITICAL,
                        title=f"Secret(s) détecté(s) dans {file_path.name}",
                        description=(
                            f"{len(secrets)} secret(s) potentiel(s) détecté(s) dans "
                            f"'{file_path}': {[s[0] for s in secrets]}. "
                            f"Ces secrets peuvent être exposés dans les logs CI/CD, "
                            f"l'historique Git, ou accessibles à des développeurs non autorisés."
                        ),
                        endpoint=str(file_path),
                        method="STATIC",
                        evidence=(
                            f"Fichier: {file_path}\n"
                            f"Types de secrets: {[s[0] for s in secrets]}\n"
                            f"Lignes concernées:\n" + "\n".join(secret_lines[:5])
                        ),
                        remediation=self._REMEDIATION_SECRETS,
                        cwe_id="CWE-312",
                        cvss_score=9.5,
                        extra={
                            "file": str(file_path),
                            "secret_types": [s[0] for s in secrets],
                            "count": len(secrets)
                        }
                    ))

            except (OSError, PermissionError) as e:
                self.log.error("file_scan_error", file=str(file_path), error=str(e))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 3 : Webhooks CI/CD exposés
    # ─────────────────────────────────────────────────────────

    def _check_exposed_webhooks(self) -> list[Finding]:
        """Détecte des endpoints de webhook CI/CD non protégés."""
        findings: list[Finding] = []
        client = self.get_client()

        webhook_endpoints = [
            "/webhook",
            "/webhooks",
            "/hooks",
            "/deploy",
            "/deployment",
            "/api/webhook",
            "/api/deploy",
            "/api/github/webhook",
            "/api/gitlab/webhook",
            "/api/bitbucket/webhook",
            "/jenkins/build",
            "/build",
            "/trigger",
            "/api/trigger",
            "/api/pipeline/trigger",
        ]

        for endpoint in webhook_endpoints:
            self.report_progress(0, len(webhook_endpoints), f"Webhook: {endpoint}")

            # Test GET
            resp_get = client.get(endpoint)
            # Test POST sans signature (simule un webhook non authentifié)
            resp_post = client.post(endpoint, json={"action": "push", "ref": "refs/heads/main"})

            for resp, method in [(resp_get, "GET"), (resp_post, "POST")]:
                if resp is None:
                    continue

                if resp.status_code in (200, 201):
                    # Vérifier si la réponse contient des infos de déploiement
                    resp_str = resp.text.lower()
                    deploy_indicators = ["deploy", "build", "pipeline", "success", "trigger", "job"]
                    indicators_found = [d for d in deploy_indicators if d in resp_str]

                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.HIGH,
                        title=f"Webhook CI/CD exposé sans authentification : {endpoint}",
                        description=(
                            f"L'endpoint de webhook '{endpoint}' est accessible sans authentification "
                            f"({method} → HTTP {resp.status_code}). "
                            f"Un attaquant peut déclencher des déploiements non autorisés, "
                            f"modifier le pipeline ou injecter du code malveillant."
                            + (f" Indicateurs: {indicators_found}" if indicators_found else "")
                        ),
                        endpoint=endpoint,
                        method=method,
                        evidence=(
                            f"HTTP {resp.status_code} sans authentification\n"
                            f"Indicateurs trouvés: {indicators_found}"
                        ),
                        remediation=self._REMEDIATION_WEBHOOK,
                        cwe_id=self.CWE_ID,
                        cvss_score=8.1,
                        extra={"method": method, "indicators": indicators_found}
                    ))
                    break

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 4 : Informations de build exposées
    # ─────────────────────────────────────────────────────────

    def _check_build_info_exposure(self) -> list[Finding]:
        """Détecte les endpoints qui révèlent des informations de build/version sensibles."""
        findings: list[Finding] = []
        client = self.get_client()

        info_endpoints = [
            "/health",
            "/actuator/info",
            "/actuator/env",
            "/version",
            "/api/version",
            "/api/info",
            "/info",
            "/status",
            "/api/status",
            "/build-info",
        ]

        for endpoint in info_endpoints:
            resp = client.get(endpoint)
            if resp is None or resp.status_code != 200:
                continue

            try:
                data = resp.json()
                data_str = json.dumps(data, indent=2)

                # Informations sensibles dans les réponses d'info
                sensitive_patterns = {
                    "git.commit": "Hash de commit Git (révèle la version exacte)",
                    "git.branch": "Branche Git",
                    "build.version": "Version de build",
                    "database.url": "URL de base de données",
                    "server.port": "Port du serveur",
                    "classpath": "Classpath Java (révèle les dépendances)",
                    "env.": "Variables d'environnement",
                    "password": "Mot de passe en clair",
                    "secret": "Secret exposé",
                    "private_key": "Clé privée",
                }

                found_sensitive = {}
                for pattern, description in sensitive_patterns.items():
                    if pattern.lower() in data_str.lower():
                        found_sensitive[pattern] = description

                if found_sensitive:
                    severity = Severity.HIGH if any(
                        k in found_sensitive for k in ["password", "secret", "private_key", "database.url"]
                    ) else Severity.MEDIUM

                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=severity,
                        title=f"Informations sensibles de build/env exposées via {endpoint}",
                        description=(
                            f"L'endpoint {endpoint} expose des informations sensibles : "
                            f"{list(found_sensitive.values()[:3])}. "
                            f"Ces informations peuvent aider un attaquant à cibler "
                            f"des vulnérabilités spécifiques ou à accéder aux systèmes internes."
                        ),
                        endpoint=endpoint,
                        method="GET",
                        evidence=(
                            f"Informations exposées: {found_sensitive}\n"
                            f"Extrait: {data_str[:400]}"
                        ),
                        remediation=(
                            "Désactiver les endpoints d'information en production. "
                            "Si nécessaire, les protéger par authentification et ne pas exposer "
                            "les détails de l'infrastructure (DB URL, secrets, classpath)."
                        ),
                        cwe_id="CWE-497",
                        cvss_score=7.5 if severity == Severity.HIGH else 5.3,
                        extra={"sensitive_keys": list(found_sensitive.keys())}
                    ))

            except (json.JSONDecodeError, TypeError):
                pass

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 5 : GitHub Actions sans SHA pinning
    # ─────────────────────────────────────────────────────────

    def _check_github_actions_pinning(self) -> list[Finding]:
        """
        Vérifie si les actions GitHub utilisent des tags de version (v1, v2)
        au lieu de SHA de commit. Les tags peuvent être réassignés (supply chain attack).
        """
        findings: list[Finding] = []

        project_path = Path(self.config.modules.supply_chain_project_path).resolve()
        workflow_dir = project_path / ".github" / "workflows"

        if not workflow_dir.exists():
            return []

        for workflow_file in workflow_dir.glob("*.yml"):
            try:
                content = workflow_file.read_text(encoding="utf-8")

                # Détecter les uses: actions/xxx@vN (tag, pas SHA)
                # SHA correct: uses: actions/checkout@a81bbbf8298c...  (40 chars hex)
                # Tag incorrect: uses: actions/checkout@v3
                tag_pattern = re.compile(r'uses:\s+([a-zA-Z0-9_\-./]+)@(v\d+(?:\.\d+)*|main|master|latest|develop)')
                sha_pattern = re.compile(r'uses:\s+([a-zA-Z0-9_\-./]+)@([a-f0-9]{40})')

                tag_matches = tag_pattern.findall(content)
                sha_matches = sha_pattern.findall(content)

                unpinned_actions = [
                    f"{action}@{tag}"
                    for action, tag in tag_matches
                ]

                if unpinned_actions:
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.HIGH,
                        title=f"{len(unpinned_actions)} actions GitHub sans SHA pinning dans {workflow_file.name}",
                        description=(
                            f"Le workflow '{workflow_file.name}' utilise des actions GitHub "
                            f"référencées par tag de version (ex: @v3, @main) plutôt que par SHA de commit. "
                            f"Un attaquant qui compromet le dépôt d'une action peut réassigner "
                            f"le tag vers du code malveillant (supply chain attack). "
                            f"Actions non épinglées: {unpinned_actions[:5]}"
                        ),
                        endpoint=str(workflow_file),
                        method="STATIC",
                        evidence=(
                            f"Actions avec tags: {unpinned_actions[:5]}\n"
                            f"Actions avec SHA (sécurisées): {[f'{a}@{s[:8]}...' for a,s in sha_matches[:3]]}"
                        ),
                        remediation=(
                            "Épingler chaque action GitHub à un SHA de commit complet (40 chars). "
                            "Exemple sécurisé: `uses: actions/checkout@a81bbbf8298c0fa03ea29cdc473d45769f953675` "
                            "Utiliser Dependabot ou Renovate pour gérer les mises à jour épinglées. "
                            "Référence : GitHub Actions Security Best Practices."
                        ),
                        cwe_id="CWE-494",
                        cvss_score=7.5,
                        extra={
                            "workflow": str(workflow_file),
                            "unpinned_actions": unpinned_actions,
                            "count": len(unpinned_actions),
                        }
                    ))

            except (OSError, Exception) as e:
                self.log.error("workflow_scan_error", file=str(workflow_file), error=str(e))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 6 : Variables d'environnement exposées
    # ─────────────────────────────────────────────────────────

    def _check_env_vars_exposure(self) -> list[Finding]:
        """Vérifie si des variables d'environnement sont exposées dans les réponses API."""
        findings: list[Finding] = []
        client = self.get_client()

        env_endpoints = [
            "/actuator/env",
            "/api/debug/env",
            "/api/config",
            "/debug/vars",
            "/api/health/detailed",
            "/_debug",
        ]

        for endpoint in env_endpoints:
            resp = client.get(endpoint)
            if resp is None or resp.status_code != 200:
                continue

            try:
                data_str = json.dumps(resp.json())
            except (json.JSONDecodeError, TypeError):
                data_str = resp.text

            # Chercher des patterns de variables d'env avec valeurs sensibles
            env_secrets = self._extract_secrets_from_text(data_str)

            if env_secrets:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.CRITICAL,
                    title=f"Variables d'environnement avec secrets exposées via {endpoint}",
                    description=(
                        f"L'endpoint {endpoint} expose des variables d'environnement "
                        f"contenant des secrets: {[s[0] for s in env_secrets]}. "
                        f"Ces secrets peuvent inclure des tokens d'API, "
                        f"des credentials de base de données, des clés privées."
                    ),
                    endpoint=endpoint,
                    method="GET",
                    evidence=f"Types de secrets trouvés: {[s[0] for s in env_secrets]}\nExtrait: {data_str[:300]}",
                    remediation=(
                        "Désactiver immédiatement l'endpoint exposant les variables d'environnement. "
                        "Tourner (renouveler) tous les secrets exposés. "
                        + self._REMEDIATION_SECRETS
                    ),
                    cwe_id="CWE-312",
                    cvss_score=10.0,
                    extra={"secret_types": [s[0] for s in env_secrets]}
                ))
            elif len(data_str) > 100:
                # Beaucoup de vars d'env sans secrets identifiés = info leak quand même
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.MEDIUM,
                    title=f"Variables d'environnement exposées (sans secrets identifiés) : {endpoint}",
                    description=(
                        f"L'endpoint {endpoint} expose des variables d'environnement "
                        f"même sans secrets détectés. Ces informations révèlent "
                        f"la configuration interne de l'application."
                    ),
                    endpoint=endpoint,
                    method="GET",
                    evidence=f"Extrait: {data_str[:200]}",
                    remediation="Désactiver les endpoints d'exposition des variables d'environnement.",
                    cwe_id="CWE-497",
                    cvss_score=5.3,
                ))

        return findings
