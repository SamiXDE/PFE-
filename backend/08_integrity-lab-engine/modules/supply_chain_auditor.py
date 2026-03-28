"""
supply_chain_auditor.py — Audit de la Chaîne d'Approvisionnement Logicielle
CWE-829: Inclusion of Functionality from Untrusted Control Sphere
CWE-494: Download of Code Without Integrity Check
CWE-830: Inclusion of Web Functionality from an Untrusted Source

Vecteurs testés :
  1. Audit des dépendances npm (package.json / npm audit)
  2. Audit des dépendances Python (requirements.txt / pip-audit)
  3. Détection de packages typosquattés (noms proches de packages populaires)
  4. Vérification des attributs d'intégrité SRI sur les scripts externes (HTML pages)
  5. Détection de CDN non fiables utilisés dans les pages HTML
  6. Vérification des endpoints de mise à jour sans vérification de signature
  7. Scan des fichiers de lock pour détecter des versions vulnérables connues
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from core.base_module import BaseModule
from core.result_models import Finding, Severity


class SupplyChainAuditor(BaseModule):

    NAME        = "supply_chain_auditor"
    DESCRIPTION = "Audit de la chaîne d'approvisionnement — CWE-829, CWE-494"
    CWE_ID      = "CWE-829"
    VERSION     = "1.0.0"

    _REMEDIATION_SRI = (
        "Ajouter l'attribut integrity (SRI — Subresource Integrity) à tous les scripts "
        "et feuilles de style chargés depuis des CDN externes. "
        "Exemple: <script src='...' integrity='sha384-...' crossorigin='anonymous'> "
        "Référence : MDN Subresource Integrity, OWASP Supply Chain Security."
    )

    _REMEDIATION_DEPS = (
        "Maintenir les dépendances à jour et auditer régulièrement avec `npm audit` ou `pip-audit`. "
        "Utiliser un gestionnaire de packages interne/mirror validé. "
        "Implémenter des fichiers de lock (package-lock.json, Pipfile.lock). "
        "Référence : OWASP Software Component Verification Standard."
    )

    _REMEDIATION_UPDATE = (
        "Vérifier la signature cryptographique des mises à jour avant installation. "
        "Utiliser HTTPS avec certificate pinning pour les endpoints de mise à jour. "
        "Implémenter un mécanisme de rollback en cas de mise à jour compromise. "
        "Référence : NIST SP 800-193 Platform Firmware Resiliency Guidelines."
    )

    # CDN de confiance (liste blanche)
    _TRUSTED_CDNS = {
        "cdn.jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com",
        "code.jquery.com", "ajax.googleapis.com", "maxcdn.bootstrapcdn.com",
        "stackpath.bootstrapcdn.com", "fonts.googleapis.com", "fonts.gstatic.com",
    }

    # Packages typosquattés connus (à vérifier dans les dépendances)
    _TYPOSQUAT_MAP = {
        # npm typosquats
        "crossenv":      "cross-env",
        "node-opencv2":  "node-opencv",
        "babelcli":      "babel-cli",
        "lodash.clonedeep2": "lodash.clonedeep",
        "color.js":      "colors",
        "mongose":       "mongoose",
        "reqests":       "requests",
        # pip typosquats
        "colourama":     "colorama",
        "djago":         "django",
        "urlib3":        "urllib3",
        "pyyaml2":       "pyyaml",
        "setup-tools":   "setuptools",
        "python-dateutil2": "python-dateutil",
        "requestes":     "requests",
        "flask2":        "flask",
        "numpy2":        "numpy",
        "pandas2":       "pandas",
    }

    def run(self) -> list[Finding]:
        findings: list[Finding] = []

        project_path = Path(self.config.modules.supply_chain_project_path).resolve()

        # ── Phase 1 : Audit npm ───────────────────────────
        self.log.start(phase="npm_audit", path=str(project_path))
        findings.extend(self._audit_npm(project_path))

        # ── Phase 2 : Audit pip ───────────────────────────
        self.log.start(phase="pip_audit", path=str(project_path))
        findings.extend(self._audit_pip(project_path))

        # ── Phase 3 : Détection typosquats ───────────────
        self.log.start(phase="typosquat_detection")
        findings.extend(self._detect_typosquats(project_path))

        # ── Phase 4 : Vérification SRI HTML ──────────────
        self.log.start(phase="sri_check")
        findings.extend(self._check_sri_in_html())

        # ── Phase 5 : CDN non fiables ─────────────────────
        self.log.start(phase="cdn_check")
        findings.extend(self._check_untrusted_cdns())

        # ── Phase 6 : Endpoints de mise à jour ───────────
        self.log.start(phase="update_endpoints")
        findings.extend(self._check_update_endpoints())

        # ── Phase 7 : Fichiers de lock manquants ─────────
        self.log.start(phase="lockfile_check")
        findings.extend(self._check_lockfiles(project_path))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 1 : Audit npm
    # ─────────────────────────────────────────────────────────

    def _audit_npm(self, project_path: Path) -> list[Finding]:
        """Lance npm audit et analyse les résultats."""
        findings: list[Finding] = []

        # Chercher package.json récursivement (target-app, frontend, etc.)
        package_files = list(project_path.rglob("package.json"))
        # Exclure node_modules
        package_files = [p for p in package_files if "node_modules" not in str(p)]

        if not package_files:
            self.log.warning("no_package_json_found", path=str(project_path))
            return []

        for pkg_file in package_files[:5]:  # Limiter à 5 fichiers
            self.report_progress(0, len(package_files), f"npm audit: {pkg_file}")

            try:
                # Lire le package.json pour analyse statique
                with open(pkg_file, "r", encoding="utf-8") as f:
                    pkg_data = json.load(f)

                findings.extend(self._analyze_package_json(pkg_file, pkg_data))

                # Tenter npm audit si npm est disponible
                npm_dir = pkg_file.parent
                npm_findings = self._run_npm_audit(npm_dir)
                findings.extend(npm_findings)

            except (json.JSONDecodeError, OSError) as e:
                self.log.error("package_json_read_error", file=str(pkg_file), error=str(e))

        return findings

    def _analyze_package_json(self, pkg_file: Path, pkg_data: dict) -> list[Finding]:
        """Analyse statique du package.json."""
        findings: list[Finding] = []

        all_deps = {}
        all_deps.update(pkg_data.get("dependencies", {}))
        all_deps.update(pkg_data.get("devDependencies", {}))

        # Vérifier les scripts suspects (lifecycle hooks)
        scripts = pkg_data.get("scripts", {})
        dangerous_scripts = {
            "preinstall": "Exécuté AVANT l'installation — peut télécharger du code malveillant",
            "postinstall": "Exécuté APRÈS l'installation — peut exfiltrer des données",
            "prepare": "Exécuté lors du npm install",
        }

        for script_name, danger_desc in dangerous_scripts.items():
            if script_name in scripts:
                script_cmd = scripts[script_name]
                # Scripts avec curl/wget/eval/exec = très suspects
                suspicious_commands = ["curl", "wget", "eval", "exec", "http://", "https://"]
                if any(cmd in script_cmd for cmd in suspicious_commands):
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.CRITICAL,
                        title=f"Script npm '{script_name}' suspect dans {pkg_file.name}",
                        description=(
                            f"Le script '{script_name}' dans {pkg_file} contient des commandes "
                            f"potentiellement malveillantes: '{script_cmd[:100]}'. "
                            f"{danger_desc}. "
                            f"Des packages malveillants utilisent ces hooks pour exécuter du code "
                            f"lors de l'installation (supply chain attack)."
                        ),
                        endpoint=str(pkg_file),
                        method="STATIC",
                        parameter=f"scripts.{script_name}",
                        evidence=f"Script: {script_name}: \"{script_cmd}\"",
                        remediation=(
                            "Auditer tous les scripts lifecycle avant installation. "
                            "Utiliser --ignore-scripts lors de npm install en production. "
                            "Vérifier les dépendances sur npmjs.com et GitHub."
                        ),
                        cwe_id=self.CWE_ID,
                        cvss_score=9.8,
                        extra={"script": script_name, "command": script_cmd}
                    ))

        # Vérifier les versions avec wildcards (^ ou * = non déterministe)
        wildcard_deps = [
            (name, ver) for name, ver in all_deps.items()
            if ver.startswith("*") or (ver.startswith("^") and ver.count(".") < 2)
        ]
        if len(wildcard_deps) > 5:
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.MEDIUM,
                title=f"{len(wildcard_deps)} dépendances avec versions wildcards dans {pkg_file.name}",
                description=(
                    f"{len(wildcard_deps)} dépendances utilisent des wildcards de version "
                    f"(^, *), ce qui signifie que npm peut installer n'importe quelle version "
                    f"compatible, y compris des versions compromises ou vulnérables publiées après."
                ),
                endpoint=str(pkg_file),
                method="STATIC",
                evidence=f"Exemples: {dict(wildcard_deps[:5])}",
                remediation=(
                    "Utiliser des versions exactes (pinning) ou un fichier package-lock.json. "
                    "Envisager npm shrinkwrap pour fixer les versions transitives."
                ),
                cwe_id="CWE-494",
                cvss_score=5.3,
                extra={"wildcard_deps": dict(wildcard_deps[:10])}
            ))

        return findings

    def _run_npm_audit(self, npm_dir: Path) -> list[Finding]:
        """Exécute npm audit --json si npm est disponible."""
        findings: list[Finding] = []

        try:
            result = subprocess.run(
                ["npm", "audit", "--json", "--audit-level=moderate"],
                cwd=str(npm_dir),
                capture_output=True,
                text=True,
                timeout=60,
            )

            if not result.stdout:
                return []

            audit_data = json.loads(result.stdout)
            vulnerabilities = audit_data.get("vulnerabilities", {})

            for pkg_name, vuln_info in vulnerabilities.items():
                severity_str = vuln_info.get("severity", "moderate")
                severity_map = {
                    "critical": Severity.CRITICAL,
                    "high":     Severity.HIGH,
                    "moderate": Severity.MEDIUM,
                    "low":      Severity.LOW,
                }
                severity = severity_map.get(severity_str, Severity.MEDIUM)

                via = vuln_info.get("via", [])
                cves = [v.get("cve") for v in via if isinstance(v, dict) and v.get("cve")]

                findings.append(Finding(
                    module_name=self.NAME,
                    severity=severity,
                    title=f"Dépendance npm vulnérable : {pkg_name} ({severity_str})",
                    description=(
                        f"Le package npm '{pkg_name}' version {vuln_info.get('range', 'N/A')} "
                        f"contient une vulnérabilité de sévérité {severity_str}. "
                        f"CVEs: {', '.join(cves) if cves else 'N/A'}. "
                        f"Fix disponible: {'Oui' if vuln_info.get('fixAvailable') else 'Non'}."
                    ),
                    endpoint=str(npm_dir / "package.json"),
                    method="AUDIT",
                    evidence=(
                        f"Package: {pkg_name}\n"
                        f"Sévérité: {severity_str}\n"
                        f"Range vulnérable: {vuln_info.get('range', 'N/A')}\n"
                        f"CVEs: {cves}"
                    ),
                    remediation=f"Exécuter `npm audit fix` dans {npm_dir}. " + self._REMEDIATION_DEPS,
                    cwe_id="CWE-1395",
                    cvss_score={"critical": 9.5, "high": 7.5, "moderate": 5.3, "low": 3.1}.get(severity_str, 5.0),
                    extra={"package": pkg_name, "cves": cves, "fix_available": vuln_info.get("fixAvailable")}
                ))

        except FileNotFoundError:
            self.log.warning("npm non disponible — audit ignoré")
        except subprocess.TimeoutExpired:
            self.log.warning("npm_audit_timeout")
        except (json.JSONDecodeError, KeyError) as e:
            self.log.error("npm_audit_parse_error", error=str(e))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 2 : Audit pip
    # ─────────────────────────────────────────────────────────

    def _audit_pip(self, project_path: Path) -> list[Finding]:
        """Analyse les requirements.txt et lance pip-audit si disponible."""
        findings: list[Finding] = []

        req_files = list(project_path.rglob("requirements*.txt"))
        req_files += list(project_path.rglob("Pipfile"))

        if not req_files:
            self.log.warning("no_requirements_found")
            return []

        for req_file in req_files[:5]:
            self.report_progress(0, len(req_files), f"pip audit: {req_file}")

            try:
                with open(req_file, "r", encoding="utf-8") as f:
                    content = f.read()

                # Analyse statique des requirements
                findings.extend(self._analyze_requirements(req_file, content))

            except OSError as e:
                self.log.error("requirements_read_error", error=str(e))

        # Tenter pip-audit si disponible
        try:
            result = subprocess.run(
                [sys.executable, "-m", "pip_audit", "--format=json", "--progress-spinner=off"],
                capture_output=True,
                text=True,
                timeout=120,
                cwd=str(project_path),
            )
            if result.stdout:
                pip_findings = self._parse_pip_audit_output(result.stdout)
                findings.extend(pip_findings)
        except FileNotFoundError:
            self.log.warning("pip-audit non disponible")
        except subprocess.TimeoutExpired:
            self.log.warning("pip_audit_timeout")
        except Exception as e:
            self.log.error("pip_audit_error", error=str(e))

        return findings

    def _analyze_requirements(self, req_file: Path, content: str) -> list[Finding]:
        """Analyse statique d'un fichier requirements.txt."""
        findings: list[Finding] = []
        lines = [l.strip() for l in content.splitlines() if l.strip() and not l.startswith("#")]

        unpinned = []
        for line in lines:
            # Packages sans version fixe
            if "==" not in line and ">=" not in line and line and not line.startswith("-"):
                pkg_name = re.split(r"[>=<!]", line)[0].strip()
                if pkg_name:
                    unpinned.append(pkg_name)

        if unpinned:
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.MEDIUM,
                title=f"{len(unpinned)} dépendances Python sans version fixe dans {req_file.name}",
                description=(
                    f"{len(unpinned)} packages Python n'ont pas de version fixée dans {req_file}. "
                    f"Sans versioning exact, pip peut installer des versions compromises ou vulnérables."
                ),
                endpoint=str(req_file),
                method="STATIC",
                evidence=f"Packages non fixés: {unpinned[:10]}",
                remediation="Fixer toutes les versions avec `==` et utiliser `pip freeze > requirements.txt`.",
                cwe_id="CWE-494",
                cvss_score=4.3,
                extra={"unpinned_packages": unpinned}
            ))

        return findings

    def _parse_pip_audit_output(self, output: str) -> list[Finding]:
        """Parse la sortie JSON de pip-audit."""
        findings: list[Finding] = []
        try:
            data = json.loads(output)
            for dep in data.get("dependencies", []):
                for vuln in dep.get("vulns", []):
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.HIGH,
                        title=f"Dépendance Python vulnérable : {dep.get('name')} {dep.get('version')}",
                        description=(
                            f"Le package '{dep.get('name')}' version {dep.get('version')} "
                            f"est affecté par {vuln.get('id', 'N/A')}: {vuln.get('description', '')[:200]}"
                        ),
                        endpoint="requirements.txt",
                        method="AUDIT",
                        evidence=f"CVE/Advisory: {vuln.get('id')}\nFix: {vuln.get('fix_versions', 'N/A')}",
                        remediation=f"Mettre à jour vers: {vuln.get('fix_versions', 'voir advisory')}. " + self._REMEDIATION_DEPS,
                        cwe_id="CWE-1395",
                        cvss_score=7.5,
                        extra={"package": dep.get("name"), "version": dep.get("version"), "vuln_id": vuln.get("id")}
                    ))
        except (json.JSONDecodeError, KeyError) as e:
            self.log.error("pip_audit_parse_error", error=str(e))
        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 3 : Détection Typosquats
    # ─────────────────────────────────────────────────────────

    def _detect_typosquats(self, project_path: Path) -> list[Finding]:
        """Détecte des packages typosquattés dans les fichiers de dépendances."""
        findings: list[Finding] = []

        # Collecter tous les packages utilisés
        all_packages: set[str] = set()

        for pkg_file in project_path.rglob("package.json"):
            if "node_modules" in str(pkg_file):
                continue
            try:
                with open(pkg_file, "r") as f:
                    data = json.load(f)
                all_packages.update(data.get("dependencies", {}).keys())
                all_packages.update(data.get("devDependencies", {}).keys())
            except Exception:
                pass

        for req_file in project_path.rglob("requirements*.txt"):
            try:
                with open(req_file, "r") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            pkg = re.split(r"[>=<![\s]", line)[0].lower().strip()
                            if pkg:
                                all_packages.add(pkg)
            except Exception:
                pass

        # Vérifier les typosquats connus
        for pkg in all_packages:
            pkg_lower = pkg.lower()
            if pkg_lower in self._TYPOSQUAT_MAP:
                legitimate = self._TYPOSQUAT_MAP[pkg_lower]
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.CRITICAL,
                    title=f"Package typosquat détecté : '{pkg}' (légitime: '{legitimate}')",
                    description=(
                        f"Le package '{pkg}' est un typosquat connu du package légitime '{legitimate}'. "
                        f"Des packages typosquattés contiennent souvent du code malveillant "
                        f"qui vole des credentials, installe des backdoors ou exfiltre des données "
                        f"lors de l'installation (npm install / pip install)."
                    ),
                    endpoint="package.json / requirements.txt",
                    method="STATIC",
                    evidence=f"Package trouvé: '{pkg}' → probablement un typosquat de '{legitimate}'",
                    remediation=(
                        f"Remplacer immédiatement '{pkg}' par le package légitime '{legitimate}'. "
                        f"Inspecter le code pour détecter toute exécution malveillante. "
                        f"Vérifier si des credentials ont été exposés."
                    ),
                    cwe_id=self.CWE_ID,
                    cvss_score=9.8,
                    extra={"typosquat": pkg, "legitimate": legitimate}
                ))
                continue

            # Détection heuristique : nom très proche d'un package populaire
            popular_packages = [
                "requests", "flask", "django", "numpy", "pandas", "scipy",
                "lodash", "express", "react", "vue", "angular", "axios",
                "colorama", "setuptools", "urllib3", "pyyaml",
            ]
            for popular in popular_packages:
                if pkg_lower != popular and self._levenshtein(pkg_lower, popular) <= 2:
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.HIGH,
                        title=f"Package suspect '{pkg}' ressemble à '{popular}' (distance Levenshtein ≤ 2)",
                        description=(
                            f"Le package '{pkg}' a un nom très proche du package populaire '{popular}' "
                            f"(distance de Levenshtein: {self._levenshtein(pkg_lower, popular)}). "
                            f"Il peut s'agir d'un typosquat non répertorié."
                        ),
                        endpoint="dependencies",
                        method="STATIC",
                        evidence=f"'{pkg}' vs '{popular}' — distance: {self._levenshtein(pkg_lower, popular)}",
                        remediation=f"Vérifier que '{pkg}' est bien le package voulu sur npmjs.com ou pypi.org.",
                        cwe_id=self.CWE_ID,
                        cvss_score=7.5,
                        extra={"package": pkg, "similar_to": popular, "distance": self._levenshtein(pkg_lower, popular)}
                    ))

        return findings

    def _levenshtein(self, s1: str, s2: str) -> int:
        """Calcule la distance de Levenshtein entre deux chaînes."""
        if len(s1) < len(s2):
            return self._levenshtein(s2, s1)
        if len(s2) == 0:
            return len(s1)
        prev_row = list(range(len(s2) + 1))
        for i, c1 in enumerate(s1):
            curr_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions  = prev_row[j + 1] + 1
                deletions   = curr_row[j] + 1
                substitutions = prev_row[j] + (c1 != c2)
                curr_row.append(min(insertions, deletions, substitutions))
            prev_row = curr_row
        return prev_row[-1]

    # ─────────────────────────────────────────────────────────
    # PHASE 4 : Vérification SRI
    # ─────────────────────────────────────────────────────────

    def _check_sri_in_html(self) -> list[Finding]:
        """
        Récupère les pages HTML de l'application et vérifie
        que les scripts/styles externes ont l'attribut integrity (SRI).
        """
        findings: list[Finding] = []
        client = self.get_client()
        html_endpoints = self.config.modules.integrity_check_endpoints

        for endpoint in html_endpoints:
            self.report_progress(0, len(html_endpoints), f"SRI check: {endpoint}")

            resp = client.get(endpoint, extra_headers={"Accept": "text/html"})
            if resp is None or resp.status_code != 200:
                continue

            content_type = resp.headers.get("content-type", "")
            if "html" not in content_type and "<html" not in resp.text[:200].lower():
                continue

            sri_findings = self._analyze_html_for_sri(endpoint, resp.text)
            findings.extend(sri_findings)

        # Aussi scanner les fichiers HTML locaux si présents
        project_path = Path(self.config.modules.supply_chain_project_path)
        html_files = list(project_path.rglob("*.html"))[:20]
        for html_file in html_files:
            if "node_modules" in str(html_file) or "dist" in str(html_file):
                continue
            try:
                content = html_file.read_text(encoding="utf-8", errors="ignore")
                sri_findings = self._analyze_html_for_sri(str(html_file), content)
                findings.extend(sri_findings[:3])  # Limiter
            except OSError:
                pass

        return findings

    def _analyze_html_for_sri(self, source: str, html: str) -> list[Finding]:
        """Analyse le HTML pour détecter des ressources externes sans SRI."""
        findings: list[Finding] = []

        # Détecter les <script src="..."> sans integrity
        script_pattern = re.compile(
            r'<script[^>]+src=["\']([^"\']+)["\'][^>]*>',
            re.IGNORECASE
        )
        link_pattern = re.compile(
            r'<link[^>]+href=["\']([^"\']+)["\'][^>]*>',
            re.IGNORECASE
        )

        for pattern, tag_type in [(script_pattern, "script"), (link_pattern, "stylesheet")]:
            for match in pattern.finditer(html):
                full_tag = match.group(0)
                src_url  = match.group(1)

                # Ignorer les ressources locales
                if not src_url.startswith("http"):
                    continue

                # Parser le domaine
                parsed = urlparse(src_url)
                domain = parsed.netloc

                # Vérifier si integrity est présent
                has_integrity = "integrity=" in full_tag.lower()
                has_crossorigin = "crossorigin=" in full_tag.lower()

                if not has_integrity:
                    # CDN de confiance sans SRI = élevé
                    # CDN inconnu sans SRI = critique
                    is_trusted_cdn = any(cdn in domain for cdn in self._TRUSTED_CDNS)
                    severity = Severity.HIGH if is_trusted_cdn else Severity.CRITICAL
                    cvss = 7.5 if is_trusted_cdn else 9.3

                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=severity,
                        title=f"Ressource externe sans SRI : {domain} ({tag_type})",
                        description=(
                            f"La ressource externe {src_url} chargée dans {source} "
                            f"n'a pas d'attribut integrity (SRI — Subresource Integrity). "
                            f"Si le CDN est compromis (supply chain attack), du JavaScript "
                            f"malveillant peut être exécuté dans le contexte de l'application. "
                            f"Exemple SolarWinds-like : un attaquant compromet le CDN et injecte du code."
                        ),
                        endpoint=source,
                        method="STATIC",
                        parameter=f"<{tag_type} src>",
                        evidence=(
                            f"Tag trouvé: {full_tag[:200]}\n"
                            f"URL: {src_url}\n"
                            f"integrity présent: Non\n"
                            f"CDN de confiance: {'Oui' if is_trusted_cdn else 'Non — SUSPECT'}"
                        ),
                        remediation=self._REMEDIATION_SRI,
                        cwe_id="CWE-830",
                        cvss_score=cvss,
                        extra={"url": src_url, "domain": domain, "tag_type": tag_type, "trusted_cdn": is_trusted_cdn}
                    ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 5 : CDN non fiables
    # ─────────────────────────────────────────────────────────

    def _check_untrusted_cdns(self) -> list[Finding]:
        """Détecte l'utilisation de CDN non fiables dans les pages HTML."""
        findings: list[Finding] = []
        client = self.get_client()

        resp = client.get("/", extra_headers={"Accept": "text/html"})
        if resp is None or "html" not in resp.headers.get("content-type", ""):
            return []

        # Extraire tous les domaines externes
        url_pattern = re.compile(r'(?:src|href)=["\']https?://([^/"\']+)', re.IGNORECASE)
        domains = set(url_pattern.findall(resp.text))
        external_domains = {d for d in domains if d and d not in self._TRUSTED_CDNS}

        for domain in list(external_domains)[:10]:
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.MEDIUM,
                title=f"Ressource chargée depuis un domaine externe non répertorié : {domain}",
                description=(
                    f"L'application charge des ressources depuis '{domain}', "
                    f"un domaine non présent dans la liste des CDN de confiance. "
                    f"Tout domaine externe est une surface d'attaque supply chain potentielle."
                ),
                endpoint="/",
                method="GET",
                evidence=f"Domaine externe détecté: {domain}",
                remediation=(
                    "Héberger les ressources statiques localement ou utiliser un CDN de confiance avec SRI. "
                    "Maintenir une liste blanche des domaines externes autorisés."
                ),
                cwe_id=self.CWE_ID,
                cvss_score=5.3,
                extra={"domain": domain}
            ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 6 : Endpoints de mise à jour sans vérification
    # ─────────────────────────────────────────────────────────

    def _check_update_endpoints(self) -> list[Finding]:
        """Vérifie les endpoints de mise à jour pour détecter l'absence de vérification d'intégrité."""
        findings: list[Finding] = []
        client = self.get_client()
        update_endpoints = self.config.modules.update_endpoints

        for endpoint in update_endpoints:
            self.report_progress(0, len(update_endpoints), f"Update endpoint: {endpoint}")

            resp = client.get(endpoint)
            if resp is None:
                continue

            if resp.status_code == 200:
                try:
                    data = resp.json()
                    data_str = json.dumps(data)

                    # Vérifier si la réponse contient une URL de mise à jour
                    has_url = any(k in data_str.lower() for k in ["url", "download", "package", "file"])
                    has_hash = any(k in data_str.lower() for k in ["hash", "sha", "md5", "checksum", "signature"])

                    if has_url and not has_hash:
                        findings.append(Finding(
                            module_name=self.NAME,
                            severity=Severity.HIGH,
                            title=f"Endpoint de mise à jour sans hash/signature : {endpoint}",
                            description=(
                                f"L'endpoint {endpoint} retourne une URL de mise à jour "
                                f"sans hash cryptographique ni signature. "
                                f"Un attaquant (MITM ou compromission du serveur) peut substituer "
                                f"la mise à jour par un package malveillant."
                            ),
                            endpoint=endpoint,
                            method="GET",
                            evidence=(
                                f"Réponse contient 'url'/'download': Oui\n"
                                f"Réponse contient 'hash'/'sha'/'signature': Non\n"
                                f"Données: {data_str[:300]}"
                            ),
                            remediation=self._REMEDIATION_UPDATE,
                            cwe_id="CWE-494",
                            cvss_score=8.1,
                            extra={"has_url": has_url, "has_hash": has_hash}
                        ))

                    elif has_url and has_hash:
                        # Bon signe — mais vérifier si le hash est assez fort
                        if "md5" in data_str.lower() and "sha" not in data_str.lower():
                            findings.append(Finding(
                                module_name=self.NAME,
                                severity=Severity.MEDIUM,
                                title=f"Hash MD5 utilisé pour vérification de mise à jour — {endpoint}",
                                description=(
                                    "L'endpoint de mise à jour utilise MD5 pour la vérification d'intégrité. "
                                    "MD5 est cryptographiquement cassé et ne garantit pas l'intégrité."
                                ),
                                endpoint=endpoint,
                                method="GET",
                                evidence=data_str[:200],
                                remediation="Utiliser SHA-256 ou SHA-3 minimum pour les checksums.",
                                cwe_id="CWE-327",
                                cvss_score=5.3,
                            ))
                except (json.JSONDecodeError, TypeError):
                    pass

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 7 : Fichiers de lock manquants
    # ─────────────────────────────────────────────────────────

    def _check_lockfiles(self, project_path: Path) -> list[Finding]:
        """Vérifie si des fichiers de lock sont présents et à jour."""
        findings: list[Finding] = []

        lock_pairs = [
            ("package.json",      "package-lock.json",    "npm install --package-lock"),
            ("package.json",      "yarn.lock",             "yarn install"),
            ("Pipfile",           "Pipfile.lock",          "pipenv lock"),
            ("requirements.txt",  "requirements.lock",     "pip freeze > requirements.lock"),
        ]

        for manifest_name, lock_name, lock_command in lock_pairs:
            manifests = [
                p for p in project_path.rglob(manifest_name)
                if "node_modules" not in str(p)
            ]

            for manifest in manifests:
                lock_file = manifest.parent / lock_name
                if not lock_file.exists():
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.MEDIUM,
                        title=f"Fichier de lock manquant : {lock_name} pour {manifest_name}",
                        description=(
                            f"Le fichier {manifest} existe mais son fichier de lock "
                            f"({lock_name}) est absent. Sans fichier de lock, "
                            f"les installations ne sont pas reproductibles et peuvent "
                            f"installer des versions différentes (potentiellement vulnérables) "
                            f"à chaque déploiement."
                        ),
                        endpoint=str(manifest),
                        method="STATIC",
                        evidence=f"{manifest} trouvé mais {lock_file} absent",
                        remediation=f"Générer le fichier de lock avec: `{lock_command}` et le committer dans le VCS.",
                        cwe_id="CWE-494",
                        cvss_score=4.3,
                        extra={"manifest": str(manifest), "lock_file": str(lock_file)}
                    ))

        return findings
