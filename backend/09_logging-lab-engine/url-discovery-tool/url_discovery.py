"""
╔══════════════════════════════════════════════════════════════════╗
║        URL DISCOVERY & ENDPOINT MAPPER                          ║
║        PFE Cybersécurité — Moteurs A01 / A08 / A09              ║
║        Compatible sites XAMPP / PHP / Laravel / Node.js         ║
╚══════════════════════════════════════════════════════════════════╝

Outil de découverte automatique des endpoints réels d'un site.
Il analyse :
  - Les pages HTML (liens, formulaires, inputs cachés)
  - Les fichiers JavaScript (fetch, axios, XMLHttpRequest, routes)
  - Les sitemap.xml et robots.txt
  - Les headers HTTP (X-Powered-By, Server)
  - Les réponses d'API JSON

Puis génère des config.yaml précis pour chaque moteur de scan.

Usage :
    python url_discovery.py --target http://localhost
    python url_discovery.py --target http://localhost/ecampus --deep
    python url_discovery.py --target http://localhost --auth-url /login.php
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.parse
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse

try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except ImportError:
    print("[ERREUR] Module 'requests' manquant. Installe avec : pip install requests")
    sys.exit(1)

try:
    from bs4 import BeautifulSoup
except ImportError:
    print("[ERREUR] Module 'beautifulsoup4' manquant. Installe avec : pip install beautifulsoup4")
    sys.exit(1)

try:
    import yaml
except ImportError:
    print("[ERREUR] Module 'pyyaml' manquant. Installe avec : pip install pyyaml")
    sys.exit(1)

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
    from rich.table import Table
    from rich.text import Text
    from rich import print as rprint
    HAS_RICH = True
except ImportError:
    HAS_RICH = False
    class Console:
        def print(self, *args, **kwargs): print(*args)
        def rule(self, *args, **kwargs): print("─" * 60)


console = Console()


# ═══════════════════════════════════════════════════════════════
# MODÈLES DE DONNÉES
# ═══════════════════════════════════════════════════════════════

@dataclass
class DiscoveredEndpoint:
    url:          str
    path:         str
    method:       str = "GET"
    source:       str = "crawl"          # crawl / form / js / manual
    has_form:     bool = False
    form_fields:  list[str] = field(default_factory=list)
    is_auth:      bool = False
    is_admin:     bool = False
    is_api:       bool = False
    is_static:    bool = False
    status_code:  Optional[int] = None
    content_type: str = ""
    params:       list[str] = field(default_factory=list)
    notes:        str = ""
    confidence:   float = 1.0  # Niveau de confiance de la découverte (0.0-1.0)


@dataclass
class SiteProfile:
    base_url:       str = ""
    tech_stack:     list[str] = field(default_factory=list)
    server:         str = ""
    framework:      str = ""
    is_php:         bool = False
    is_api_rest:    bool = False
    has_login:      bool = False
    login_path:     str = ""
    login_fields:   dict = field(default_factory=dict)
    admin_paths:    list[str] = field(default_factory=list)
    api_prefix:     str = ""
    endpoints:      list[DiscoveredEndpoint] = field(default_factory=list)
    total_crawled:  int = 0


# ═══════════════════════════════════════════════════════════════
# MOTEUR DE CRAWL
# ═══════════════════════════════════════════════════════════════

class URLDiscovery:
    """
    Moteur de découverte d'endpoints.
    Compatible XAMPP/PHP, Laravel, Node.js/Express, Django, Spring Boot.
    """

    # Extensions de fichiers statiques à ignorer
    STATIC_EXTENSIONS = {
        ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg",
        ".ico", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3",
        ".pdf", ".zip", ".tar", ".gz", ".map", ".min.js", ".min.css",
    }

    # Extensions PHP à inclure
    PHP_EXTENSIONS = {".php", ".php3", ".php4", ".php5", ".phtml"}

    # Patterns de routes dans le JavaScript
    JS_ROUTE_PATTERNS = [
        # fetch('url') / fetch("url")
        r'''fetch\s*\(\s*['"](\/[^'"]+)['"]\s*''',
        # axios.get/post/put/delete('url')
        r'''axios\s*\.\s*(?:get|post|put|delete|patch)\s*\(\s*['"](\/[^'"]+)['"]\s*''',
        # $.ajax({ url: 'url' })
        r'''url\s*:\s*['"](\/[^'"]{2,})['"]\s*''',
        # $.get('url') / $.post('url')
        r'''\$\s*\.\s*(?:get|post)\s*\(\s*['"](\/[^'"]+)['"]\s*''',
        # xmlhttp.open("METHOD", "url")
        r'''\.open\s*\(\s*['"][A-Z]+['"]\s*,\s*['"](\/[^'"]+)['"]\s*''',
        # action: '/url' dans des configs d'objets
        r'''action\s*:\s*['"](\/[^'"]{2,})['"]\s*''',
        # route('url') ou navigate('url')
        r'''(?:route|navigate|push|href)\s*\(\s*['"](\/[^'"]+)['"]\s*''',
        # "/api/..." dans les chaînes
        r'''['"](\/api\/[^'"]+)['"]\s*''',
        # Variables de configuration : baseURL, apiUrl, etc.
        r'''(?:baseURL|apiUrl|API_URL|BASE_URL|endpoint)\s*[=:]\s*['"](\/[^'"]+)['"]\s*''',
    ]

    # Patterns de méthodes HTTP dans JS
    JS_METHOD_PATTERNS = {
        "POST":   [r'fetch.*method.*POST', r'axios\.post', r'\$\.post', r'\.post\('],
        "PUT":    [r'fetch.*method.*PUT',  r'axios\.put',  r'\$\.ajax.*PUT'],
        "DELETE": [r'fetch.*method.*DELETE', r'axios\.delete', r'\$\.ajax.*DELETE'],
        "PATCH":  [r'fetch.*method.*PATCH', r'axios\.patch'],
    }

    # Chemins d'administration communs
    ADMIN_KEYWORDS = [
        "admin", "administration", "administrator", "manage", "management",
        "dashboard", "backoffice", "back-office", "control", "panel",
        "gestion", "gestionnaire", "directeur", "enseignant", "etudiant",
        "professor", "teacher", "student",
    ]

    # Mots-clés d'authentification
    AUTH_KEYWORDS = [
        "login", "signin", "sign-in", "connect", "connexion",
        "logout", "signout", "deconnexion", "register", "inscription",
        "auth", "authentication", "session", "token", "password",
        "mdp", "mot-de-passe", "forgot", "reset",
    ]

    # Mots-clés API
    API_KEYWORDS = [
        "/api/", "/v1/", "/v2/", "/v3/", "/rest/", "/graphql",
        "/ajax/", "/json/", "/xml/", "/data/",
    ]

    def __init__(
        self,
        base_url: str,
        max_depth: int = 3,
        max_pages: int = 150,
        timeout: int = 10,
        delay: float = 0.1,
        follow_external: bool = False,
    ):
        self.base_url       = base_url.rstrip("/")
        self.base_domain    = urlparse(base_url).netloc
        self.base_path      = urlparse(base_url).path.rstrip("/")
        self.max_depth      = max_depth
        self.max_pages      = max_pages
        self.timeout        = timeout
        self.delay          = delay
        self.follow_external = follow_external

        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "fr-FR,fr;q=0.9,en;q=0.8",
        })

        self.visited:       set[str]           = set()
        self.to_visit:      list[tuple[str, int]] = []  # (url, depth)
        self.js_files:      set[str]           = set()
        self.endpoints:     dict[str, DiscoveredEndpoint] = {}
        self.profile        = SiteProfile(base_url=base_url)
        self.errors:        dict[str, str]     = {}

    # ───────────────────────────────────────────────────────────
    # POINT D'ENTRÉE
    # ───────────────────────────────────────────────────────────

    def discover(self) -> SiteProfile:
        """Lance la découverte complète."""
        console.print(f"\n[bold cyan]🔍 Début de la découverte sur {self.base_url}[/bold cyan]\n")

        # Étape 0 : Test de connectivité
        if not self._test_connectivity():
            console.print(f"[bold red]❌ Le site {self.base_url} est inaccessible.[/bold red]")
            console.print("[yellow]Vérifier que XAMPP est démarré et que le site est accessible.[/yellow]")
            sys.exit(1)

        # Étape 1 : Analyser robots.txt et sitemap.xml
        console.print("[bold]📄 Étape 1/6 : Robots.txt & Sitemap.xml[/bold]")
        self._fetch_robots_txt()
        self._fetch_sitemap()

        # Étape 2 : Crawler HTML
        console.print("[bold]🕷️  Étape 2/6 : Crawl HTML[/bold]")
        self.to_visit = [(self.base_url, 0)]
        self._crawl_html()

        # Étape 3 : Analyser les fichiers JavaScript
        console.print(f"[bold]📜 Étape 3/6 : Analyse JavaScript ({len(self.js_files)} fichiers)[/bold]")
        self._analyze_js_files()

        # Étape 4 : Tester les chemins courants PHP/admin
        console.print("[bold]🔎 Étape 4/6 : Probe chemins communs[/bold]")
        self._probe_common_paths()

        # Étape 5 : Analyser les formulaires en détail
        console.print("[bold]📋 Étape 5/6 : Analyse des formulaires[/bold]")
        self._analyze_forms()

        # Étape 6 : Classifier et enrichir les endpoints
        console.print("[bold]🏷️  Étape 6/6 : Classification des endpoints[/bold]")
        self._classify_endpoints()

        self.profile.endpoints = list(self.endpoints.values())
        self.profile.total_crawled = len(self.visited)

        console.print(f"\n[bold green]✅ Découverte terminée — {len(self.endpoints)} endpoints trouvés[/bold green]")
        return self.profile

    # ───────────────────────────────────────────────────────────
    # ÉTAPE 0 : CONNECTIVITÉ
    # ───────────────────────────────────────────────────────────

    def _test_connectivity(self) -> bool:
        try:
            resp = self.session.get(self.base_url, timeout=self.timeout, allow_redirects=True)
            self._detect_server(resp)
            console.print(f"  ✓ Serveur accessible — HTTP {resp.status_code}")
            return True
        except requests.exceptions.ConnectionError:
            return False
        except Exception as e:
            console.print(f"  ⚠ Erreur de connexion: {e}")
            return False

    def _detect_server(self, resp) -> None:
        """Détecte la stack technologique depuis les headers."""
        server = resp.headers.get("Server", "")
        powered = resp.headers.get("X-Powered-By", "")
        content_type = resp.headers.get("Content-Type", "")

        self.profile.server = server

        if "Apache" in server:
            self.profile.tech_stack.append("Apache")
        if "nginx" in server.lower():
            self.profile.tech_stack.append("Nginx")
        if "PHP" in powered or "PHP" in server:
            self.profile.is_php = True
            self.profile.tech_stack.append("PHP")
            # Extraire version PHP
            php_match = re.search(r"PHP/([\d.]+)", powered + server)
            if php_match:
                self.profile.tech_stack.append(f"PHP {php_match.group(1)}")

        if "Express" in powered:
            self.profile.tech_stack.append("Node.js/Express")
        if "Laravel" in powered:
            self.profile.tech_stack.append("Laravel")
            self.profile.framework = "Laravel"
        if "ASP.NET" in powered:
            self.profile.tech_stack.append("ASP.NET")
        if "Tomcat" in server or "Java" in powered:
            self.profile.tech_stack.append("Java/Tomcat")

        # Détecter depuis les cookies
        for cookie in resp.cookies:
            if cookie.name == "PHPSESSID":
                if "PHP" not in self.profile.tech_stack:
                    self.profile.is_php = True
                    self.profile.tech_stack.append("PHP")
            elif cookie.name in ("laravel_session",):
                self.profile.framework = "Laravel"
            elif cookie.name in ("JSESSIONID",):
                self.profile.tech_stack.append("Java")
            elif cookie.name in ("ASP.NET_SessionId",):
                self.profile.tech_stack.append("ASP.NET")

        console.print(f"  ✓ Stack détectée: {', '.join(self.profile.tech_stack) or 'Inconnue'}")

    # ───────────────────────────────────────────────────────────
    # ÉTAPE 1 : ROBOTS & SITEMAP
    # ───────────────────────────────────────────────────────────

    def _fetch_robots_txt(self) -> None:
        """Parse robots.txt pour extraire les chemins disallow (souvent admin)."""
        url = f"{self.base_url}/robots.txt"
        try:
            resp = self.session.get(url, timeout=5)
            if resp.status_code == 200:
                paths_found = []
                for line in resp.text.splitlines():
                    if line.lower().startswith(("disallow:", "allow:", "sitemap:")):
                        parts = line.split(":", 1)
                        if len(parts) == 2:
                            path = parts[1].strip()
                            if path and path != "/":
                                full_url = urljoin(self.base_url, path)
                                self.to_visit.append((full_url, 1))
                                paths_found.append(path)
                if paths_found:
                    console.print(f"  ✓ robots.txt: {len(paths_found)} chemins trouvés")
        except Exception:
            pass

    def _fetch_sitemap(self) -> None:
        """Récupère les URLs du sitemap.xml."""
        for sitemap_url in [
            f"{self.base_url}/sitemap.xml",
            f"{self.base_url}/sitemap_index.xml",
        ]:
            try:
                resp = self.session.get(sitemap_url, timeout=5)
                if resp.status_code == 200 and "<url" in resp.text:
                    urls = re.findall(r"<loc>(https?://[^<]+)</loc>", resp.text)
                    added = 0
                    for url in urls[:50]:
                        if self.base_domain in url:
                            self.to_visit.append((url, 1))
                            added += 1
                    if added:
                        console.print(f"  ✓ sitemap.xml: {added} URLs ajoutées")
                    break
            except Exception:
                pass

    # ───────────────────────────────────────────────────────────
    # ÉTAPE 2 : CRAWL HTML
    # ───────────────────────────────────────────────────────────

    def _crawl_html(self) -> None:
        """Crawl les pages HTML et extrait les liens et formulaires."""
        pages_crawled = 0

        while self.to_visit and pages_crawled < self.max_pages:
            url, depth = self.to_visit.pop(0)

            # Normaliser et filtrer
            url = self._normalize_url(url)
            if not url or url in self.visited:
                continue
            if not self._is_same_domain(url):
                continue
            if self._is_static_file(url):
                continue

            self.visited.add(url)
            pages_crawled += 1

            if pages_crawled % 10 == 0:
                console.print(f"  → {pages_crawled} pages crawlées...")

            try:
                resp = self.session.get(
                    url, timeout=self.timeout, allow_redirects=True
                )
                time.sleep(self.delay)

                path = urlparse(url).path
                self._add_endpoint(
                    url=url,
                    path=path,
                    method="GET",
                    source="crawl",
                    status_code=resp.status_code,
                    content_type=resp.headers.get("Content-Type", ""),
                )

                if resp.status_code != 200:
                    continue

                content_type = resp.headers.get("Content-Type", "")

                # Analyser le HTML
                if "text/html" in content_type or not content_type:
                    soup = BeautifulSoup(resp.text, "html.parser")
                    self._extract_links(soup, url, depth)
                    self._extract_forms(soup, url)
                    self._extract_js_references(soup, url)

                # Analyser JSON (réponse API)
                elif "application/json" in content_type:
                    self._analyze_json_response(resp.text, url)

            except requests.exceptions.Timeout:
                self.errors[url] = "timeout"
            except requests.exceptions.ConnectionError:
                self.errors[url] = "connection_error"
            except Exception as e:
                self.errors[url] = str(e)[:50]

        console.print(f"  ✓ {pages_crawled} pages crawlées, {len(self.endpoints)} endpoints trouvés")

    def _extract_links(self, soup: BeautifulSoup, base_url: str, depth: int) -> None:
        """Extrait tous les liens d'une page HTML."""
        if depth >= self.max_depth:
            return

        for tag, attr in [("a", "href"), ("link", "href"), ("area", "href")]:
            for element in soup.find_all(tag, **{attr: True}):
                href = element.get(attr, "")
                if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                    continue

                full_url = urljoin(base_url, href)
                full_url = self._normalize_url(full_url)

                if full_url and full_url not in self.visited and self._is_same_domain(full_url):
                    self.to_visit.append((full_url, depth + 1))

    def _extract_forms(self, soup: BeautifulSoup, page_url: str) -> None:
        """Extrait toutes les actions de formulaires."""
        for form in soup.find_all("form"):
            action = form.get("action", "")
            method = form.get("method", "GET").upper()

            if not action:
                action = page_url  # Formulaire sans action = soumet à lui-même
            else:
                action = urljoin(page_url, action)

            action = self._normalize_url(action)
            if not action or not self._is_same_domain(action):
                continue

            # Extraire les champs du formulaire
            fields = []
            for inp in form.find_all(["input", "select", "textarea"]):
                name = inp.get("name", inp.get("id", ""))
                inp_type = inp.get("type", "text")
                if name and inp_type != "submit" and inp_type != "button":
                    fields.append(name)

            path = urlparse(action).path
            ep = self._add_endpoint(
                url=action,
                path=path,
                method=method,
                source="form",
                has_form=True,
                form_fields=fields,
            )

    def _extract_js_references(self, soup: BeautifulSoup, page_url: str) -> None:
        """Extrait les URLs de scripts JS pour analyse ultérieure."""
        for script in soup.find_all("script"):
            # Script inline
            if script.string:
                self._extract_urls_from_js(script.string, page_url)

            # Script externe
            src = script.get("src", "")
            if src:
                js_url = urljoin(page_url, src)
                if self._is_same_domain(js_url) and not self._is_minified(js_url):
                    self.js_files.add(js_url)

    # ───────────────────────────────────────────────────────────
    # ÉTAPE 3 : JAVASCRIPT
    # ───────────────────────────────────────────────────────────

    def _analyze_js_files(self) -> None:
        """Télécharge et analyse les fichiers JavaScript."""
        for i, js_url in enumerate(list(self.js_files)):
            if i > 30:  # Limiter à 30 fichiers JS
                break
            try:
                resp = self.session.get(js_url, timeout=8)
                if resp.status_code == 200:
                    self._extract_urls_from_js(resp.text, js_url)
                time.sleep(0.05)
            except Exception:
                pass

    def _extract_urls_from_js(self, js_code: str, source_url: str) -> None:
        """Extrait les URLs et routes depuis du code JavaScript."""
        for pattern in self.JS_ROUTE_PATTERNS:
            matches = re.findall(pattern, js_code, re.IGNORECASE)
            for match in matches:
                if len(match) < 2 or len(match) > 200:
                    continue

                # Ignorer les patterns de template JS (${...})
                if "${" in match or match.startswith("//"):
                    continue

                full_url = urljoin(source_url, match)
                if not self._is_same_domain(full_url):
                    continue

                # Détecter la méthode HTTP
                method = "GET"
                context_start = max(0, js_code.find(match) - 100)
                context = js_code[context_start:context_start + 200]

                if re.search(r'method.*POST|POST.*method|axios\.post|\$\.post', context, re.I):
                    method = "POST"
                elif re.search(r'method.*PUT|PUT.*method|axios\.put', context, re.I):
                    method = "PUT"
                elif re.search(r'method.*DELETE|DELETE.*method|axios\.delete', context, re.I):
                    method = "DELETE"

                path = urlparse(full_url).path
                self._add_endpoint(
                    url=full_url, path=path, method=method,
                    source="js",
                )

    # ───────────────────────────────────────────────────────────
    # ÉTAPE 4 : PROBE CHEMINS COMMUNS
    # ───────────────────────────────────────────────────────────

    def _probe_common_paths(self) -> None:
        """
        Teste des chemins communs selon la stack détectée.
        Pour XAMPP/PHP : login.php, admin/, index.php, etc.
        """
        common_paths = self._get_common_paths_for_stack()

        found = 0
        for path in common_paths:
            url = urljoin(self.base_url + "/", path.lstrip("/"))
            if url in self.visited:
                continue

            try:
                resp = self.session.get(url, timeout=5, allow_redirects=True)
                time.sleep(0.05)

                if resp.status_code in (200, 301, 302, 403):
                    self._add_endpoint(
                        url=url, path=urlparse(url).path,
                        method="GET", source="probe",
                        status_code=resp.status_code,
                    )
                    found += 1

                    # Si c'est une page HTML, analyser rapidement
                    if resp.status_code == 200 and "text/html" in resp.headers.get("Content-Type", ""):
                        soup = BeautifulSoup(resp.text, "html.parser")
                        self._extract_forms(soup, url)

            except Exception:
                pass

        console.print(f"  ✓ Probe: {found}/{len(common_paths)} chemins accessibles")

    def _get_common_paths_for_stack(self) -> list[str]:
        """Retourne les chemins courants selon la stack détectée."""
        paths = []

        # Chemins XAMPP/PHP génériques
        if self.profile.is_php:
            paths += [
                # Authentification
                "login.php", "index.php", "connexion.php", "auth.php",
                "signin.php", "connect.php", "logout.php",
                # Administration
                "admin/", "admin/index.php", "admin/login.php",
                "admin/dashboard.php", "admin/users.php",
                "administration/", "administration/index.php",
                "gestion/", "gestion/index.php",
                "dashboard/", "dashboard.php",
                "panel/", "panel/index.php",
                # Profils utilisateurs
                "profile.php", "profil.php", "account.php",
                "user/", "users/", "etudiant/", "student/",
                "professeur/", "teacher/", "enseignant/",
                # Cours / académique
                "cours/", "course/", "courses.php", "cours.php",
                "matiere/", "module/", "modules/",
                "notes/", "grades/", "resultats/", "results.php",
                "emploi-du-temps.php", "schedule.php", "planning/",
                "inscription/", "register.php",
                # Fichiers
                "upload.php", "upload/", "fichiers/", "files/",
                "documents/", "ressources/",
                # API / AJAX
                "api/", "api.php", "ajax/", "ajax.php",
                "api/login.php", "api/users.php",
                # Utilitaires
                "config.php", "settings.php", "parametres/",
                "search.php", "recherche.php",
                "password/", "mot-de-passe.php",
                "register.php", "inscription.php",
                "forgot-password.php", "reset-password.php",
                # Spécifique E-Campus
                "ecampus/", "campus/", "lms/",
                "elearning/", "e-learning/",
                "exam/", "exams/", "examen/",
                "quiz/", "quizz/",
                "forum/", "annonce/", "news/",
                "bibliotheque/", "library/",
                "emploi/", "calendar/", "calendrier/",
                "notifications/", "messages/",
                # Moodle-like
                "course/view.php", "user/profile.php",
                "login/index.php", "admin/index.php",
                "mod/", "blocks/", "lib/",
                # PHP Info (debug)
                "info.php", "phpinfo.php", "test.php",
            ]

        # Chemins API REST
        paths += [
            "api/v1/", "api/v2/",
            "api/auth/login", "api/auth/register",
            "api/users", "api/user/profile",
            "api/admin/users",
        ]

        # Chemins Laravel
        if self.profile.framework == "Laravel":
            paths += [
                "login", "register", "password/reset",
                "home", "dashboard",
                "api/user", "sanctum/csrf-cookie",
            ]

        return paths

    # ───────────────────────────────────────────────────────────
    # ÉTAPE 5 : ANALYSE APPROFONDIE DES FORMULAIRES
    # ───────────────────────────────────────────────────────────

    def _analyze_forms(self) -> None:
        """
        Pour les pages avec formulaires, analyse en profondeur pour
        identifier les formulaires de login, recherche, upload, etc.
        """
        form_pages = [ep for ep in self.endpoints.values() if ep.has_form]
        login_candidates = []

        for ep in form_pages:
            fields_lower = [f.lower() for f in ep.form_fields]

            # Détecter le formulaire de login
            has_password = any("pass" in f or "mdp" in f or "mot" in f for f in fields_lower)
            has_username = any("user" in f or "login" in f or "email" in f or
                               "identifiant" in f or "username" in f or "nom" in f
                               for f in fields_lower)

            if has_password and has_username:
                ep.is_auth = True
                login_candidates.append(ep)

                if not self.profile.has_login:
                    self.profile.has_login = True
                    self.profile.login_path = ep.path
                    self.profile.login_fields = {
                        "username_field": next(
                            (f for f in ep.form_fields
                             if any(k in f.lower() for k in ["user", "email", "login", "identifiant", "nom"])),
                            "username"
                        ),
                        "password_field": next(
                            (f for f in ep.form_fields
                             if any(k in f.lower() for k in ["pass", "mdp", "mot"])),
                            "password"
                        ),
                    }
                    console.print(f"  ✓ Formulaire de login trouvé: {ep.path}")
                    console.print(f"    Champs: {ep.form_fields}")

        if not login_candidates:
            console.print("  ⚠ Aucun formulaire de login détecté automatiquement")

    # ───────────────────────────────────────────────────────────
    # ÉTAPE 6 : CLASSIFICATION
    # ───────────────────────────────────────────────────────────

    def _classify_endpoints(self) -> None:
        """Classifie chaque endpoint par type."""
        for ep in self.endpoints.values():
            path_lower = ep.path.lower()
            url_lower  = ep.url.lower()

            # API REST
            if any(kw in path_lower for kw in self.API_KEYWORDS):
                ep.is_api = True

            # Admin
            if any(kw in path_lower for kw in self.ADMIN_KEYWORDS):
                ep.is_admin = True
                if ep.path not in self.profile.admin_paths:
                    self.profile.admin_paths.append(ep.path)

            # Auth
            if any(kw in path_lower for kw in self.AUTH_KEYWORDS):
                ep.is_auth = True

            # Statique
            ext = Path(ep.path).suffix.lower()
            if ext in self.STATIC_EXTENSIONS:
                ep.is_static = True

    # ───────────────────────────────────────────────────────────
    # ANALYSE JSON
    # ───────────────────────────────────────────────────────────

    def _analyze_json_response(self, json_text: str, source_url: str) -> None:
        """Extrait des URLs depuis une réponse JSON."""
        try:
            data = json.loads(json_text)
            text = json.dumps(data)
            urls = re.findall(r'"(\/[a-zA-Z0-9\/._-]{2,80})"', text)
            for url_path in urls:
                if not self._is_static_file(url_path):
                    full_url = urljoin(source_url, url_path)
                    self._add_endpoint(
                        url=full_url, path=url_path,
                        method="GET", source="json_response",
                    )
        except Exception:
            pass

    # ───────────────────────────────────────────────────────────
    # HELPERS
    # ───────────────────────────────────────────────────────────

    def _add_endpoint(self, url: str, path: str, method: str = "GET",
                      source: str = "crawl", **kwargs) -> Optional[DiscoveredEndpoint]:
        """Ajoute ou met à jour un endpoint découvert."""
        key = f"{method}:{path}"

        if key not in self.endpoints:
            ep = DiscoveredEndpoint(url=url, path=path, method=method, source=source, **kwargs)
            self.endpoints[key] = ep
        else:
            ep = self.endpoints[key]
            # Fusionner les informations
            if kwargs.get("has_form"):       ep.has_form    = True
            if kwargs.get("form_fields"):    ep.form_fields = kwargs["form_fields"]
            if kwargs.get("status_code"):    ep.status_code = kwargs["status_code"]
            if kwargs.get("content_type"):   ep.content_type = kwargs["content_type"]
            if source == "form":             ep.source       = "form"

        return self.endpoints[key]

    def _normalize_url(self, url: str) -> Optional[str]:
        """Normalise une URL (supprime ancres, query params inutiles)."""
        try:
            parsed = urlparse(url)
            # Reconstruire sans fragment
            normalized = parsed._replace(fragment="").geturl()
            return normalized.rstrip("/") or normalized
        except Exception:
            return None

    def _is_same_domain(self, url: str) -> bool:
        """Vérifie si l'URL appartient au domaine de base."""
        try:
            parsed = urlparse(url)
            return parsed.netloc == self.base_domain or not parsed.netloc
        except Exception:
            return False

    def _is_static_file(self, url: str) -> bool:
        """Vérifie si l'URL pointe vers un fichier statique."""
        path = urlparse(url).path.lower()
        return any(path.endswith(ext) for ext in self.STATIC_EXTENSIONS)

    def _is_minified(self, url: str) -> bool:
        """Vérifie si c'est un fichier JS minifié (souvent peu utile à analyser)."""
        return ".min.js" in url.lower() or "bundle" in url.lower()


# ═══════════════════════════════════════════════════════════════
# GÉNÉRATEUR DE CONFIG.YAML
# ═══════════════════════════════════════════════════════════════

class ConfigGenerator:
    """
    Génère les fichiers config.yaml pour chaque moteur de scan
    en utilisant les vrais endpoints découverts.
    """

    def __init__(self, profile: SiteProfile, output_dir: str = "generated-configs"):
        self.profile    = profile
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate_all(self) -> dict[str, Path]:
        """Génère les 3 configs."""
        generated = {}

        generated["bac-lab"]       = self._generate_bac_lab_config()
        generated["integrity-lab"] = self._generate_integrity_lab_config()
        generated["logging-lab"]   = self._generate_logging_lab_config()
        generated["discovery"]     = self._save_discovery_report()

        return generated

    def _get_endpoints_by_type(self) -> dict:
        """Organise les endpoints par type."""
        result = {
            "auth":   [],
            "admin":  [],
            "api":    [],
            "user":   [],
            "upload": [],
            "search": [],
            "other":  [],
        }

        for ep in self.profile.endpoints:
            path = ep.path
            path_lower = path.lower()

            if ep.is_static:
                continue

            if ep.is_auth or any(kw in path_lower for kw in ["login", "auth", "connexion", "logout"]):
                result["auth"].append(ep)
            elif ep.is_admin:
                result["admin"].append(ep)
            elif any(kw in path_lower for kw in ["upload", "fichier", "document", "file"]):
                result["upload"].append(ep)
            elif any(kw in path_lower for kw in ["search", "recherche", "query"]):
                result["search"].append(ep)
            elif any(kw in path_lower for kw in ["user", "profile", "profil", "account", "etudiant", "student"]):
                result["user"].append(ep)
            elif ep.is_api:
                result["api"].append(ep)
            else:
                result["other"].append(ep)

        return result

    def _best_login_endpoint(self) -> str:
        """Retourne le meilleur endpoint de login trouvé."""
        if self.profile.login_path:
            return self.profile.login_path

        # Fallback : chercher dans les endpoints
        for ep in self.profile.endpoints:
            if ep.is_auth and ep.method == "POST":
                return ep.path

        return "/login.php"

    def _generate_bac_lab_config(self) -> Path:
        """Génère le config.yaml pour BAC-Lab (A01)."""
        typed = self._get_endpoints_by_type()
        login_ep = self._best_login_endpoint()

        # Trouver des endpoints avec des IDs numériques (pour IDOR)
        idor_candidates = [
            ep.path for ep in self.profile.endpoints
            if re.search(r'/\d+', ep.path) or
               re.search(r'[?&](?:id|user_id|student_id)=', ep.url)
        ][:5]

        # Endpoints privés (authentifiés)
        private_eps = [
            ep.path for ep in self.profile.endpoints
            if ep.is_admin or any(kw in ep.path.lower() for kw in
                                  ["profil", "profile", "dashboard", "account", "mon-"])
        ][:8]

        config = {
            "# BAC-Lab Engine — Configuration générée automatiquement": None,
            "# A01:2025 Broken Access Control": None,
            "# Cible analysée": self.profile.base_url,
            "# Stack détectée": ", ".join(self.profile.tech_stack) or "PHP/XAMPP",
        }

        config_data = {
            "target": {
                "base_url":    self.profile.base_url,
                "ip_address":  urlparse(self.profile.base_url).hostname or "127.0.0.1",
                "timeout":     10,
                "max_retries": 3,
                "verify_ssl":  False,
            },
            "scan": {
                "delay_between_requests": 0.2,
                "max_concurrent": 3,
                "default_credentials": [
                    {"username": "etudiant1",  "password": "password"},
                    {"username": "admin",      "password": "admin"},
                    {"username": "prof1",      "password": "password"},
                ],
            },
            "modules": {
                "login_endpoint": login_ep,
                "login_username_field": self.profile.login_fields.get("username_field", "username"),
                "login_password_field": self.profile.login_fields.get("password_field", "password"),

                "idor_endpoints": idor_candidates or [
                    f"/etudiant.php?id=1",
                    f"/profil.php?user_id=1",
                    f"/cours.php?id=1",
                ],

                "private_endpoints": private_eps or [
                    f"/admin/",
                    f"/dashboard.php",
                    f"/profile.php",
                ],

                "admin_endpoints": [ep.path for ep in typed["admin"]][:8] or [
                    "/admin/",
                    "/admin/users.php",
                    "/admin/index.php",
                ],

                "auth_endpoints": [ep.path for ep in typed["auth"]][:5] or [
                    login_ep,
                ],

                "horizontal_escalation_endpoints": [
                    ep.path for ep in self.profile.endpoints
                    if re.search(r'[?&](?:id|user_id|student_id|etudiant_id)=\d', ep.url)
                ][:5] or ["/profil.php?id=1"],
            },
            "output": {
                "results_dir": "results",
                "log_file":    "logs/engine.log",
                "log_level":   "INFO",
            },
        }

        path = self.output_dir / "bac-lab-config.yaml"
        self._write_yaml(config_data, path, title="BAC-Lab (A01:2025 Broken Access Control)")
        return path

    def _generate_integrity_lab_config(self) -> Path:
        """Génère le config.yaml pour Integrity-Lab (A08)."""
        typed = self._get_endpoints_by_type()
        login_ep = self._best_login_endpoint()

        # Endpoints avec uploads
        upload_eps = [ep.path for ep in typed["upload"]][:5]
        # Endpoints registration
        register_eps = [
            ep.path for ep in self.profile.endpoints
            if any(kw in ep.path.lower() for kw in ["register", "inscription", "signup"])
        ][:3]
        # Endpoints de paiement (si e-commerce)
        payment_eps = [
            ep.path for ep in self.profile.endpoints
            if any(kw in ep.path.lower() for kw in ["pay", "payment", "paiement", "order", "commande"])
        ][:3]

        config_data = {
            "target": {
                "base_url":    self.profile.base_url,
                "ip_address":  urlparse(self.profile.base_url).hostname or "127.0.0.1",
                "timeout":     10,
                "max_retries": 3,
                "verify_ssl":  False,
            },
            "scan": {
                "delay_between_requests": 0.2,
                "max_concurrent": 3,
                "default_credentials": [
                    {"username": "etudiant1", "password": "password"},
                    {"username": "admin",     "password": "admin"},
                ],
            },
            "modules": {
                "login_endpoint": login_ep,

                "deserial_endpoints": [
                    ep.path for ep in self.profile.endpoints
                    if ep.method == "POST" and not ep.is_static
                ][:6] or [login_ep],

                "upload_endpoints": upload_eps or ["/upload.php", "/fichiers/upload.php"],

                "mass_assignment_endpoints": [
                    ep.path for ep in self.profile.endpoints
                    if ep.method in ("POST", "PUT") and not ep.is_auth
                ][:6] or register_eps or ["/register.php"],

                "registration_endpoint": register_eps[0] if register_eps else "/inscription.php",

                "payment_endpoints": payment_eps,

                "supply_chain_base_url": self.profile.base_url,
            },
            "output": {
                "results_dir": "results",
                "log_file":    "logs/engine.log",
                "log_level":   "INFO",
            },
        }

        path = self.output_dir / "integrity-lab-config.yaml"
        self._write_yaml(config_data, path, title="Integrity-Lab (A08:2025 Software & Data Integrity)")
        return path

    def _generate_logging_lab_config(self) -> Path:
        """Génère le config.yaml pour Logging-Lab (A09)."""
        login_ep = self._best_login_endpoint()

        # Endpoints pour log injection
        injectable_eps = [
            ep.path for ep in self.profile.endpoints
            if ep.has_form or (ep.method == "POST" and not ep.is_static)
        ][:8]

        # Endpoints candidats pour les logs exposés
        all_paths = [ep.path for ep in self.profile.endpoints]
        log_candidates = [
            ep.path for ep in self.profile.endpoints
            if any(kw in ep.path.lower() for kw in ["log", "debug", "error", "trace"])
        ][:6]

        # Endpoints d'audit
        audit_candidates = [
            ep.path for ep in self.profile.endpoints
            if any(kw in ep.path.lower() for kw in ["audit", "history", "activite", "event", "log"])
        ][:5]

        # Endpoints admin pour tester le logging
        admin_eps = [ep.path for ep in self.profile.endpoints if ep.is_admin][:6]

        config_data = {
            "target": {
                "base_url":    self.profile.base_url,
                "ip_address":  urlparse(self.profile.base_url).hostname or "127.0.0.1",
                "timeout":     10,
                "max_retries": 3,
                "verify_ssl":  False,
            },
            "scan": {
                "delay_between_requests": 0.15,
                "max_concurrent": 3,
                "default_credentials": [
                    {"username": "etudiant1", "password": "password"},
                    {"username": "admin",     "password": "admin"},
                ],
                "invalid_credentials": [
                    {"username": "etudiant1",         "password": "wrongpass"},
                    {"username": "admin",              "password": "wrongpass"},
                    {"username": "' OR '1'='1'--",    "password": "sqli"},
                    {"username": "test@test.com",      "password": "wrong123"},
                ],
            },
            "modules": {
                "log_injection_endpoints": injectable_eps or [
                    login_ep,
                    "/contact.php",
                    "/recherche.php",
                ],

                "sensitive_log_endpoints": log_candidates or [
                    "/logs/",
                    "/admin/logs.php",
                    "/debug.php",
                ],

                "brute_force_attempts": 20,
                "brute_force_window_seconds": 30,

                "security_events_to_verify": [
                    {"name": "failed_login",  "endpoint": login_ep,         "method": "POST"},
                    {"name": "admin_access",  "endpoint": admin_eps[0] if admin_eps else "/admin/", "method": "GET"},
                    {"name": "password_change","endpoint": "/change-password.php",                  "method": "POST"},
                ],

                "audit_endpoints": audit_candidates or [
                    "/admin/audit.php",
                    "/admin/logs.php",
                    "/historique.php",
                ],

                "critical_actions_for_audit": [
                    {"action": "user_created",   "endpoint": "/inscription.php",    "method": "POST"},
                    {"action": "password_change","endpoint": "/change-password.php", "method": "POST"},
                    {"action": "file_upload",    "endpoint": "/upload.php",          "method": "POST"},
                ],

                "log_exposure_paths": [
                    "/logs/",
                    "/logs/app.log",
                    "/logs/error.log",
                    "/debug.php",
                    "/phpinfo.php",
                    "/admin/logs.php",
                ] + log_candidates,

                "honeytoken_endpoints": [
                    "/admin/secret.php",
                    "/api/internal/config",
                    "/admin/credentials.php",
                ],
            },
            "output": {
                "results_dir": "results",
                "log_file":    "logs/engine.log",
                "log_level":   "INFO",
            },
        }

        path = self.output_dir / "logging-lab-config.yaml"
        self._write_yaml(config_data, path, title="Logging-Lab (A09:2025 Security Logging & Alerting)")
        return path

    def _save_discovery_report(self) -> Path:
        """Sauvegarde le rapport de découverte complet en JSON."""
        report = {
            "base_url":       self.profile.base_url,
            "server":         self.profile.server,
            "tech_stack":     self.profile.tech_stack,
            "framework":      self.profile.framework,
            "is_php":         self.profile.is_php,
            "total_crawled":  self.profile.total_crawled,
            "has_login":      self.profile.has_login,
            "login_path":     self.profile.login_path,
            "login_fields":   self.profile.login_fields,
            "admin_paths":    self.profile.admin_paths,
            "total_endpoints": len(self.profile.endpoints),
            "endpoints": [
                {
                    "path":        ep.path,
                    "method":      ep.method,
                    "url":         ep.url,
                    "source":      ep.source,
                    "has_form":    ep.has_form,
                    "form_fields": ep.form_fields,
                    "is_auth":     ep.is_auth,
                    "is_admin":    ep.is_admin,
                    "is_api":      ep.is_api,
                    "status_code": ep.status_code,
                }
                for ep in sorted(self.profile.endpoints, key=lambda e: e.path)
                if not ep.is_static
            ],
        }

        path = self.output_dir / "discovery-report.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

        return path

    def _write_yaml(self, data: dict, path: Path, title: str = "") -> None:
        """Écrit un fichier YAML avec commentaires d'en-tête."""
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"# {'=' * 60}\n")
            f.write(f"# {title}\n")
            f.write(f"# Généré automatiquement par URL Discovery Tool\n")
            f.write(f"# Site: {self.profile.base_url}\n")
            f.write(f"# Stack: {', '.join(self.profile.tech_stack) or 'Inconnue'}\n")
            f.write(f"# {'=' * 60}\n\n")
            yaml.dump(data, f, default_flow_style=False,
                      allow_unicode=True, sort_keys=False, indent=2)


# ═══════════════════════════════════════════════════════════════
# AFFICHAGE DES RÉSULTATS
# ═══════════════════════════════════════════════════════════════

def display_results(profile: SiteProfile, generated: dict) -> None:
    """Affiche un rapport visuel des résultats."""

    # ── Résumé du profil ────────────────────────────────────────
    console.rule("[bold cyan]📊 PROFIL DU SITE")

    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Clé",    style="bold cyan", no_wrap=True)
    table.add_column("Valeur", style="white")

    table.add_row("URL cible",       profile.base_url)
    table.add_row("Serveur",         profile.server or "Inconnu")
    table.add_row("Stack",           ", ".join(profile.tech_stack) or "Inconnue")
    table.add_row("Framework",       profile.framework or "N/A")
    table.add_row("PHP",             "✓ Oui" if profile.is_php else "Non")
    table.add_row("Login détecté",   f"✓ {profile.login_path}" if profile.has_login else "Non détecté")
    table.add_row("Pages crawlées",  str(profile.total_crawled))
    table.add_row("Endpoints",       str(len(profile.endpoints)))

    console.print(table)

    # ── Endpoints par catégorie ─────────────────────────────────
    console.rule("[bold cyan]🗺️  ENDPOINTS DÉCOUVERTS")

    categories = {
        "🔐 Auth / Login":   [ep for ep in profile.endpoints if ep.is_auth],
        "⚡ Admin":           [ep for ep in profile.endpoints if ep.is_admin],
        "🔌 API":             [ep for ep in profile.endpoints if ep.is_api],
        "📋 Formulaires":    [ep for ep in profile.endpoints if ep.has_form and not ep.is_auth],
        "📄 Pages":           [ep for ep in profile.endpoints
                               if not ep.is_auth and not ep.is_admin
                               and not ep.is_api and not ep.is_static
                               and ep.status_code == 200],
    }

    ep_table = Table(
        title="",
        show_header=True,
        header_style="bold magenta",
    )
    ep_table.add_column("Catégorie",     style="cyan",   no_wrap=True)
    ep_table.add_column("Count",         style="bold",   justify="right")
    ep_table.add_column("Exemples",      style="white")

    for cat_name, eps in categories.items():
        if eps:
            examples = ", ".join(ep.path for ep in eps[:4])
            if len(eps) > 4:
                examples += f" ... (+{len(eps)-4})"
            ep_table.add_row(cat_name, str(len(eps)), examples)

    console.print(ep_table)

    # ── Champs de login ─────────────────────────────────────────
    if profile.login_fields:
        console.print(f"\n[bold]Formulaire login:[/bold]")
        console.print(f"  Path:     [green]{profile.login_path}[/green]")
        console.print(f"  Username: [green]{profile.login_fields.get('username_field')}[/green]")
        console.print(f"  Password: [green]{profile.login_fields.get('password_field')}[/green]")

    # ── Fichiers générés ────────────────────────────────────────
    console.rule("[bold cyan]📁 FICHIERS GÉNÉRÉS")

    for engine, path in generated.items():
        console.print(f"  [green]✓[/green] [bold]{engine}[/bold] → [cyan]{path}[/cyan]")

    # ── Instructions ─────────────────────────────────────────────
    console.rule("[bold cyan]🚀 PROCHAINES ÉTAPES")
    output_dir = Path(next(iter(generated.values()))).parent

    console.print(f"""
[bold]1. Vérifier et adapter les configs générées :[/bold]
   [cyan]{output_dir}/[/cyan]

[bold]2. Copier dans les moteurs :[/bold]
   copy {output_dir}/bac-lab-config.yaml       bac-lab\\engine\\config\\config.yaml
   copy {output_dir}/integrity-lab-config.yaml  integrity-lab\\engine\\config\\config.yaml
   copy {output_dir}/logging-lab-config.yaml    logging-lab\\engine\\config\\config.yaml

[bold]3. Ajuster les credentials réels de l'application :[/bold]
   Ouvrir chaque config.yaml et renseigner les vrais comptes de test.

[bold]4. Lancer les scans :[/bold]
   [cyan]cd bac-lab\\engine && python main.py scan --all[/cyan]

[bold]5. Voir le rapport de découverte complet :[/bold]
   [cyan]{output_dir}/discovery-report.json[/cyan]
""")


# ═══════════════════════════════════════════════════════════════
# POINT D'ENTRÉE
# ═══════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="URL Discovery Tool — Analyse automatique des endpoints pour les moteurs de scan PFE",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples:
  python url_discovery.py --target http://localhost
  python url_discovery.py --target http://localhost/ecampus --deep
  python url_discovery.py --target http://localhost --output ./configs --max-pages 200
  python url_discovery.py --target http://127.0.0.1 --auth-url /login.php
        """,
    )

    parser.add_argument(
        "--target", "-t",
        required=True,
        help="URL de base du site à analyser (ex: http://localhost)",
    )
    parser.add_argument(
        "--output", "-o",
        default="generated-configs",
        help="Dossier de sortie des configs (défaut: generated-configs/)",
    )
    parser.add_argument(
        "--max-pages", "-p",
        type=int, default=150,
        help="Nombre maximum de pages à crawler (défaut: 150)",
    )
    parser.add_argument(
        "--max-depth", "-d",
        type=int, default=4,
        help="Profondeur maximale de crawl (défaut: 4)",
    )
    parser.add_argument(
        "--deep",
        action="store_true",
        help="Mode deep: crawl plus de pages (500 pages, depth=6)",
    )
    parser.add_argument(
        "--delay",
        type=float, default=0.1,
        help="Délai entre les requêtes en secondes (défaut: 0.1)",
    )
    parser.add_argument(
        "--auth-url",
        default=None,
        help="URL de login spécifique si non détectée automatiquement",
    )
    parser.add_argument(
        "--timeout",
        type=int, default=10,
        help="Timeout HTTP en secondes (défaut: 10)",
    )
    parser.add_argument(
        "--report-only",
        action="store_true",
        help="N'affiche que le rapport, ne génère pas les configs",
    )

    args = parser.parse_args()

    # Mode deep
    if args.deep:
        args.max_pages = 500
        args.max_depth = 6

    # Bannière
    banner = """
╔══════════════════════════════════════════════════════════════╗
║         URL DISCOVERY & ENDPOINT MAPPER                      ║
║         PFE Cybersécurité — Moteurs A01 / A08 / A09          ║
║         Compatible XAMPP / PHP / Laravel / REST API          ║
╚══════════════════════════════════════════════════════════════╝
"""
    console.print(f"[bold cyan]{banner}[/bold cyan]")
    console.print(f"[bold]Target:[/bold] {args.target}")
    console.print(f"[bold]Max pages:[/bold] {args.max_pages} | [bold]Depth:[/bold] {args.max_depth}")
    console.print(f"[bold]Output:[/bold] {args.output}\n")

    # Lancement de la découverte
    discoverer = URLDiscovery(
        base_url=args.target,
        max_depth=args.max_depth,
        max_pages=args.max_pages,
        timeout=args.timeout,
        delay=args.delay,
    )

    # Override login URL si spécifié
    if args.auth_url:
        login_url = urljoin(args.target, args.auth_url)
        discoverer.to_visit.insert(0, (login_url, 0))

    # Découverte
    start = time.time()
    profile = discoverer.discover()
    elapsed = time.time() - start

    console.print(f"\n[dim]Durée: {elapsed:.1f}s[/dim]")

    if args.report_only:
        display_results(profile, {})
        return

    # Génération des configs
    console.print(f"\n[bold]📝 Génération des configs YAML...[/bold]")
    generator = ConfigGenerator(profile, output_dir=args.output)
    generated = generator.generate_all()

    # Affichage des résultats
    display_results(profile, generated)


if __name__ == "__main__":
    main()
