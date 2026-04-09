#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║     Attack Surface Scanner — Discovery & Mapping                 ║
║     Découverte : Domaines, IPs, Ports, Technologies              ║
╚══════════════════════════════════════════════════════════════════╝
"""

from __future__ import annotations

import socket
import ssl
import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Dict, List, Any
import requests
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn

console = Console()

# ═══════════════════════════════════════════════════════════════════
# MODÈLES DE DONNÉES
# ═══════════════════════════════════════════════════════════════════

@dataclass
class SubdomainResult:
    """Résultat de découverte de sous-domaine."""
    subdomain: str
    ip: Optional[str] = None
    status: str = "unknown"  # active, inactive, unknown
    http_status: Optional[int] = None
    title: Optional[str] = None
    technologies: List[str] = field(default_factory=list)
    open_ports: List[int] = field(default_factory=list)
    risk_level: str = "unknown"  # critical, high, medium, low, unknown


@dataclass
class PortResult:
    """Résultat de scan de port."""
    port: int
    protocol: str = "TCP"
    state: str = "unknown"  # open, closed, filtered
    service: str = "unknown"
    banner: Optional[str] = None
    risk: str = "unknown"


@dataclass
class TechnologyResult:
    """Technologie détectée."""
    name: str
    version: Optional[str] = None
    category: str = "unknown"
    confidence: int = 100
    risk: str = "unknown"


@dataclass
class AttackSurfaceReport:
    """Rapport complet de surface d'attaque."""
    scan_id: str
    target_domain: str
    started_at: str
    completed_at: Optional[str] = None
    status: str = "running"
    
    # Résultats
    subdomains: List[SubdomainResult] = field(default_factory=list)
    ip_addresses: Dict[str, Dict] = field(default_factory=dict)
    open_ports: List[PortResult] = field(default_factory=list)
    technologies: List[TechnologyResult] = field(default_factory=list)
    
    # Statistiques
    total_subdomains: int = 0
    total_active: int = 0
    total_ports: int = 0
    total_technologies: int = 0
    risk_score: float = 0.0
    
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convertit en dictionnaire pour JSON."""
        return {
            "scan_id": self.scan_id,
            "target_domain": self.target_domain,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "status": self.status,
            "subdomains": [asdict(s) for s in self.subdomains],
            "ip_addresses": self.ip_addresses,
            "open_ports": [asdict(p) for p in self.open_ports],
            "technologies": [asdict(t) for t in self.technologies],
            "summary": {
                "total_subdomains": self.total_subdomains,
                "total_active": self.total_active,
                "total_ips": len(self.ip_addresses),
                "total_ports": self.total_ports,
                "total_technologies": self.total_technologies,
                "risk_score": self.risk_score,
            },
            "errors": self.errors,
        }


# ═══════════════════════════════════════════════════════════════════
# SCANNER DE SURFACE D'ATTAQUE
# ═══════════════════════════════════════════════════════════════════

class AttackSurfaceScanner:
    """
    Scanner de surface d'attaque — découvre domaines, IPs, ports, technologies.
    """

    # Ports communs à scanner
    COMMON_PORTS = [
        (21, "FTP", "high"),
        (22, "SSH", "high"),
        (23, "Telnet", "critical"),
        (25, "SMTP", "medium"),
        (53, "DNS", "medium"),
        (80, "HTTP", "low"),
        (110, "POP3", "medium"),
        (143, "IMAP", "medium"),
        (443, "HTTPS", "low"),
        (445, "SMB", "critical"),
        (993, "IMAPS", "low"),
        (995, "POP3S", "low"),
        (1433, "MSSQL", "critical"),
        (1521, "Oracle", "critical"),
        (3306, "MySQL", "critical"),
        (3389, "RDP", "critical"),
        (5432, "PostgreSQL", "critical"),
        (5900, "VNC", "critical"),
        (6379, "Redis", "critical"),
        (8080, "HTTP-Proxy", "high"),
        (8443, "HTTPS-Alt", "medium"),
        (9000, "PHP-FPM", "high"),
        (9200, "Elasticsearch", "critical"),
        (27017, "MongoDB", "critical"),
    ]

    # Signatures de technologies
    TECH_SIGNATURES = {
        "Nginx": [r"Server: nginx", r"nginx/([\d.]+)"],
        "Apache": [r"Server: Apache", r"Apache/([\d.]+)"],
        "PHP": [r"X-Powered-By: PHP", r"PHP/([\d.]+)"],
        "WordPress": [r"wp-content", r"wp-includes", r"WordPress ([\d.]+)"],
        "jQuery": [r"jquery.*?([\d.]+)\.js", r"jQuery.*?([\d.]+)"],
        "Bootstrap": [r"bootstrap.*?([\d.]+)\.css", r"Bootstrap.*?([\d.]+)"],
        "React": [r"react.*?([\d.]+)\.js", r"_reactRoot"],
        "Angular": [r"angular.*?([\d.]+)\.js", r"ng-version"],
        "Vue.js": [r"vue.*?([\d.]+)\.js", r"Vue\.devtools"],
        "Node.js": [r"Express", r"node.*?([\d.]+)"],
        "Django": [r"Django.*?([\d.]+)", r"csrftoken"],
        "Flask": [r"Werkzeug", r"flask"],
        "Spring": [r"Spring.*?([\d.]+)", r"JSESSIONID"],
        "IIS": [r"Server: IIS", r"Microsoft-IIS/([\d.]+)"],
        "Tomcat": [r"Apache-Coyote", r"Tomcat.*?([\d.]+)"],
        "Redis": [r"Redis"],
        "Elasticsearch": [r"Elasticsearch"],
    }

    # Wordlist de sous-domaines communs
    SUBDOMAIN_WORDLIST = [
        "www", "mail", "ftp", "smtp", "pop", "imap", "webmail", "mx",
        "ns1", "ns2", "dns1", "dns2", "admin", "administrator", "root",
        "test", "dev", "development", "staging", "prod", "production",
        "api", "app", "application", "mobile", "m", "beta", "alpha",
        "demo", "sandbox", "uat", "qa", "internal", "intranet",
        "portal", "dashboard", "panel", "console", "manage", "management",
        "cdn", "static", "assets", "media", "images", "img", "files",
        "download", "downloads", "upload", "uploads", "backup", "backups",
        "db", "database", "mysql", "postgres", "mongo", "redis",
        "git", "svn", "jenkins", "ci", "build", "deploy",
        "vpn", "remote", "ssh", "rdp", "vnc",
        "blog", "shop", "store", "cart", "checkout", "payment",
        "support", "help", "docs", "documentation", "wiki", "kb",
        "status", "monitor", "monitoring", "logs", "log", "analytics",
        "auth", "login", "sso", "oauth", "saml", "ldap",
        "devops", "ops", "sysadmin", "server", "cloud", "aws", "azure",
    ]

    def __init__(self, timeout: int = 5, max_workers: int = 50):
        """
        Args:
            timeout: Timeout pour les requêtes réseau (secondes)
            max_workers: Nombre maximum de threads pour le scanning parallèle
        """
        self.timeout = timeout
        self.max_workers = max_workers
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        })
        self.session.verify = False  # Pour les certificats auto-signés

    # ═══════════════════════════════════════════════════════════
    # MÉTHODE PUBLIQUE PRINCIPALE
    # ═══════════════════════════════════════════════════════════

    def scan(self, domain: str, scan_ports: bool = True, scan_tech: bool = True) -> AttackSurfaceReport:
        """
        Lance un scan complet de surface d'attaque.

        Args:
            domain: Domaine cible (ex: example.com)
            scan_ports: Inclure le scan de ports
            scan_tech: Inclure la détection de technologies

        Returns:
            AttackSurfaceReport avec tous les résultats
        """
        scan_id = f"as_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        started_at = datetime.now(timezone.utc).isoformat()

        report = AttackSurfaceReport(
            scan_id=scan_id,
            target_domain=domain,
            started_at=started_at,
        )

        console.print(f"\n[bold cyan]🔍 Attack Surface Scan[/bold cyan]")
        console.print(f"[dim]Cible : {domain}[/dim]\n")

        try:
            # 1. Découverte des sous-domaines
            console.print("[bold blue]▶ Étape 1/3 : Découverte des sous-domaines...[/bold blue]")
            report.subdomains = self._discover_subdomains(domain)
            report.total_subdomains = len(report.subdomains)
            report.total_active = sum(1 for s in report.subdomains if s.status == "active")
            console.print(f"[green]✓ {report.total_subdomains} sous-domaines trouvés ({report.total_active} actifs)[/green]\n")

            # 2. Scan des ports (pour les sous-domaines actifs)
            if scan_ports:
                console.print("[bold blue]▶ Étape 2/3 : Scan des ports ouverts...[/bold blue]")
                active_targets = [s for s in report.subdomains if s.ip and s.status == "active"]
                for subdomain in active_targets:
                    ports = self._scan_ports(subdomain.ip)
                    subdomain.open_ports = [p.port for p in ports if p.state == "open"]
                    report.open_ports.extend(ports)
                report.total_ports = len([p for p in report.open_ports if p.state == "open"])
                console.print(f"[green]✓ {report.total_ports} ports ouverts détectés[/green]\n")

            # 3. Détection des technologies
            if scan_tech:
                console.print("[bold blue]▶ Étape 3/3 : Détection des technologies...[/bold blue]")
                all_techs = {}
                for subdomain in report.subdomains:
                    if subdomain.status == "active":
                        techs = self._detect_technologies(f"http://{subdomain.subdomain}")
                        for tech in techs:
                            key = f"{tech.name}:{tech.version}"
                            if key not in all_techs:
                                all_techs[key] = tech
                                subdomain.technologies.append(tech.name)
                report.technologies = list(all_techs.values())
                report.total_technologies = len(report.technologies)
                console.print(f"[green]✓ {report.total_technologies} technologies détectées[/green]\n")

            # Calcul du risk score
            report.risk_score = self._calculate_risk_score(report)

            # Agrégation des IPs
            for subdomain in report.subdomains:
                if subdomain.ip:
                    if subdomain.ip not in report.ip_addresses:
                        report.ip_addresses[subdomain.ip] = {
                            "ip": subdomain.ip,
                            "subdomains": [],
                            "status": "active" if subdomain.status == "active" else "unknown",
                        }
                    report.ip_addresses[subdomain.ip]["subdomains"].append(subdomain.subdomain)

        except Exception as e:
            report.errors.append(str(e))
            console.print(f"[red]✗ Erreur : {e}[/red]")

        finally:
            report.completed_at = datetime.now(timezone.utc).isoformat()
            report.status = "completed" if not report.errors else "error"

        # Affichage du résumé
        self._print_summary(report)

        return report

    # ═══════════════════════════════════════════════════════════
    # DÉCOUVERTE DE SOUS-DOMAINES
    # ═══════════════════════════════════════════════════════════

    def _discover_subdomains(self, domain: str) -> List[SubdomainResult]:
        """Découvre les sous-domaines par brute-force et méthodes passives."""
        results = []
        found_subdomains = set()

        # Méthode 1 : Brute-force avec wordlist
        console.print("  [dim]• Brute-force de sous-domaines...[/dim]")
        brute_results = self._brute_subdomains(domain)
        for r in brute_results:
            if r.subdomain not in found_subdomains:
                found_subdomains.add(r.subdomain)
                results.append(r)

        # Méthode 2 : Certificate Transparency (via crt.sh)
        console.print("  [dim]• Certificate Transparency (crt.sh)...[/dim]")
        try:
            ct_results = self._fetch_ct_subdomains(domain)
            for subdomain in ct_results:
                if subdomain not in found_subdomains:
                    found_subdomains.add(subdomain)
                    result = self._check_subdomain(subdomain)
                    if result:
                        results.append(result)
        except Exception as e:
            console.print(f"  [yellow]⚠ CT fetch failed: {e}[/yellow]")

        # Méthode 3 : DNS brut (vérifier le domaine principal)
        main_result = self._check_subdomain(domain)
        if main_result and domain not in found_subdomains:
            results.insert(0, main_result)

        # Trier par risque
        results.sort(key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}.get(x.risk_level, 4))

        return results

    def _brute_subdomains(self, domain: str) -> List[SubdomainResult]:
        """Brute-force de sous-domaines avec la wordlist."""
        results = []

        def check_single(prefix: str):
            subdomain = f"{prefix}.{domain}"
            result = self._check_subdomain(subdomain)
            if result and result.status == "active":
                results.append(result)

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = [executor.submit(check_single, prefix) for prefix in self.SUBDOMAIN_WORDLIST]
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                transient=True,
            ) as progress:
                task = progress.add_task("[dim]Scanning subdomains...", total=len(futures))
                for _ in as_completed(futures):
                    progress.advance(task)

        return results

    def _fetch_ct_subdomains(self, domain: str) -> List[str]:
        """Récupère les sous-domaines depuis Certificate Transparency (crt.sh)."""
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        try:
            resp = self.session.get(url, timeout=10)
            if resp.status_code == 200:
                data = resp.json()
                subdomains = set()
                for entry in data:
                    name = entry.get("name_value", "")
                    for sub in name.split("\n"):
                        sub = sub.strip().lower()
                        if sub and "*" not in sub and sub.endswith(domain):
                            subdomains.add(sub)
                return list(subdomains)
        except Exception:
            pass
        return []

    def _check_subdomain(self, subdomain: str) -> Optional[SubdomainResult]:
        """Vérifie si un sous-domaine est actif et récupère ses infos."""
        try:
            # Résolution DNS
            ip = self._resolve_ip(subdomain)
            if not ip:
                return SubdomainResult(subdomain=subdomain, status="inactive")

            # Test HTTP/HTTPS
            http_status = None
            title = None
            for protocol in ["http", "https"]:
                try:
                    url = f"{protocol}://{subdomain}"
                    resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
                    http_status = resp.status_code
                    # Extraire le titre
                    match = re.search(r"<title>(.*?)</title>", resp.text, re.IGNORECASE)
                    if match:
                        title = match.group(1).strip()
                    break
                except Exception:
                    continue

            status = "active" if http_status else "inactive"

            # Déterminer le niveau de risque
            risk = self._assess_subdomain_risk(subdomain, http_status)

            return SubdomainResult(
                subdomain=subdomain,
                ip=ip,
                status=status,
                http_status=http_status,
                title=title,
                risk_level=risk,
            )

        except Exception:
            return SubdomainResult(subdomain=subdomain, status="unknown")

    def _resolve_ip(self, hostname: str) -> Optional[str]:
        """Résout un hostname en adresse IP."""
        try:
            return socket.gethostbyname(hostname)
        except socket.gaierror:
            return None

    def _assess_subdomain_risk(self, subdomain: str, http_status: Optional[int]) -> str:
        """Évalue le risque basé sur le nom du sous-domaine."""
        critical_keywords = ["admin", "dev", "staging", "test", "backup", "db", "database", "internal", "intranet"]
        high_keywords = ["api", "portal", "dashboard", "panel", "manage", "console"]

        sub_lower = subdomain.lower()
        for kw in critical_keywords:
            if kw in sub_lower:
                return "critical"
        for kw in high_keywords:
            if kw in sub_lower:
                return "high"
        if http_status and http_status >= 500:
            return "medium"
        return "low"

    # ═══════════════════════════════════════════════════════════
    # SCAN DE PORTS
    # ═══════════════════════════════════════════════════════════

    def _scan_ports(self, ip: str) -> List[PortResult]:
        """Scan les ports communs sur une IP."""
        results = []

        def scan_single_port(port: int, service: str, default_risk: str):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                result = sock.connect_ex((ip, port))
                banner = None

                if result == 0:
                    state = "open"
                    # Tenter de récupérer une banner
                    try:
                        sock.send(b"GET / HTTP/1.0\r\n\r\n")
                        banner = sock.recv(1024).decode("utf-8", errors="ignore")[:200]
                    except Exception:
                        pass
                else:
                    state = "filtered"  # Pourrait être closed ou filtered

                sock.close()

                return PortResult(
                    port=port,
                    service=service,
                    state=state,
                    risk=default_risk if state == "open" else "unknown",
                    banner=banner,
                )
            except Exception:
                return PortResult(port=port, service=service, state="unknown", risk="unknown")

        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = {
                executor.submit(scan_single_port, port, service, risk): port
                for port, service, risk in self.COMMON_PORTS
            }
            for future in as_completed(futures):
                result = future.result()
                if result.state != "unknown":
                    results.append(result)

        # Trier par port
        results.sort(key=lambda x: x.port)
        return results

    # ═══════════════════════════════════════════════════════════
    # DÉTECTION DE TECHNOLOGIES
    # ═══════════════════════════════════════════════════════════

    def _detect_technologies(self, url: str) -> List[TechnologyResult]:
        """Détecte les technologies d'un site web."""
        results = []

        try:
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            content = resp.text
            headers = resp.headers

            # Headers HTTP
            server_header = headers.get("Server", "")
            powered_by = headers.get("X-Powered-By", "")

            for tech_name, patterns in self.TECH_SIGNATURES.items():
                for pattern in patterns:
                    match = re.search(pattern, content, re.IGNORECASE)
                    header_match = re.search(pattern, server_header, re.IGNORECASE)
                    header_match2 = re.search(pattern, powered_by, re.IGNORECASE)

                    if match or header_match or header_match2:
                        version = None
                        if match and len(match.groups()) > 0:
                            version = match.group(1)
                        elif header_match and len(header_match.groups()) > 0:
                            version = header_match.group(1)

                        category = self._categorize_technology(tech_name)
                        risk = self._assess_tech_risk(tech_name, version)

                        results.append(TechnologyResult(
                            name=tech_name,
                            version=version,
                            category=category,
                            risk=risk,
                        ))
                        break  # Une fois trouvé, passer à la tech suivante

        except Exception:
            pass

        return results

    def _categorize_technology(self, tech_name: str) -> str:
        """Catégorise une technologie."""
        categories = {
            "Nginx": "Web Server", "Apache": "Web Server", "IIS": "Web Server",
            "PHP": "Language", "Node.js": "Runtime", "Python": "Language",
            "WordPress": "CMS", "Django": "Framework", "Flask": "Framework",
            "React": "JS Library", "Angular": "Framework", "Vue.js": "Framework",
            "jQuery": "JS Library", "Bootstrap": "CSS Framework",
            "MySQL": "Database", "PostgreSQL": "Database", "MongoDB": "Database",
            "Redis": "Cache", "Elasticsearch": "Search Engine",
            "Tomcat": "Application Server", "Spring": "Framework",
        }
        return categories.get(tech_name, "Unknown")

    def _assess_tech_risk(self, tech_name: str, version: Optional[str]) -> str:
        """Évalue le risque d'une technologie."""
        # Technologies avec risques connus
        high_risk = ["PHP", "WordPress", "jQuery", "Redis", "MongoDB", "Elasticsearch"]
        critical_if_old = ["Nginx", "Apache", "OpenSSL"]

        if tech_name in high_risk:
            return "high"
        if tech_name in critical_if_old and version:
            # Version très ancienne = risque critique
            try:
                major = int(version.split(".")[0])
                if major < 2:  # Exemple simplifié
                    return "critical"
            except Exception:
                pass
        return "medium"

    # ═══════════════════════════════════════════════════════════
    # CALCUL DU RISQUE ET AFFICHAGE
    # ═══════════════════════════════════════════════════════════

    def _calculate_risk_score(self, report: AttackSurfaceReport) -> float:
        """Calcule un score de risque de 0 à 100."""
        score = 0.0

        # Sous-domaines sensibles exposés
        for sub in report.subdomains:
            if sub.risk_level == "critical":
                score += 15
            elif sub.risk_level == "high":
                score += 10
            elif sub.risk_level == "medium":
                score += 5

        # Ports critiques ouverts
        critical_ports = {23, 445, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 27017}
        for port in report.open_ports:
            if port.state == "open":
                if port.port in critical_ports:
                    score += 10
                elif port.risk == "high":
                    score += 5

        # Technologies à risque
        for tech in report.technologies:
            if tech.risk == "critical":
                score += 8
            elif tech.risk == "high":
                score += 5

        return min(100.0, score)

    def _print_summary(self, report: AttackSurfaceReport):
        """Affiche un résumé du scan."""
        table = Table(title=f"📊 Attack Surface Summary — {report.target_domain}")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="green")

        table.add_row("Total Subdomains", str(report.total_subdomains))
        table.add_row("Active Subdomains", str(report.total_active))
        table.add_row("Open Ports", str(report.total_ports))
        table.add_row("Technologies", str(report.total_technologies))
        table.add_row("Risk Score", f"{report.risk_score:.1f}/100")

        console.print(table)

        if report.subdomains:
            sub_table = Table(title="🌐 Top Subdomains")
            sub_table.add_column("Subdomain", style="cyan")
            sub_table.add_column("IP", style="dim")
            sub_table.add_column("Status", style="green")
            sub_table.add_column("Risk", style="red")
            sub_table.add_column("Title", style="dim")

            for sub in report.subdomains[:10]:
                sub_table.add_row(
                    sub.subdomain,
                    sub.ip or "-",
                    sub.status,
                    sub.risk_level,
                    (sub.title or "")[:40],
                )
            console.print(sub_table)


# ═══════════════════════════════════════════════════════════════════
# CLI ENTRY POINT
# ═══════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        console.print("[red]Usage: python attack_surface_scanner.py <domain>[/red]")
        console.print("[dim]Exemple: python attack_surface_scanner.py example.com[/dim]")
        sys.exit(1)

    target = sys.argv[1]
    scanner = AttackSurfaceScanner()
    report = scanner.scan(target)

    # Sauvegarder le rapport JSON
    output_dir = Path("orchestrator_results")
    output_dir.mkdir(exist_ok=True)
    output_file = output_dir / f"attack_surface_{report.scan_id}.json"

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(report.to_dict(), f, indent=2, ensure_ascii=False)

    console.print(f"\n[green]💾 Rapport sauvegardé : {output_file}[/green]")
