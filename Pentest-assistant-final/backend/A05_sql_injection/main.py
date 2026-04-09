#!/usr/bin/env python3
"""
Point d'entree principal - Lanceur autonome du scanner SQLi.
Cookies optionnels, jamais automatiques ni obligatoires.
"""
import sys

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from sqli_scanner import SQLiScanner

# Votre engine HTTP existant
class HTTPEngine:
    def __init__(self, base_url, cookies: str = "", extra_params: dict = None, request_method: str = "GET"):
        self.base_url = base_url
        self.request_timeout = 10
        self._cookies = cookies
        self._extra_params = extra_params or {}
        self.request_method = request_method.upper()
        self.delay = 0.5  # Default delay between requests in seconds
        
        # Pool d'User-Agents réalistes pour la furtivité
        self.user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2.1 Safari/605.1.15",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) Gecko/20100101 Firefox/122.0",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36 Edg/121.0.0.0"
        ]

    def request(self, method: str, url: str, data: dict = None, timeout: int = 10):
        import requests
        import random
        import time

        # Throttling pour éviter le rate-limiting du WAF
        if hasattr(self, 'delay') and self.delay > 0:
            time.sleep(self.delay + random.uniform(0, 0.5))
            
        headers = {
            'User-Agent': random.choice(self.user_agents),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.9,fr;q=0.8'
        }
        
        if self._cookies:
            headers['Cookie'] = self._cookies
            
        # Check for header injections stored in our data object structure
        is_json = False
        if data and isinstance(data, dict):
            if '_injection_target' in data:
                if data['_injection_target'] == 'header':
                    headers.update(data['_injection_data'])
                    data = None # Don't send in body
                elif data['_injection_target'] == 'json':
                    is_json = True
                    # Reconstruct data without the metadata
                    data = {k: v for k, v in data.items() if not k.startswith('_')}
                    
        if method.upper() == 'POST':
            if is_json:
                return requests.post(url, json=data or {}, timeout=timeout, headers=headers)
            return requests.post(url, data=data or {}, timeout=timeout, headers=headers)
        return requests.get(url, timeout=timeout, headers=headers)

    def get(self, url, timeout=10):
        return self.request('GET', url, data=None, timeout=timeout)

    def build_request(self, param: str, payload: str):
        from urllib.parse import urlparse
        
        # Test Injection Point: Header (ex: User-Agent, X-Forwarded-For)
        if param.startswith('header:'):
            header_name = param.split(':', 1)[1]
            return 'GET', self.base_url, {'_injection_target': 'header', '_injection_data': {header_name: payload}}
            
        # Test Injection Point: JSON Body
        if param.startswith('json:'):
            json_key = param.split(':', 1)[1]
            data = dict(self._extra_params)
            data[json_key] = payload
            data['_injection_target'] = 'json'
            return 'POST', self.base_url, data
            
        if self.request_method == 'POST':
            parsed = urlparse(self.base_url)
            url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            data = dict(self._extra_params)
            data[param] = payload
            return 'POST', url, data
            
        return 'GET', self.build_url(param, payload), None

    def build_url(self, param, payload):
        from urllib.parse import urlencode, parse_qs, urlparse
        parsed = urlparse(self.base_url)
        params = parse_qs(parsed.query)
        # Ajouter les parametres fixes (ex: Submit=Submit)
        for key, value in self._extra_params.items():
            params[key] = value if isinstance(value, list) else [value]
        params[param] = [payload]
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(params, doseq=True)}"

    def get_baseline(self):
        return self.get(self.base_url)


def _parse_key_value_pairs(raw: str) -> dict:
    """Convertit 'a=1&b=2' en dict simple."""
    from urllib.parse import parse_qsl

    if not raw:
        return {}

    return {key: value for key, value in parse_qsl(raw, keep_blank_values=True)}


def _parse_manual_params(raw: str) -> list:
    """Convertit 'id,username,json:email' en liste propre."""
    if not raw:
        return []
    return [item.strip() for item in raw.split(',') if item.strip()]


def _parse_paths(raw: str, default_path: str) -> list:
    """Convertit '/,/product,/search' en liste normalisée de chemins."""
    if not raw:
        return [default_path or '/']

    items = []
    for item in raw.split(','):
        path = item.strip()
        if not path:
            continue
        if not path.startswith('/'):
            path = '/' + path
        items.append(path)
    return items or [default_path or '/']


def _parse_id_values(raw: str) -> list:
    """Convertit '1,2,5' en ['1','2','5']."""
    if not raw:
        return []
    return [item.strip() for item in raw.split(',') if item.strip()]


def _parse_id_range(raw: str) -> list:
    """Convertit '1-20' en ['1', ..., '20']."""
    if not raw:
        return []

    if '-' not in raw:
        return [raw.strip()] if raw.strip() else []

    start_str, end_str = raw.split('-', 1)
    start_str = start_str.strip()
    end_str = end_str.strip()
    if not start_str.isdigit() or not end_str.isdigit():
        return []

    start = int(start_str)
    end = int(end_str)
    if end < start:
        start, end = end, start

    return [str(i) for i in range(start, end + 1)]


def _build_target_urls(base_url: str, paths: list, id_param: str, id_values: list) -> list:
    """Génère les URLs cibles pour scan multi-pages et multi-IDs."""
    from urllib.parse import urlsplit, urlunsplit, parse_qs, urlencode

    parsed = urlsplit(base_url)
    base_query = parse_qs(parsed.query)

    targets = []
    for path in paths:
        if id_values:
            for value in id_values:
                query = dict(base_query)
                query[id_param] = [value]
                query_str = urlencode(query, doseq=True)
                targets.append(urlunsplit((parsed.scheme, parsed.netloc, path, query_str, '')))
        else:
            query_str = urlencode(base_query, doseq=True)
            targets.append(urlunsplit((parsed.scheme, parsed.netloc, path, query_str, '')))

    # Unicité en gardant l'ordre
    seen = set()
    unique_targets = []
    for target in targets:
        if target not in seen:
            seen.add(target)
            unique_targets.append(target)

    return unique_targets


# Exécution automatisée
if __name__ == '__main__':
    from colorama import Fore, Style
    import argparse
    import json
    import time
    from urllib.parse import urlparse, parse_qs

    print(f"\n{Fore.GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{Style.RESET_ALL}")
    print(f"{Fore.GREEN}        SQL INJECTION OFFENSIVE SCANNER - MODE AUTO               {Style.RESET_ALL}")
    print(f"{Fore.GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{Style.RESET_ALL}\n")

    parser = argparse.ArgumentParser(
        description="Scanner SQLi autonome - cookies facultatifs seulement"
    )
    parser.add_argument('url', nargs='?', help="URL cible (ex: http://127.0.0.1:8080/products?id=1)")
    parser.add_argument('--params', help="Points d'injection manuels séparés par des virgules (ex: id,username,json:email,header:User-Agent)")
    parser.add_argument('--cookie', default='', help="Cookie manuel optionnel si vous en avez vraiment besoin")
    parser.add_argument('--method', choices=['GET', 'POST'], default='GET', help="Méthode HTTP utilisée pour les paramètres classiques")
    parser.add_argument('--data', default='', help="Paramètres fixes pour POST/GET au format key=value&x=y")
    parser.add_argument('--paths', default='', help="Chemins à scanner (ex: /,/product,/search)")
    parser.add_argument('--id-param', default='id', help="Nom du paramètre ID (défaut: id)")
    parser.add_argument('--id-values', default='', help="Valeurs ID explicites (ex: 1,2,3,10)")
    parser.add_argument('--id-range', default='', help="Plage d'IDs (ex: 1-20)")
    parser.add_argument('--dry-run', action='store_true', help="Affiche les cibles générées sans lancer le scan")
    parser.add_argument('--output', default='', help="Fichier JSON de sortie (chemin absolu ou relatif)")
    args = parser.parse_args()

    target_url = (args.url or '').strip()
    if not target_url:
        target_url = input(f'{Fore.YELLOW}[?] Entrez l\'URL cible (ex: http://127.0.0.1:8080/products?id=1): {Style.RESET_ALL}').strip()

    if not target_url:
        print(f"{Fore.RED}[X] URL invalide. Fermeture.{Style.RESET_ALL}")
        exit(1)

    print(f"\n{Fore.CYAN}[*] Cible de base : {target_url}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}[*] Mode cookies : {Fore.GREEN}désactivé par défaut{Style.RESET_ALL}")
    if args.cookie:
        print(f"{Fore.YELLOW}[!] Cookie manuel fourni : utilisation explicite uniquement.{Style.RESET_ALL}")

    parsed = urlparse(target_url)

    # 1. Détection automatique des paramètres de l'URL
    params_to_test = list(parse_qs(parsed.query).keys())

    # 2. Paramètres manuels en priorité si fournis
    manual_params = _parse_manual_params(args.params)
    if manual_params:
        params_to_test = manual_params

    # 3. Fallback interactif si aucun point d'injection n'est défini
    if not params_to_test:
        print(f"{Fore.YELLOW}[!] Aucun paramètre détecté dans l'URL.{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}[!] Vous pouvez tester un paramètre GET/POST, un header ou une clé JSON.{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}[!] Exemples : id  | username  | json:email  | header:User-Agent{Style.RESET_ALL}")
        raw = input(f'{Fore.YELLOW}[?] Entrez un ou plusieurs points d\'injection : {Style.RESET_ALL}').strip()
        params_to_test = _parse_manual_params(raw)
        if not params_to_test:
            print(f"{Fore.RED}[X] Aucun point d'injection fourni. Fermeture.{Style.RESET_ALL}")
            exit(1)

    extra_params = _parse_key_value_pairs(args.data)

    # 4. Génération multi-cibles (pages + IDs)
    paths = _parse_paths(args.paths, parsed.path or '/')
    id_values = _parse_id_range(args.id_range) + _parse_id_values(args.id_values)
    # Unicité en conservant l'ordre
    id_values = list(dict.fromkeys(id_values))

    target_urls = _build_target_urls(target_url, paths, args.id_param.strip() or 'id', id_values)

    print(f"{Fore.GREEN}[+] Paramètres détectés pour injection : {params_to_test}{Style.RESET_ALL}")
    if extra_params:
        print(f"{Fore.GREEN}[+] Paramètres fixes : {extra_params}{Style.RESET_ALL}")
    print(f"{Fore.GREEN}[+] Méthode HTTP : {args.method}{Style.RESET_ALL}")
    print(f"{Fore.GREEN}[+] Cibles générées : {len(target_urls)}{Style.RESET_ALL}")

    for i, u in enumerate(target_urls, 1):
        print(f"   {i:02d}. {u}")

    if args.dry_run:
        print(f"\n{Fore.CYAN}[*] Dry-run actif: aucun scan lancé.{Style.RESET_ALL}")
        exit(0)

    print(f"\n{Fore.CYAN}[*] Démarrage des attaques (Furtivité activée : Rotation User-Agent & Jitter)...{Style.RESET_ALL}")

    all_vulns = []
    started_at = time.time()

    for idx, url in enumerate(target_urls, 1):
        print(f"\n{Fore.BLUE}=== CIBLE {idx}/{len(target_urls)} ==={Style.RESET_ALL}")
        print(f"{Fore.BLUE}{url}{Style.RESET_ALL}")

        engine = HTTPEngine(
            url,
            request_method=args.method,
            cookies=args.cookie.strip(),
            extra_params=extra_params,
        )

        scanner = SQLiScanner(
            engine=engine,
            aggressive=True,
            exploit=True,
            parallel=True
        )

        vulns = scanner.scan(params=params_to_test)
        for vuln in vulns:
            vuln['scan_target'] = url
        all_vulns.extend(vulns)

    # 5. Export global (single ou multi-cibles)
    print(f"\n{Fore.CYAN}[*] Génération des rapports d'attaque...{Style.RESET_ALL}")

    summary = {
        'total': len(all_vulns),
        'high': sum(1 for v in all_vulns if v.get('confidence') == 'HIGH'),
        'medium': sum(1 for v in all_vulns if v.get('confidence') == 'MEDIUM'),
        'low': sum(1 for v in all_vulns if v.get('confidence') == 'LOW'),
    }

    report_data = {
        'scan_info': {
            'tool': 'SQLi Scanner Professional',
            'version': '2.0.0',
            'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S'),
            'duration_seconds': round(time.time() - started_at, 2),
            'targets_count': len(target_urls),
        },
        'targets': target_urls,
        'vulnerabilities': all_vulns,
        'summary': summary,
    }

    # Determine output path: --output flag takes priority
    if args.output:
        out_json = args.output
    else:
        out_json = 'sqli_report_multi.json' if len(target_urls) > 1 else 'sqli_report.json'

    with open(out_json, 'w', encoding='utf-8') as f:
        json.dump(report_data, f, ensure_ascii=False, indent=2)

    print(f"{Fore.GREEN}[OK]{Style.RESET_ALL} Rapport JSON: {out_json}")
    print(f"{Fore.GREEN}[OK]{Style.RESET_ALL} Total vulnérabilités: {summary['total']} (H:{summary['high']} M:{summary['medium']} L:{summary['low']})")

