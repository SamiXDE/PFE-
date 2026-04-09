#!/usr/bin/env python3
from __future__ import annotations

import re
import time
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from common import Finding, build_parser, make_session, normalize_target, print_json, safe_get, to_report


def run(target: str):
    started = time.time()
    url = normalize_target(target)
    findings: list[Finding] = []
    session = make_session()
    timeout = getattr(session, "request_timeout", 12)

    base_resp, insecure_fallback = safe_get(session, url, timeout=timeout, allow_redirects=True)
    if insecure_fallback:
        findings.append(
            Finding(
                "medium",
                "Verification TLS locale echouee",
                "Le script a du desactiver la verification certificat pour continuer.",
                "Verifier la chaine certificat (serveur) ou le trust store (scanner).",
                "CWE-295",
            )
        )
    html = base_resp.text or ""
    soup = BeautifulSoup(html, "html.parser")

    # Formulaires sans anti-CSRF (heuristique simple)
    forms = soup.find_all("form")
    missing_csrf_indices: list[int] = []
    for idx, form in enumerate(forms, start=1):
        hidden_names = {str(i.get("name", "")).lower() for i in form.find_all("input", {"type": "hidden"})}
        if not any(k in hidden_names for k in ("csrf", "csrf_token", "_token", "xsrf")):
            missing_csrf_indices.append(idx)

    # Evite le spam: max 5 findings détaillés, puis une finding agrégée
    for idx in missing_csrf_indices[:5]:
        findings.append(
            Finding(
                "medium",
                "Formulaire potentiellement sans token CSRF",
                f"Form #{idx} sans champ hidden anti-CSRF évident",
                "Ajouter un token CSRF côté serveur et le valider à la soumission.",
                "CWE-352",
            )
        )
    if len(missing_csrf_indices) > 5:
        findings.append(
            Finding(
                "medium",
                "Plusieurs formulaires potentiellement sans token CSRF",
                f"{len(missing_csrf_indices)} formulaires détectés sans token anti-CSRF évident",
                "Ajouter un token CSRF systématique et une validation serveur sur toutes les routes state-changing.",
                "CWE-352",
            )
        )

    # Endpoints sensibles exposés dans le code client
    risky_patterns = [r"/admin", r"/debug", r"/internal", r"/actuator", r"/swagger", r"/graphql"]
    for p in risky_patterns:
        if re.search(p, html, flags=re.IGNORECASE):
            findings.append(
                Finding(
                    "low",
                    "Endpoint sensible potentiellement exposé côté client",
                    f"Pattern trouvé dans HTML/JS: {p}",
                    "Vérifier que ces routes sont protégées par auth + ACL.",
                    "CWE-200",
                )
            )

    # robots.txt
    parsed = urlparse(url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    rr, _ = safe_get(session, robots_url, timeout=timeout, allow_redirects=True)
    if rr.status_code == 200 and rr.text:
        disallow_count = len([line for line in rr.text.splitlines() if line.lower().startswith("disallow:")])
        if disallow_count > 0:
            findings.append(
                Finding(
                    "info",
                    "robots.txt contient des chemins disallow",
                    f"{disallow_count} directives Disallow détectées",
                    "Vérifier que ces chemins sensibles sont aussi protégés côté backend.",
                    "CWE-200",
                )
            )

    # Liens externes sans rel=noopener pour target=_blank
    for a in soup.find_all("a", href=True):
        if a.get("target") == "_blank":
            rel = " ".join(a.get("rel", []))
            if "noopener" not in rel:
                findings.append(
                    Finding(
                        "low",
                        "Lien target=_blank sans noopener",
                        f"Lien: {urljoin(url, a['href'])}",
                        "Ajouter rel='noopener noreferrer' aux liens externes.",
                        "CWE-1022",
                    )
                )
                break

    return to_report("passive_crawl_audit", url, findings, started)


if __name__ == "__main__":
    parser = build_parser("Audit passif surface web (HTML/forms/robots)")
    args = parser.parse_args()
    print_json(run(args.target))
