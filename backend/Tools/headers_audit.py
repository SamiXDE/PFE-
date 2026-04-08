#!/usr/bin/env python3
from __future__ import annotations

import time

from common import Finding, build_parser, make_session, normalize_target, print_json, safe_get, to_report


def run(target: str):
    started = time.time()
    url = normalize_target(target)
    findings: list[Finding] = []
    session = make_session()
    timeout = getattr(session, "request_timeout", 12)

    r, insecure_fallback = safe_get(session, url, timeout=timeout, allow_redirects=True)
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
    h = {k.lower(): v for k, v in r.headers.items()}

    required = {
        "content-security-policy": ("high", "CSP manquant", "Ajouter une politique CSP stricte.", "CWE-693"),
        "strict-transport-security": ("medium", "HSTS manquant", "Activer HSTS si HTTPS est utilisé.", "CWE-319"),
        "x-content-type-options": ("medium", "X-Content-Type-Options manquant", "Ajouter X-Content-Type-Options: nosniff.", "CWE-16"),
        "x-frame-options": ("medium", "X-Frame-Options manquant", "Ajouter X-Frame-Options: DENY/SAMEORIGIN.", "CWE-1021"),
        "referrer-policy": ("low", "Referrer-Policy manquant", "Définir une Referrer-Policy adaptée.", "CWE-359"),
    }

    for header_name, (severity, title, rec, cwe) in required.items():
        if header_name not in h:
            findings.append(Finding(severity, title, f"Header absent: {header_name}", rec, cwe))

    if "server" in h and h["server"]:
        findings.append(
            Finding(
                "low",
                "Bannière serveur exposée",
                f"Server: {h['server']}",
                "Masquer/standardiser la bannière serveur.",
                "CWE-200",
            )
        )

    return to_report("headers_audit", url, findings, started)


if __name__ == "__main__":
    parser = build_parser("Audit passif des en-têtes de sécurité HTTP")
    args = parser.parse_args()
    print_json(run(args.target))
