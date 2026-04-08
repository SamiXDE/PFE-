#!/usr/bin/env python3
from __future__ import annotations

import time
from urllib.parse import urljoin

from common import Finding, build_parser, make_session, normalize_target, print_json, safe_get, to_report


OPENAPI_PATHS = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/docs", "/redoc"]


def run(target: str):
    started = time.time()
    url = normalize_target(target)
    findings: list[Finding] = []
    s = make_session()
    timeout = getattr(s, "request_timeout", 12)

    base, insecure = safe_get(s, url, timeout=timeout, allow_redirects=True)
    if insecure:
        findings.append(
            Finding("medium", "TLS local non vérifié", "Fallback verify=False utilisé", "Vérifier la chaîne certificat côté cible/scanner.", "CWE-295")
        )

    h = {k.lower(): v for k, v in base.headers.items()}
    if "access-control-allow-origin" in h and h["access-control-allow-origin"].strip() == "*":
        findings.append(
            Finding(
                "medium",
                "CORS permissif",
                "Access-Control-Allow-Origin: *",
                "Limiter les origines autorisées aux domaines de confiance.",
                "CWE-942",
            )
        )

    allow_hdr = h.get("allow", "")
    if "put" in allow_hdr.lower() or "delete" in allow_hdr.lower():
        findings.append(
            Finding(
                "low",
                "Méthodes HTTP sensibles exposées",
                f"Allow: {allow_hdr}",
                "Vérifier l'authentification/autorisation sur PUT/DELETE.",
                "CWE-284",
            )
        )

    exposed = []
    for p in OPENAPI_PATHS:
        u = urljoin(url.rstrip("/") + "/", p.lstrip("/"))
        try:
            r, _ = safe_get(s, u, timeout=timeout, allow_redirects=True)
            if r.status_code == 200:
                exposed.append(p)
        except Exception:
            continue
    if exposed:
        findings.append(
            Finding(
                "low",
                "Endpoints de documentation API accessibles",
                ", ".join(exposed),
                "Restreindre l'accès aux docs API en production si nécessaire.",
                "CWE-200",
            )
        )

    return to_report("api_scanner", url, findings, started)


if __name__ == "__main__":
    parser = build_parser("API scanner défensif")
    args = parser.parse_args()
    print_json(run(args.target))
