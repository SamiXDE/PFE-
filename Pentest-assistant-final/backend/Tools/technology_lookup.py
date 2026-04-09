#!/usr/bin/env python3
from __future__ import annotations

import re
import time

from bs4 import BeautifulSoup

from common import Finding, build_parser, make_session, normalize_target, print_json, safe_get, to_report


PATTERNS = {
    "WordPress": [r"wp-content", r"wp-includes", r"wordpress"],
    "React": [r"react", r"__REACT_DEVTOOLS_GLOBAL_HOOK__"],
    "Vue": [r"vue", r"__VUE__"],
    "Angular": [r"ng-version", r"angular"],
    "jQuery": [r"jquery"],
    "Bootstrap": [r"bootstrap"],
}


def run(target: str):
    started = time.time()
    url = normalize_target(target)
    findings: list[Finding] = []
    session = make_session()
    timeout = getattr(session, "request_timeout", 12)
    r, insecure = safe_get(session, url, timeout=timeout, allow_redirects=True)
    html = r.text or ""
    h = {k.lower(): v for k, v in r.headers.items()}
    soup = BeautifulSoup(html, "html.parser")

    if insecure:
        findings.append(
            Finding("medium", "TLS local non vérifié", "Fallback verify=False utilisé", "Vérifier la chaîne certificat côté cible/scanner.", "CWE-295")
        )

    detected: list[str] = []
    haystack = (html[:250000] + " " + " ".join(f"{k}:{v}" for k, v in h.items())).lower()
    for tech, pats in PATTERNS.items():
        if any(re.search(p, haystack, flags=re.IGNORECASE) for p in pats):
            detected.append(tech)

    generator = soup.find("meta", attrs={"name": re.compile(r"generator", re.I)})
    if generator and generator.get("content"):
        detected.append(f"Generator:{generator.get('content')}")

    if detected:
        findings.append(
            Finding(
                "info",
                "Technologies détectées",
                ", ".join(sorted(set(detected))),
                "Maintenir à jour ces composants et surveiller les CVE associées.",
                "CWE-1104",
            )
        )

    if "x-powered-by" in h:
        findings.append(
            Finding(
                "low",
                "X-Powered-By exposé",
                f"X-Powered-By: {h['x-powered-by']}",
                "Masquer X-Powered-By en production pour réduire le fingerprinting.",
                "CWE-200",
            )
        )

    if "server" in h:
        findings.append(
            Finding(
                "low",
                "Server header exposé",
                f"Server: {h['server']}",
                "Standardiser/masquer le header Server.",
                "CWE-200",
            )
        )

    return to_report("technology_lookup", url, findings, started)


if __name__ == "__main__":
    parser = build_parser("Technology lookup défensif")
    args = parser.parse_args()
    print_json(run(args.target))
