#!/usr/bin/env python3
from __future__ import annotations

import time
from urllib.parse import urljoin

from common import Finding, build_parser, make_session, normalize_target, print_json, safe_get, to_report


def run(target: str):
    started = time.time()
    url = normalize_target(target)
    findings: list[Finding] = []
    s = make_session()
    timeout = getattr(s, "request_timeout", 12)

    r, insecure = safe_get(s, url, timeout=timeout, allow_redirects=True)
    html = (r.text or "").lower()
    if insecure:
        findings.append(
            Finding("medium", "TLS local non vérifié", "Fallback verify=False utilisé", "Vérifier la chaîne certificat côté cible/scanner.", "CWE-295")
        )

    is_wp = any(k in html for k in ("wp-content", "wp-includes", "wordpress"))
    if not is_wp:
        findings.append(
            Finding("info", "WordPress non confirmé", "Aucune signature WP évidente sur la page d'accueil.", "Scanner une URL WP connue si applicable.", "CWE-200")
        )
        return to_report("wordpress_scanner", url, findings, started)

    findings.append(
        Finding("info", "Signature WordPress détectée", "Références wp-content/wp-includes présentes.", "Maintenir cœur, plugins et thèmes à jour.", "CWE-1104")
    )

    checks = [
        ("/readme.html", "readme WordPress accessible", "low"),
        ("/xmlrpc.php", "xmlrpc endpoint accessible", "medium"),
        ("/wp-json/wp/v2/users", "endpoint users potentiellement exposé", "medium"),
    ]
    for path, title, sev in checks:
        u = urljoin(url.rstrip("/") + "/", path.lstrip("/"))
        try:
            rr, _ = safe_get(s, u, timeout=timeout, allow_redirects=True)
            if rr.status_code == 200:
                findings.append(
                    Finding(
                        sev,
                        title,
                        f"Accessible: {path}",
                        "Restreindre l'accès ou durcir la configuration WordPress.",
                        "CWE-200",
                    )
                )
        except Exception:
            continue

    return to_report("wordpress_scanner", url, findings, started)


if __name__ == "__main__":
    parser = build_parser("WordPress scanner défensif")
    args = parser.parse_args()
    print_json(run(args.target))
