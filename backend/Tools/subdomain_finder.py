#!/usr/bin/env python3
from __future__ import annotations

import socket
import time
from urllib.parse import urlparse

from common import Finding, build_parser, normalize_target, print_json, to_report


COMMON_SUBS = [
    "www",
    "api",
    "dev",
    "staging",
    "test",
    "admin",
    "mail",
    "cdn",
    "static",
    "app",
    "beta",
    "m",
]


def extract_domain(target: str) -> str:
    parsed = urlparse(normalize_target(target))
    return (parsed.hostname or "").strip().lower()


def run(target: str):
    started = time.time()
    domain = extract_domain(target)
    findings: list[Finding] = []

    if not domain:
        return to_report("subdomain_finder", target, findings, started)

    discovered: list[tuple[str, str]] = []
    for sub in COMMON_SUBS:
        host = f"{sub}.{domain}"
        try:
            ip = socket.gethostbyname(host)
            discovered.append((host, ip))
        except Exception:
            continue

    if discovered:
        evidence_lines = [f"{h} -> {ip}" for h, ip in discovered[:12]]
        if len(discovered) > 12:
            evidence_lines.append(f"... +{len(discovered) - 12} autres")
        findings.append(
            Finding(
                "info",
                "Sous-domaines actifs détectés",
                "\n".join(evidence_lines),
                "Vérifier l'exposition de chaque sous-domaine et désactiver ceux non nécessaires.",
                "CWE-200",
            )
        )
    else:
        findings.append(
            Finding(
                "info",
                "Aucun sous-domaine courant résolu",
                f"Aucun host de la wordlist courte n'a répondu pour {domain}",
                "Élargir la recherche (sources passives internes/externes autorisées) si nécessaire.",
                "CWE-200",
            )
        )

    return to_report("subdomain_finder", domain, findings, started)


if __name__ == "__main__":
    parser = build_parser("Découverte défensive de sous-domaines (wordlist courte)")
    args = parser.parse_args()
    print_json(run(args.target))
