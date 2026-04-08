#!/usr/bin/env python3
from __future__ import annotations

import socket
import time
from urllib.parse import urlparse

from common import Finding, build_parser, normalize_target, print_json, to_report


COMMON_PORTS = [
    21, 22, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995, 1433, 1521, 3306, 3389, 5432, 6379, 8080, 8443
]

HIGH_RISK_PORTS = {21, 23, 445, 1433, 1521, 3306, 3389, 5432, 6379}


def run(target: str):
    started = time.time()
    host = (urlparse(normalize_target(target)).hostname or "").strip().lower()
    findings: list[Finding] = []
    if not host:
        return to_report("port_scanner", target, findings, started)

    open_ports: list[int] = []
    for p in COMMON_PORTS:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.6)
        try:
            if s.connect_ex((host, p)) == 0:
                open_ports.append(p)
        except Exception:
            pass
        finally:
            s.close()

    if open_ports:
        findings.append(
            Finding(
                "info",
                "Ports ouverts détectés",
                ", ".join(str(x) for x in open_ports),
                "Confirmer que seuls les ports nécessaires sont exposés.",
                "CWE-200",
            )
        )
    else:
        findings.append(
            Finding(
                "info",
                "Aucun port commun ouvert détecté",
                "Top ports scannés sans réponse ouverte.",
                "Élargir la plage de ports si requis par votre périmètre autorisé.",
                "CWE-200",
            )
        )

    risky = [p for p in open_ports if p in HIGH_RISK_PORTS]
    if risky:
        findings.append(
            Finding(
                "medium",
                "Ports sensibles exposés",
                ", ".join(str(x) for x in risky),
                "Restreindre par firewall/VPN/ACL et désactiver les services non nécessaires.",
                "CWE-284",
            )
        )

    return to_report("port_scanner", host, findings, started)


if __name__ == "__main__":
    parser = build_parser("Port scanner défensif (safe, top ports)")
    args = parser.parse_args()
    print_json(run(args.target))
