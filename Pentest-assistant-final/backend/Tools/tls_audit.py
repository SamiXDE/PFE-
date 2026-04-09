#!/usr/bin/env python3
from __future__ import annotations

import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

from common import Finding, build_parser, normalize_target, print_json, to_report


def run(target: str):
    started = time.time()
    url = normalize_target(target)
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    findings: list[Finding] = []

    if parsed.scheme != "https":
        findings.append(
            Finding(
                "high",
                "Cible non HTTPS",
                f"URL en HTTP: {url}",
                "Forcer HTTPS et redirection 301 côté serveur.",
                "CWE-319",
            )
        )
        return to_report("tls_audit", url, findings, started)

    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=8) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
            cert = tls_sock.getpeercert()
            cipher = tls_sock.cipher()
            version = tls_sock.version() or "UNKNOWN"

    if version in {"TLSv1", "TLSv1.1"}:
        findings.append(
            Finding("high", "Version TLS obsolète", f"Version détectée: {version}", "Désactiver TLS 1.0/1.1.", "CWE-327")
        )

    if cipher:
        cipher_name = cipher[0]
        if "RC4" in cipher_name or "3DES" in cipher_name:
            findings.append(
                Finding("high", "Cipher faible", f"Cipher détecté: {cipher_name}", "N'autoriser que des suites modernes (AES-GCM/CHACHA20).", "CWE-327")
            )

    not_after = cert.get("notAfter")
    if not_after:
        exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_left = (exp - datetime.now(timezone.utc)).days
        if days_left < 0:
            findings.append(Finding("high", "Certificat expiré", f"Expiré depuis {-days_left} jours", "Renouveler immédiatement le certificat.", "CWE-295"))
        elif days_left <= 14:
            findings.append(Finding("medium", "Certificat bientôt expiré", f"Expire dans {days_left} jours", "Planifier le renouvellement automatique.", "CWE-295"))

    return to_report("tls_audit", url, findings, started)


if __name__ == "__main__":
    parser = build_parser("Audit TLS/SSL défensif")
    args = parser.parse_args()
    print_json(run(args.target))
