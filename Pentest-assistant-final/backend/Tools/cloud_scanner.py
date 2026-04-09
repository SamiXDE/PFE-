#!/usr/bin/env python3
from __future__ import annotations

import re
import time

from common import Finding, build_parser, make_session, normalize_target, print_json, safe_get, to_report


def run(target: str):
    started = time.time()
    url = normalize_target(target)
    findings: list[Finding] = []
    s = make_session()
    timeout = getattr(s, "request_timeout", 12)
    r, insecure = safe_get(s, url, timeout=timeout, allow_redirects=True)
    body = r.text or ""
    headers = {k.lower(): v for k, v in r.headers.items()}

    if insecure:
        findings.append(
            Finding("medium", "TLS local non vérifié", "Fallback verify=False utilisé", "Vérifier la chaîne certificat côté cible/scanner.", "CWE-295")
        )

    # Signatures cloud (informative)
    signatures = []
    sig_map = {
        "aws": [r"amazonaws\.com", r"x-amz-", r"cloudfront"],
        "azure": [r"azure", r"blob\.core\.windows\.net"],
        "gcp": [r"googleapis\.com", r"storage\.googleapis\.com"],
    }
    hay = (body + " " + " ".join(f"{k}:{v}" for k, v in headers.items())).lower()
    for provider, pats in sig_map.items():
        if any(re.search(p, hay, re.I) for p in pats):
            signatures.append(provider.upper())
    if signatures:
        findings.append(
            Finding(
                "info",
                "Empreintes cloud détectées",
                ", ".join(sorted(set(signatures))),
                "Vérifier les politiques IAM, bucket ACL et configuration réseau cloud.",
                "CWE-200",
            )
        )

    # Heuristique stockage potentiellement public
    public_hints = [
        r"s3\.amazonaws\.com",
        r"blob\.core\.windows\.net",
        r"storage\.googleapis\.com",
    ]
    if any(re.search(p, hay, re.I) for p in public_hints):
        findings.append(
            Finding(
                "medium",
                "Endpoint stockage cloud visible",
                "Référence à endpoint de stockage cloud dans la réponse/headers.",
                "Vérifier ACL/public access et chiffrement des objets.",
                "CWE-284",
            )
        )

    return to_report("cloud_scanner", url, findings, started)


if __name__ == "__main__":
    parser = build_parser("Cloud scanner défensif")
    args = parser.parse_args()
    print_json(run(args.target))
