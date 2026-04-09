#!/usr/bin/env python3
from __future__ import annotations

import time
from urllib.parse import urlencode, urlparse, urlunparse, parse_qsl

from common import Finding, build_parser, make_session, normalize_target, print_json, safe_get, to_report


MARKER = "PA_XSS_TEST_MARKER_9f8a7"


def with_probe_param(url: str, key: str = "q") -> str:
    p = urlparse(url)
    q = dict(parse_qsl(p.query, keep_blank_values=True))
    q[key] = MARKER
    new_q = urlencode(q)
    return urlunparse((p.scheme, p.netloc, p.path, p.params, new_q, p.fragment))


def run(target: str):
    started = time.time()
    url = normalize_target(target)
    findings: list[Finding] = []
    session = make_session()
    timeout = getattr(session, "request_timeout", 12)

    probe = with_probe_param(url)
    r, insecure_fallback = safe_get(session, probe, timeout=timeout, allow_redirects=True)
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
    body = r.text or ""

    if MARKER in body:
        findings.append(
            Finding(
                "medium",
                "Réflexion d'entrée détectée",
                f"Le marqueur de test est reflété dans la réponse ({probe}).",
                "Encoder/sanitiser strictement les entrées utilisateur avant rendu HTML.",
                "CWE-79",
            )
        )

    if "<script" in body.lower():
        findings.append(
            Finding(
                "info",
                "Balises script présentes dans la réponse",
                "Présence de JavaScript côté client (information contextuelle).",
                "Vérifier les protections XSS (CSP, encodage output, templating sûr).",
                "CWE-79",
            )
        )

    return to_report("reflection_audit", url, findings, started)


if __name__ == "__main__":
    parser = build_parser("Détection non intrusive de réflexion d'entrée")
    args = parser.parse_args()
    print_json(run(args.target))
