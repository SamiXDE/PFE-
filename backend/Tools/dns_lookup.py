#!/usr/bin/env python3
from __future__ import annotations

import time
from urllib.parse import urlparse

import requests

from common import Finding, build_parser, normalize_target, print_json, to_report


RECORD_TYPES = ["A", "AAAA", "MX", "TXT", "NS", "CNAME"]


def _resolve_dns_google(domain: str, rtype: str) -> list[str]:
    url = "https://dns.google/resolve"
    resp = requests.get(url, params={"name": domain, "type": rtype}, timeout=10)
    resp.raise_for_status()
    payload = resp.json() if resp.content else {}
    answers = payload.get("Answer", []) if isinstance(payload, dict) else []
    values: list[str] = []
    for row in answers:
        data = str(row.get("data", "")).strip()
        if data:
            values.append(data)
    return values


def run(target: str):
    started = time.time()
    domain = (urlparse(normalize_target(target)).hostname or "").strip().lower()
    findings: list[Finding] = []
    if not domain:
        return to_report("dns_lookup", target, findings, started)

    all_records: dict[str, list[str]] = {}
    for rtype in RECORD_TYPES:
        try:
            all_records[rtype] = _resolve_dns_google(domain, rtype)
        except Exception:
            all_records[rtype] = []

    if not all_records["A"] and not all_records["AAAA"]:
        findings.append(
            Finding(
                "medium",
                "Aucun enregistrement A/AAAA",
                f"Domaine sans résolution IP détectée: {domain}",
                "Vérifier la configuration DNS autoritative et la propagation.",
                "CWE-16",
            )
        )

    if all_records["TXT"]:
        joined = " | ".join(all_records["TXT"][:6])
        findings.append(
            Finding(
                "info",
                "Enregistrements TXT détectés",
                joined,
                "Vérifier qu'aucune information sensible n'est exposée dans les TXT.",
                "CWE-200",
            )
        )

    if all_records["MX"] and not any("spf" in x.lower() for x in all_records["TXT"]):
        findings.append(
            Finding(
                "low",
                "SPF non détecté (heuristique)",
                "MX présent mais SPF non trouvé dans TXT.",
                "Ajouter/valider un enregistrement SPF pour réduire le spoofing email.",
                "CWE-346",
            )
        )

    ns_count = len(all_records["NS"])
    if ns_count == 1:
        findings.append(
            Finding(
                "low",
                "Un seul serveur NS détecté",
                f"NS count = {ns_count}",
                "Configurer au moins 2 NS pour la résilience DNS.",
                "CWE-16",
            )
        )

    summary = []
    for rt in RECORD_TYPES:
        if all_records[rt]:
            summary.append(f"{rt}: {', '.join(all_records[rt][:3])}")
    if summary:
        findings.append(
            Finding(
                "info",
                "Résumé DNS",
                "\n".join(summary),
                "Revoir les enregistrements pour minimiser l'exposition.",
                "CWE-200",
            )
        )

    return to_report("dns_lookup", domain, findings, started)


if __name__ == "__main__":
    parser = build_parser("DNS Lookup défensif")
    args = parser.parse_args()
    print_json(run(args.target))
