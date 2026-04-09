#!/usr/bin/env python3
from __future__ import annotations

import time
from urllib.parse import urlparse

import port_scanner
import tls_audit

from common import Finding, build_parser, normalize_target, print_json, to_report


def run(target: str):
    started = time.time()
    url = normalize_target(target)
    findings: list[Finding] = []

    rep_port = port_scanner.run(url)
    rep_tls = tls_audit.run(url)
    for rep in (rep_port, rep_tls):
        for raw in rep.get("findings", []):
            findings.append(
                Finding(
                    severity=str(raw.get("severity", "info")),
                    title=str(raw.get("title", "Finding")),
                    evidence=str(raw.get("evidence", "")),
                    recommendation=str(raw.get("recommendation", "")),
                    cwe=str(raw.get("cwe", "")),
                )
            )

    host = (urlparse(url).hostname or "").strip().lower()
    return to_report("network_scanner", host or url, findings, started)


if __name__ == "__main__":
    parser = build_parser("Network scanner défensif (ports + TLS)")
    args = parser.parse_args()
    print_json(run(args.target))
