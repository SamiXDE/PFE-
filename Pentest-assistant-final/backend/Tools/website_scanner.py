#!/usr/bin/env python3
from __future__ import annotations

import time

import headers_audit
import passive_crawl_audit
import reflection_audit

from common import Finding, build_parser, normalize_target, print_json, to_report


def _dedupe_findings(items: list[Finding]) -> list[Finding]:
    seen = set()
    out: list[Finding] = []
    for f in items:
        key = (f.severity, f.title, f.evidence[:180])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def run(target: str):
    started = time.time()
    url = normalize_target(target)
    findings: list[Finding] = []

    sub_reports = [headers_audit.run(url), passive_crawl_audit.run(url), reflection_audit.run(url)]
    for rep in sub_reports:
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

    findings = _dedupe_findings(findings)
    return to_report("website_scanner", url, findings, started)


if __name__ == "__main__":
    parser = build_parser("Website scanner défensif (agrégé)")
    args = parser.parse_args()
    print_json(run(args.target))
