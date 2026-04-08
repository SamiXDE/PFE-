#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import time
from typing import Any, Dict, List

import headers_audit
import passive_crawl_audit
import reflection_audit
import tls_audit


TOOLS = {
    "headers_audit": headers_audit.run,
    "tls_audit": tls_audit.run,
    "passive_crawl_audit": passive_crawl_audit.run,
    "reflection_audit": reflection_audit.run,
}


def run_all(target: str, selected: List[str]) -> Dict[str, Any]:
    started = time.time()
    results: List[Dict[str, Any]] = []
    for name in selected:
        fn = TOOLS[name]
        try:
            results.append(fn(target))
        except Exception as exc:
            results.append(
                {
                    "tool": name,
                    "target": target,
                    "status": "failed",
                    "error": str(exc),
                    "findings_count": 0,
                    "findings": [],
                }
            )
    total_findings = sum(int(r.get("findings_count", 0)) for r in results)
    return {
        "runner": "Tools/run_all.py",
        "target": target,
        "started_at_epoch": started,
        "finished_at_epoch": time.time(),
        "duration_seconds": round(time.time() - started, 3),
        "tools_executed": selected,
        "total_findings": total_findings,
        "results": results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Lance tous les scripts défensifs de détection")
    parser.add_argument("--target", required=True, help="URL cible (ex: https://example.com)")
    parser.add_argument(
        "--tools",
        default="all",
        help="Liste séparée par virgule (ex: headers_audit,tls_audit) ou all",
    )
    args = parser.parse_args()

    if args.tools == "all":
        selected = list(TOOLS.keys())
    else:
        selected = [x.strip() for x in args.tools.split(",") if x.strip()]
        invalid = [x for x in selected if x not in TOOLS]
        if invalid:
            raise SystemExit(f"Tools invalides: {', '.join(invalid)}")

    print(json.dumps(run_all(args.target, selected), ensure_ascii=False, indent=2))
