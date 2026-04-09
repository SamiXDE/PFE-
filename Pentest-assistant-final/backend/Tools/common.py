#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, List
from urllib.parse import urlparse

import requests
import urllib3
from requests import Response

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


@dataclass
class Finding:
    severity: str
    title: str
    evidence: str
    recommendation: str
    cwe: str = ""


def normalize_target(target: str) -> str:
    t = (target or "").strip()
    if not t:
        raise ValueError("target requis")
    if "://" not in t:
        t = "https://" + t
    parsed = urlparse(t)
    if not parsed.netloc:
        raise ValueError("URL cible invalide")
    return t


def make_session(timeout: int = 12) -> requests.Session:
    s = requests.Session()
    s.headers.update(
        {
            "User-Agent": "PentestAssistant-DefensiveTools/1.0",
            "Accept": "*/*",
        }
    )
    s.request_timeout = timeout  # type: ignore[attr-defined]
    return s


def safe_get(
    session: requests.Session,
    url: str,
    *,
    timeout: int,
    allow_redirects: bool = True,
) -> tuple[Response, bool]:
    """
    Essaie d'abord avec verification TLS.
    Si la verification echoue localement (CA), retente en verify=False.
    Retourne (response, insecure_tls_fallback).
    """
    try:
        return session.get(url, timeout=timeout, allow_redirects=allow_redirects), False
    except requests.exceptions.SSLError:
        return session.get(url, timeout=timeout, allow_redirects=allow_redirects, verify=False), True


def to_report(tool: str, target: str, findings: List[Finding], started_at: float) -> Dict[str, Any]:
    return {
        "tool": tool,
        "target": target,
        "status": "completed",
        "started_at_epoch": started_at,
        "finished_at_epoch": time.time(),
        "duration_seconds": round(time.time() - started_at, 3),
        "findings_count": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def print_json(data: Dict[str, Any]) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def build_parser(description: str) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=description)
    p.add_argument("--target", required=True, help="URL ou domaine (ex: https://example.com)")
    return p
