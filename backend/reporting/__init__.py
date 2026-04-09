"""Génération de rapports pentest (JSON structuré + PDF)."""

from .disk_fallback import (
    build_report_from_disk,
    enrich_payload_from_orchestrator_if_empty,
    meta_allows_user,
)
from .payload import build_pentest_report_dict, load_pentest_report_context
from .pdf_export import render_pentest_report_pdf

__all__ = [
    "build_pentest_report_dict",
    "build_report_from_disk",
    "enrich_payload_from_orchestrator_if_empty",
    "load_pentest_report_context",
    "meta_allows_user",
    "render_pentest_report_pdf",
]
