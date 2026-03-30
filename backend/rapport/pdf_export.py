"""
Rendu PDF à partir du dict produit par `build_pentest_report_dict`.
Style sobre type rapport sécurité (en-tête sombre, sévérités colorées).
"""

from __future__ import annotations

import html
from io import BytesIO
from typing import Any, Dict, List, Tuple

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

_SEV_HEX = {
    "critical": "#dc2626",
    "critique": "#dc2626",
    "high": "#ea580c",
    "haute": "#ea580c",
    "medium": "#ca8a04",
    "moyen": "#ca8a04",
    "moyenne": "#ca8a04",
    "low": "#2563eb",
    "faible": "#2563eb",
    "info": "#64748b",
    "information": "#64748b",
}


def _sev_color(sev: str) -> str:
    key = (sev or "").strip().lower()
    return _SEV_HEX.get(key, "#64748b")


def _p(text: Any, style: ParagraphStyle) -> Paragraph:
    raw = "—" if text is None else str(text)
    if not raw.strip():
        raw = "—"
    esc = html.escape(raw, quote=False).replace("\r\n", "\n").replace("\r", "\n")
    esc = esc.replace("\n", "<br/>")
    return Paragraph(esc, style)


def _p_html(fragment: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(fragment, style)


def _sev_rank_key(sev: str) -> int:
    m = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return m.get(str(sev).strip().lower(), 50)


def _format_severity_summary(by_sev: Dict[str, Any]) -> List[Tuple[str, str]]:
    if not by_sev or not isinstance(by_sev, dict):
        return []
    items = sorted(by_sev.items(), key=lambda kv: (_sev_rank_key(str(kv[0])), str(kv[0]).lower()))
    return [(str(k), str(v)) for k, v in items]


def render_pentest_report_pdf(report: Dict[str, Any]) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        rightMargin=1.6 * cm,
        leftMargin=1.6 * cm,
        topMargin=1.2 * cm,
        bottomMargin=1.4 * cm,
        title="Rapport Pentest",
    )

    styles = getSampleStyleSheet()

    title_white = ParagraphStyle(
        "HdrTitle",
        parent=styles["Normal"],
        fontSize=16,
        leading=20,
        textColor=colors.white,
        spaceAfter=2,
    )
    h2 = ParagraphStyle(
        "H2",
        parent=styles["Heading2"],
        fontSize=11,
        spaceBefore=10,
        spaceAfter=6,
        textColor=colors.HexColor("#0f172a"),
        fontName="Helvetica-Bold",
    )
    body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=8.5, leading=11)
    small = ParagraphStyle(
        "Small",
        parent=styles["Normal"],
        fontSize=7.5,
        leading=10,
        textColor=colors.HexColor("#475569"),
    )
    finding_title = ParagraphStyle(
        "FindTitle",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
        fontName="Helvetica-Bold",
        textColor=colors.HexColor("#0f172a"),
    )

    story: List[Any] = []

    hdr_inner = Table(
        [
            [
                _p_html(
                    "<b><font color='white' size='14'>Cyber Pentest Hub</font></b><br/>"
                    "<font color='#94a3b8' size='9'>Rapport de scan — Confidentiel</font>",
                    title_white,
                )
            ]
        ],
        colWidths=[16.8 * cm],
    )
    hdr_inner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("RIGHTPADDING", (0, 0), (-1, -1), 14),
                ("TOPPADDING", (0, 0), (-1, -1), 12),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(hdr_inner)
    story.append(Spacer(1, 0.35 * cm))
    story.append(_p(f"Document généré le {report.get('generated_at', '—')}", small))
    story.append(Spacer(1, 0.45 * cm))

    scan = report.get("scan") or {}
    meta_rows = [
        ["Scan ID", str(scan.get("scan_id", "—"))],
        ["Cible", str(scan.get("domain") or scan.get("target_url") or "—")],
        ["Statut", str(scan.get("status", "—"))],
        ["Type", str(scan.get("scan_type") or "—")],
        ["Début (rapport)", str(scan.get("started_at") or "—")],
        ["Fin (rapport)", str(scan.get("completed_at") or "—")],
    ]
    t_meta = Table(meta_rows, colWidths=[4.2 * cm, 12.6 * cm])
    t_meta.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f8fafc")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("LINEABOVE", (0, 0), (-1, 0), 1.5, colors.HexColor("#16a34a")),
                ("GRID", (0, 0), (-1, -1), 0.2, colors.HexColor("#e2e8f0")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(t_meta)
    story.append(Spacer(1, 0.45 * cm))

    summary = report.get("summary") or {}
    total = int(summary.get("total_vulnerabilities", 0) or 0)
    by_sev = summary.get("by_severity") or {}
    story.append(_p("Synthèse des constats", h2))
    story.append(
        _p(
            f"<b>{total}</b> finding(s) au total dans ce rapport.",
            body,
        )
    )
    sev_rows = _format_severity_summary(by_sev if isinstance(by_sev, dict) else {})
    if sev_rows:
        st: List[List[Any]] = [
            [
                Paragraph("<b>Sévérité</b>", body),
                Paragraph("<b>Nombre</b>", body),
            ]
        ]
        for label, cnt in sev_rows:
            hx = _sev_color(label)
            st.append(
                [
                    Paragraph(
                        f"<font color='{html.escape(hx)}'><b>{html.escape(label)}</b></font>",
                        body,
                    ),
                    Paragraph(html.escape(str(cnt)), body),
                ]
            )
        st_table = Table(st, colWidths=[8 * cm, 3 * cm])
        st_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#ecfdf5")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#065f46")),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.2, colors.HexColor("#d1fae5")),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(Spacer(1, 0.2 * cm))
        story.append(st_table)
    else:
        story.append(_p("Aucune répartition par sévérité (données agrégées vides).", small))

    story.append(Spacer(1, 0.35 * cm))

    vulns: List[Dict[str, Any]] = list(report.get("vulnerabilities") or [])
    max_findings = 200
    truncated = len(vulns) > max_findings
    vulns_page = vulns[:max_findings]

    story.append(_p(f"Findings détaillés ({len(vulns)})", h2))
    if truncated:
        story.append(
            _p(
                f"(Affichage des {max_findings} premiers — export JSON complet recommandé pour la suite.)",
                small,
            )
        )

    for i, v in enumerate(vulns_page, start=1):
        sev = str(v.get("severity") or "info")
        hx = _sev_color(sev)
        name = html.escape(str(v.get("name") or "Sans titre"))
        title_html = (
            f"<font color='#64748b'>{i}.</font> {name} &nbsp; "
            f"<font color='{html.escape(hx)}'><b>[{html.escape(sev)}]</b></font>"
        )
        story.append(_p_html(title_html, finding_title))
        if v.get("description"):
            story.append(_p(v.get("description"), body))
        if v.get("remediation"):
            story.append(
                _p_html(
                    f"<font color='#15803d'><b>Remédiation</b></font> — "
                    f"{html.escape(str(v.get('remediation')))}",
                    small,
                )
            )
        story.append(Spacer(1, 0.12 * cm))

    if len(vulns_page) == 0:
        story.append(_p("Aucun finding dans les données exportées.", small))

    ports = report.get("ports") or []
    if ports:
        story.append(PageBreak())
        story.append(_p("Ports observés", h2))
        pr = [["Port", "Proto", "État", "Service", "Risque"]]
        for p in ports[:80]:
            pr.append(
                [
                    str(p.get("port", "")),
                    str(p.get("protocol") or "—"),
                    str(p.get("state") or "—"),
                    str(p.get("service") or "—")[:40],
                    str(p.get("risk") or "—"),
                ]
            )
        if len(ports) > 80:
            pr.append(["…", "", "", f"+{len(ports) - 80} autres", ""])
        pt = Table(pr, repeatRows=1, colWidths=[1.5 * cm, 2 * cm, 2 * cm, 5.8 * cm, 2.5 * cm])
        pt.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
                    ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7),
                    ("GRID", (0, 0), (-1, -1), 0.15, colors.HexColor("#e2e8f0")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(pt)

    techs = report.get("technologies") or []
    if techs:
        story.append(Spacer(1, 0.4 * cm))
        story.append(_p("Technologies détectées", h2))
        tr = [["Technologie", "Version", "Catégorie", "Risque"]]
        for t in techs[:60]:
            tr.append(
                [
                    str(t.get("name") or "—")[:34],
                    str(t.get("version") or "—")[:14],
                    str(t.get("category") or "—")[:18],
                    str(t.get("risk") or "—"),
                ]
            )
        if len(techs) > 60:
            tr.append(["…", "", f"+{len(techs) - 60}", ""])
        tt = Table(tr, repeatRows=1, colWidths=[5 * cm, 2.2 * cm, 3.5 * cm, 2.5 * cm])
        tt.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
                    ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7),
                    ("GRID", (0, 0), (-1, -1), 0.15, colors.HexColor("#e2e8f0")),
                ]
            )
        )
        story.append(tt)

    doc.build(story)
    return buf.getvalue()
