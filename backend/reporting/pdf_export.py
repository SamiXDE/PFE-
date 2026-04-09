"""
Rendu PDF à partir du dict produit par `build_pentest_report_dict`.
Thème cyber (sombre, néon cyan/vert), logo hero-shield, KPI & graphiques.
Asset : `reporting/assets/hero-shield.png` (copie du visuel frontend).
"""

from __future__ import annotations

import html
from datetime import datetime
from io import BytesIO
from pathlib import Path
from typing import Any, Dict, List, Tuple, Union

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Image as RLImage
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

_ASSETS_DIR = Path(__file__).resolve().parent / "assets"
_HERO_SHIELD_PATH = _ASSETS_DIR / "hero-shield.png"

# Palette « hero-shield » : noir profond, cyan néon, vert lime
_C_BG_DEEP = colors.HexColor("#020617")
_C_BG_PANEL = colors.HexColor("#0f172a")
_C_BG_ALT = colors.HexColor("#1e293b")
_C_CYAN = colors.HexColor("#22d3ee")
_C_CYAN_DIM = colors.HexColor("#0891b2")
_C_GREEN = colors.HexColor("#4ade80")
_C_TEXT = colors.HexColor("#e2e8f0")
_C_MUTED = colors.HexColor("#94a3b8")

_SEV_ORDER: List[Tuple[str, str]] = [
    ("critical", "Critique"),
    ("critique", "Critique"),
    ("high", "Élevée"),
    ("haute", "Élevée"),
    ("medium", "Moyenne"),
    ("moyen", "Moyenne"),
    ("moyenne", "Moyenne"),
    ("low", "Faible"),
    ("faible", "Faible"),
    ("info", "Info"),
    ("information", "Info"),
]

_SEV_HEX = {
    "critical": "#b91c1c",
    "critique": "#b91c1c",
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

_SEV_BAR_COLORS = [
    colors.HexColor("#b91c1c"),
    colors.HexColor("#ea580c"),
    colors.HexColor("#ca8a04"),
    colors.HexColor("#2563eb"),
    colors.HexColor("#64748b"),
]


def _norm_sev_key(s: str) -> str:
    return (s or "").strip().lower() or "info"


def _sev_color(sev: str) -> str:
    return _SEV_HEX.get(_norm_sev_key(sev), "#64748b")


def _p(text: Any, style: ParagraphStyle) -> Paragraph:
    raw = "—" if text is None else str(text)
    if not raw.strip():
        raw = "—"
    esc = html.escape(raw, quote=False).replace("\r\n", "\n").replace("\r", "\n")
    esc = esc.replace("\n", "<br/>")
    return Paragraph(esc, style)


def _p_html(fragment: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(fragment, style)


def _format_ts(value: Any) -> str:
    if value is None:
        return "—"
    raw = str(value).strip()
    if not raw or raw == "—":
        return "—"
    try:
        s = raw.replace("Z", "+00:00") if raw.endswith("Z") else raw
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.astimezone(tz=None)
        return dt.strftime("%d/%m/%Y %H:%M")
    except Exception:
        return raw[:48]


def _scan_times_display(scan: Dict[str, Any]) -> Tuple[str, str, str]:
    """Retourne (début, fin, note optionnelle si incohérence)."""
    s_raw = scan.get("started_at")
    e_raw = scan.get("completed_at")
    note = ""
    try:
        s = str(s_raw).replace("Z", "+00:00") if s_raw else ""
        e = str(e_raw).replace("Z", "+00:00") if e_raw else ""
        if s and e:
            ds = datetime.fromisoformat(s)
            de = datetime.fromisoformat(e)
            if de < ds:
                note = " (horodatages source incohérents — affichage tel quel)"
    except Exception:
        pass
    return _format_ts(s_raw), _format_ts(e_raw), note


def _sev_rank_key(sev: str) -> int:
    m = {"critical": 0, "critique": 0, "high": 1, "haute": 1, "medium": 2, "moyen": 2, "moyenne": 2, "low": 3, "faible": 3, "info": 4, "information": 4}
    return m.get(_norm_sev_key(sev), 50)


def _ordered_severity_rows(by_sev: Dict[str, Any]) -> List[Tuple[str, str, int, str]]:
    """(clé_norm, libellé_fr, count, hex) — ordre criticité décroissante."""
    if not by_sev or not isinstance(by_sev, dict):
        return []
    seen: Dict[str, int] = {}
    for k, v in by_sev.items():
        key = _norm_sev_key(str(k))
        try:
            n = int(v)
        except (TypeError, ValueError):
            n = 0
        seen[key] = seen.get(key, 0) + n

    rows: List[Tuple[str, str, int, str]] = []
    for key_norm, fr_label in _SEV_ORDER:
        if key_norm in seen and seen[key_norm] > 0:
            rows.append((key_norm, fr_label, seen[key_norm], _sev_color(key_norm)))
    # Clés non listées dans l'ordre fixe
    for k, cnt in sorted(seen.items(), key=lambda x: (-x[1], x[0])):
        if cnt <= 0:
            continue
        if any(r[0] == k for r in rows):
            continue
        rows.append((k, k[:1].upper() + k[1:], cnt, _sev_color(k)))
    rows.sort(key=lambda r: (_sev_rank_key(r[0]), r[0]))
    return rows


def _hero_shield_flowable(width_cm: float = 2.85) -> Union[RLImage, Spacer]:
    """Image bouclier si présente, sinon espace réservé."""
    if _HERO_SHIELD_PATH.is_file():
        return RLImage(str(_HERO_SHIELD_PATH), width=width_cm * cm, height=width_cm * cm)
    return Spacer(width_cm * cm, width_cm * cm)


def _cyber_section_title(text: str) -> Table:
    """Bandeau titre avec filet cyan (style terminal / HUD)."""
    p = Paragraph(
        f"<font color='#22d3ee'><b>▍</b></font> <font color='#0e7490'><b>{html.escape(text)}</b></font>",
        ParagraphStyle(
            "SecCy",
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=14,
            textColor=_C_CYAN_DIM,
        ),
    )
    t = Table([[p]], colWidths=[17 * cm])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f0fdfa")),
                ("LINELEFT", (0, 0), (0, -1), 4, _C_CYAN),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    return t


def _pdf_page_footer(canvas: Any, doc: Any) -> None:
    canvas.saveState()
    canvas.setStrokeColor(colors.HexColor("#334155"))
    canvas.setLineWidth(0.3)
    canvas.line(doc.leftMargin, 1.0 * cm, A4[0] - doc.rightMargin, 1.0 * cm)
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(doc.leftMargin, 0.65 * cm, "Cyber Pentest Hub — document confidentiel")
    canvas.drawRightString(A4[0] - doc.rightMargin, 0.65 * cm, "Synthèse offensive & findings")
    canvas.restoreState()


def _severity_bar_chart(rows: List[Tuple[str, str, int, str]], total: int) -> Drawing:
    """Histogramme vertical des sévérités (flowable)."""
    w, h = 430, 140
    d = Drawing(w, h)
    if not rows or total <= 0:
        return d

    labels = [r[1][:12] for r in rows]
    values = [float(r[2]) for r in rows]
    chart = VerticalBarChart()
    chart.x = 36
    chart.y = 28
    chart.height = 78
    chart.width = w - 72
    chart.data = [values]
    chart.categoryAxis.categoryNames = labels
    chart.categoryAxis.labels.angle = 0
    chart.categoryAxis.labels.fontSize = 7
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(values) * 1.15 if values else 1
    chart.valueAxis.valueStep = max(1, int(max(values) / 5) or 1) if values else 1
    chart.bars[0].strokeColor = None
    for i in range(len(values)):
        c = _SEV_BAR_COLORS[i % len(_SEV_BAR_COLORS)]
        try:
            chart.bars[(0, i)].fillColor = colors.HexColor(rows[i][3])
        except Exception:
            chart.bars[(0, i)].fillColor = c
    chart.barLabels.nudge = 4
    chart.barLabelFormat = "%d"
    d.add(chart)
    return d


def render_pentest_report_pdf(report: Dict[str, Any]) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        rightMargin=1.5 * cm,
        leftMargin=1.5 * cm,
        topMargin=0.9 * cm,
        bottomMargin=1.45 * cm,
        title="Rapport Pentest",
    )

    styles = getSampleStyleSheet()

    title_white = ParagraphStyle(
        "HdrTitle",
        parent=styles["Normal"],
        fontSize=16,
        leading=21,
        textColor=_C_TEXT,
        spaceAfter=2,
    )
    tagline = ParagraphStyle(
        "HdrTag",
        parent=styles["Normal"],
        fontSize=8,
        leading=11,
        textColor=_C_MUTED,
    )
    body = ParagraphStyle(
        "Body",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#1e293b"),
    )
    small = ParagraphStyle(
        "Small",
        parent=styles["Normal"],
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#64748b"),
    )
    finding_title = ParagraphStyle(
        "FindTitle",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
        fontName="Helvetica-Bold",
        textColor=colors.HexColor("#0f172a"),
    )
    kpi_num = ParagraphStyle(
        "KPINum",
        parent=styles["Normal"],
        fontSize=20,
        leading=24,
        fontName="Helvetica-Bold",
        textColor=_C_GREEN,
    )
    kpi_lbl = ParagraphStyle(
        "KPILbl",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
        textColor=_C_MUTED,
    )

    story: List[Any] = []

    # En-tête : bouclier + titre (thème sombre HUD)
    hdr_row = Table(
        [
            [
                _hero_shield_flowable(2.85),
                Paragraph(
                    "<b><font size='17' color='#f8fafc'>CYBER PENTEST HUB</font></b><br/>"
                    "<font size='9' color='#94a3b8'>Rapport de sécurité offensive</font><br/>"
                    "<font size='8' color='#22d3ee'>// SYNTHÈSE · FINDINGS · POSTURE //</font>",
                    title_white,
                ),
            ]
        ],
        colWidths=[3.2 * cm, 13.6 * cm],
    )
    hdr_row.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _C_BG_DEEP),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("RIGHTPADDING", (0, 0), (-1, -1), 14),
                ("TOPPADDING", (0, 0), (-1, -1), 12),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    story.append(hdr_row)
    neon_strip = Table(
        [[Spacer(1, 0.08 * cm), Spacer(1, 0.08 * cm)]],
        colWidths=[8.5 * cm, 8.5 * cm],
    )
    neon_strip.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), _C_CYAN),
                ("BACKGROUND", (1, 0), (1, 0), _C_GREEN),
            ]
        )
    )
    story.append(neon_strip)
    tag_tbl = Table(
        [
            [
                Paragraph(
                    "<font color='#4ade80' size='9'>●</font> "
                    "<font color='#94a3b8' size='8'>PDF sécurisé · stats · graphiques · aligné identité Pentest Assistant</font>",
                    tagline,
                )
            ]
        ],
        colWidths=[17 * cm],
    )
    tag_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _C_BG_DEEP),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
            ]
        )
    )
    story.append(tag_tbl)
    story.append(Spacer(1, 0.35 * cm))
    gen_at = _format_ts(report.get("generated_at"))
    story.append(_p_html(f"<font color='#64748b'>Généré le </font><b><font color='#0891b2'>{html.escape(gen_at)}</font></b>", small))
    story.append(Spacer(1, 0.4 * cm))

    scan = report.get("scan") or {}
    t_start, t_end, time_note = _scan_times_display(scan)
    meta_rows = [
        ["Scan ID", str(scan.get("scan_id", "—"))],
        ["Cible", str(scan.get("domain") or scan.get("target_url") or "—")],
        ["Statut", str(scan.get("status", "—"))],
        ["Type", str(scan.get("scan_type") or "—")],
        ["Début", t_start],
        ["Fin", t_end + (time_note if time_note else "")],
    ]
    t_meta = Table(meta_rows, colWidths=[4.0 * cm, 13.0 * cm])
    t_meta.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), _C_BG_ALT),
                ("BACKGROUND", (1, 0), (1, -1), _C_BG_PANEL),
                ("TEXTCOLOR", (0, 0), (0, -1), _C_MUTED),
                ("TEXTCOLOR", (1, 0), (1, -1), _C_TEXT),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("LINEABOVE", (0, 0), (-1, 0), 2, _C_CYAN),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#334155")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 9),
                ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(t_meta)
    story.append(Spacer(1, 0.5 * cm))

    summary = report.get("summary") or {}
    total = int(summary.get("total_vulnerabilities", 0) or 0)
    by_sev = summary.get("by_severity") or {}
    sev_rows = _ordered_severity_rows(by_sev if isinstance(by_sev, dict) else {})

    high_crit = sum(r[2] for r in sev_rows if _norm_sev_key(r[0]) in ("critical", "critique", "high", "haute"))
    other = max(0, total - high_crit)

    story.append(_cyber_section_title("Statistiques & synthèse"))
    story.append(Spacer(1, 0.2 * cm))

    # KPIs (cartes sombre néon)
    def _kpi_cell(big: str, sub: str, accent: bool = True) -> Table:
        inner = Table(
            [[Paragraph(big, kpi_num), Paragraph(sub, kpi_lbl)]],
            colWidths=[7.4 * cm],
        )
        inner.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), _C_BG_PANEL),
                    ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#334155")),
                    ("LINELEFT", (0, 0), (0, -1), 3, _C_CYAN if accent else colors.HexColor("#475569")),
                    ("LEFTPADDING", (0, 0), (-1, -1), 12),
                    ("TOPPADDING", (0, 0), (-1, -1), 10),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
                ]
            )
        )
        return inner

    kpi_table = Table(
        [
            [
                _kpi_cell(f"<font color='#4ade80'>{total}</font>", "Findings totaux"),
                _kpi_cell(f"<font color='#22d3ee'>{high_crit}</font>", "Critique + Élevée"),
            ],
            [
                _kpi_cell(f"<font color='#22d3ee'>{len(sev_rows)}</font>", "Niveaux de sévérité actifs"),
                _kpi_cell(f"<font color='#94a3b8'>{other}</font>", "Autres (moy./faible/info)", accent=False),
            ],
        ],
        colWidths=[8.2 * cm, 8.2 * cm],
    )
    kpi_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(kpi_table)
    story.append(Spacer(1, 0.25 * cm))

    # Texte synthèse : mini-HTML ReportLab (pas d'échappement des balises utiles)
    story.append(
        _p_html(
            f"<font color='#475569'>Total des constats : </font>"
            f"<b><font color='#0891b2'>{total}</font></b>"
            f"<font color='#475569'> finding(s) dans ce rapport.</font>",
            body,
        )
    )
    story.append(Spacer(1, 0.35 * cm))

    if sev_rows:
        story.append(_cyber_section_title("Répartition par sévérité"))
        story.append(Spacer(1, 0.15 * cm))
        chart_wrap = Table(
            [[_severity_bar_chart(sev_rows, total)]],
            colWidths=[16.6 * cm],
        )
        chart_wrap.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
                    ("BOX", (0, 0), (-1, -1), 1, _C_CYAN),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 8),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ]
            )
        )
        story.append(chart_wrap)
        story.append(Spacer(1, 0.25 * cm))

        st: List[List[Any]] = [
            [
                Paragraph("<b><font color='#f8fafc'>Sévérité</font></b>", body),
                Paragraph("<b><font color='#f8fafc'>Nombre</font></b>", body),
                Paragraph("<b><font color='#f8fafc'>%</font></b>", body),
            ]
        ]
        for _key, label, cnt, hx in sev_rows:
            pct = (100.0 * cnt / total) if total else 0.0
            st.append(
                [
                    Paragraph(
                        f"<font color='{html.escape(hx)}'><b>{html.escape(label)}</b></font>",
                        body,
                    ),
                    Paragraph(str(cnt), body),
                    Paragraph(f"{pct:.1f}%", body),
                ]
            )
        st_table = Table(st, colWidths=[7.5 * cm, 3.0 * cm, 3.0 * cm])
        st_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _C_BG_PANEL),
                    ("TEXTCOLOR", (0, 0), (-1, 0), _C_TEXT),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#f8fafc"), colors.HexColor("#f1f5f9")]),
                    ("TEXTCOLOR", (0, 1), (-1, -1), colors.HexColor("#0f172a")),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
                    ("LINEABOVE", (0, 0), (-1, 0), 1.5, _C_GREEN),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(st_table)
    else:
        story.append(_p("Aucune répartition par sévérité (données agrégées vides).", small))

    story.append(Spacer(1, 0.45 * cm))

    vulns: List[Dict[str, Any]] = list(report.get("vulnerabilities") or [])
    max_findings = 200
    truncated = len(vulns) > max_findings
    vulns_page = vulns[:max_findings]

    story.append(_cyber_section_title(f"Findings détaillés ({len(vulns)})"))
    story.append(Spacer(1, 0.15 * cm))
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
        story.append(_cyber_section_title("Ports observés"))
        story.append(Spacer(1, 0.15 * cm))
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
                    ("BACKGROUND", (0, 0), (-1, 0), _C_BG_PANEL),
                    ("TEXTCOLOR", (0, 0), (-1, 0), _C_TEXT),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("LINEABOVE", (0, 0), (-1, 0), 1.5, _C_CYAN),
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
        story.append(_cyber_section_title("Technologies détectées"))
        story.append(Spacer(1, 0.15 * cm))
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
                    ("BACKGROUND", (0, 0), (-1, 0), _C_BG_PANEL),
                    ("TEXTCOLOR", (0, 0), (-1, 0), _C_TEXT),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("LINEABOVE", (0, 0), (-1, 0), 1.5, _C_GREEN),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
                    ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7),
                    ("GRID", (0, 0), (-1, -1), 0.15, colors.HexColor("#e2e8f0")),
                ]
            )
        )
        story.append(tt)

    doc.build(story, onFirstPage=_pdf_page_footer, onLaterPages=_pdf_page_footer)
    return buf.getvalue()
