"""
reporter.py – ReportLab PDF report generator for WebGuard scan results.
"""
from __future__ import annotations

import logging
import os
from datetime import datetime
from typing import Any
from xml.sax.saxutils import escape as _xml_escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    HRFlowable,
)

from config import REPORTS_DIR

logger = logging.getLogger(__name__)


def _esc_xml(value: Any) -> str:
    """Escape XML special characters (&, <, >) for ReportLab Paragraph."""
    if value is None:
        return ""
    return _xml_escape(str(value))


_SEVERITY_COLORS = {
    "High":   colors.HexColor("#e74c3c"),
    "Medium": colors.HexColor("#f39c12"),
    "Low":    colors.HexColor("#27ae60"),
}


def generate_pdf(scan: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    """
    Generate a PDF report for *scan* and its *findings*.

    Returns the absolute path to the written PDF file.
    """
    try:
        os.makedirs(REPORTS_DIR, exist_ok=True)
        filename = f"webguard_scan_{scan['id']}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
        filepath = os.path.join(REPORTS_DIR, filename)

        doc = SimpleDocTemplate(
            filepath,
            pagesize=A4,
            rightMargin=2 * cm,
            leftMargin=2 * cm,
            topMargin=2 * cm,
            bottomMargin=2 * cm,
            title=f"WebGuard Scan Report #{scan['id']}",
            author="WebGuard",
        )

        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "WGTitle",
            parent=styles["Title"],
            fontSize=22,
            textColor=colors.HexColor("#2c3e50"),
            spaceAfter=6,
        )
        h2_style = ParagraphStyle(
            "WGH2",
            parent=styles["Heading2"],
            fontSize=14,
            textColor=colors.HexColor("#2980b9"),
            spaceBefore=12,
            spaceAfter=4,
        )
        normal = styles["Normal"]
        small = ParagraphStyle("WGSmall", parent=normal, fontSize=8, leading=10)

        story = []

        # --- Header ----------------------------------------------------------------
        story.append(Paragraph("🛡 WebGuard Security Report", title_style))
        story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#2c3e50")))
        story.append(Spacer(1, 0.3 * cm))

        meta = [
            ["Scan ID",      str(scan["id"])],
            ["Target URL",   scan["target_url"]],
            ["Status",       scan["status"]],
            ["Start Time",   scan.get("start_time") or "—"],
            ["End Time",     scan.get("end_time")   or "—"],
            ["Total Findings", str(len(findings))],
        ]
        meta_table = Table(meta, colWidths=[4 * cm, 12 * cm])
        meta_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#ecf0f1")),
            ("FONTNAME",   (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTSIZE",   (0, 0), (-1, -1), 9),
            ("GRID",       (0, 0), (-1, -1), 0.5, colors.HexColor("#bdc3c7")),
            ("VALIGN",     (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING",(0, 0), (-1, -1), 6),
        ]))
        story.append(meta_table)
        story.append(Spacer(1, 0.5 * cm))

        # --- Severity summary -------------------------------------------------------
        story.append(Paragraph("Severity Summary", h2_style))
        counts = {"High": 0, "Medium": 0, "Low": 0}
        for f in findings:
            counts[f.get("severity", "Low")] = counts.get(f.get("severity", "Low"), 0) + 1

        sev_data = [["Severity", "Count"]] + [[k, str(v)] for k, v in counts.items()]
        sev_table = Table(sev_data, colWidths=[4 * cm, 4 * cm])
        sev_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
            ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
            ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE",   (0, 0), (-1, -1), 9),
            ("GRID",       (0, 0), (-1, -1), 0.5, colors.HexColor("#bdc3c7")),
            ("ALIGN",      (1, 0), (1, -1), "CENTER"),
        ]))
        story.append(sev_table)
        story.append(Spacer(1, 0.5 * cm))

        # --- Findings detail -------------------------------------------------------
        story.append(Paragraph("Detailed Findings", h2_style))

        if not findings:
            story.append(Paragraph("No confirmed findings for this scan.", normal))
        else:
            col_headers = [
                "ID", "Type", "Endpoint", "Parameter",
                "Payload", "Severity", "Confidence", "Evidence",
            ]
            col_widths = [1*cm, 2.2*cm, 4*cm, 2.2*cm, 3*cm, 1.6*cm, 1.8*cm, 3.2*cm]
            rows = [col_headers]

            for f in findings:
                sev   = f.get("severity", "Low")
                row = [
                    str(f.get("id", "")),
                    f.get("vulnerability_type", ""),
                    Paragraph(_esc_xml(f.get("endpoint", "")), small),
                    f.get("parameter", ""),
                    Paragraph(_esc_xml(f.get("payload", "")), small),
                    sev,
                    f.get("confidence", ""),
                    Paragraph(_esc_xml((f.get("evidence") or "")[:200]), small),
                ]
                rows.append(row)

            tbl = Table(rows, colWidths=col_widths, repeatRows=1)
            tbl_style = TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
                ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
                ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE",   (0, 0), (-1, -1), 7),
                ("GRID",       (0, 0), (-1, -1), 0.4, colors.HexColor("#bdc3c7")),
                ("VALIGN",     (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING",(0, 0), (-1, -1), 4),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8f9fa")]),
            ])
            # Colour-code severity column (index 5)
            for i, f in enumerate(findings, start=1):
                sev = f.get("severity", "Low")
                clr = _SEVERITY_COLORS.get(sev, colors.HexColor("#27ae60"))
                tbl_style.add("TEXTCOLOR", (5, i), (5, i), clr)
                tbl_style.add("FONTNAME",  (5, i), (5, i), "Helvetica-Bold")

            tbl.setStyle(tbl_style)
            story.append(tbl)
            story.append(Spacer(1, 0.5 * cm))

            # --- Remediation section -----------------------------------------------
            story.append(Paragraph("Remediation Advice", h2_style))
            for f in findings:
                adv = f.get("remediation_advice") or ""
                if not adv:
                    continue
                story.append(
                    Paragraph(
                        f"<b>[{_esc_xml(f.get('id', ''))}] {_esc_xml(f.get('vulnerability_type', ''))} @ {_esc_xml(f.get('endpoint', ''))}</b>",
                        normal,
                    )
                )
                for line in adv.split("\n"):
                    if line.strip():
                        story.append(Paragraph(_esc_xml(line.strip()), small))
                story.append(Spacer(1, 0.2 * cm))

        # --- Footer ----------------------------------------------------------------
        story.append(Spacer(1, 1 * cm))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#bdc3c7")))
        story.append(
            Paragraph(
                f"Generated by WebGuard · {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC · For authorised testing only.",
                ParagraphStyle("footer", parent=small, textColor=colors.grey, alignment=1),
            )
        )

        doc.build(story)
        return filepath
    except Exception:
        logger.exception(
            "PDF generation failed for scan_id=%s (findings_count=%d)",
            scan.get("id"),
            len(findings),
        )
        raise
