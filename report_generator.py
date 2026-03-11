"""
report_generator.py - Security Report Generation Module
Fixed: emoji stripped (breaks ReportLab on Linux), safe fonts, proper dir creation
"""

import json
import os
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table,
    TableStyle, HRFlowable, KeepTogether
)
from reportlab.lib.enums import TA_CENTER, TA_RIGHT


def _clean(text) -> str:
    """Strip emoji/unicode that breaks ReportLab on Linux."""
    if not text:
        return ""
    return str(text).encode("latin-1", errors="replace").decode("latin-1")


def get_severity_color(severity: str):
    mapping = {
        "critical": colors.HexColor("#DC2626"),
        "high":     colors.HexColor("#EA580C"),
        "medium":   colors.HexColor("#D97706"),
        "low":      colors.HexColor("#2563EB"),
        "info":     colors.HexColor("#6B7280"),
    }
    return mapping.get((severity or "").lower(), colors.grey)


def generate_pdf_report(scan_results: dict, ai_analysis: dict, output_path: str) -> str:
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)

    doc = SimpleDocTemplate(
        output_path, pagesize=A4,
        rightMargin=0.75*inch, leftMargin=0.75*inch,
        topMargin=0.75*inch, bottomMargin=0.75*inch,
        title="AI Vulnerability Scanner Report",
    )

    S = getSampleStyleSheet()

    def style(name, **kw):
        base = kw.pop("parent", S["Normal"])
        return ParagraphStyle(name, parent=base, **kw)

    title_s    = style("T", parent=S["Heading1"], fontSize=22, fontName="Helvetica-Bold",
                       textColor=colors.HexColor("#1E293B"), alignment=TA_CENTER, spaceAfter=4)
    sub_s      = style("S", fontSize=11, fontName="Helvetica",
                       textColor=colors.HexColor("#64748B"), alignment=TA_CENTER, spaceAfter=14)
    h2_s       = style("H2", parent=S["Heading2"], fontSize=13, fontName="Helvetica-Bold",
                       textColor=colors.HexColor("#1E293B"), spaceBefore=14, spaceAfter=5)
    body_s     = style("B", fontSize=10, fontName="Helvetica",
                       textColor=colors.HexColor("#374151"), spaceAfter=5, leading=15)
    label_s    = style("L", fontSize=9, fontName="Helvetica-Bold",
                       textColor=colors.HexColor("#6B7280"), spaceAfter=2)
    footer_s   = style("F", fontSize=8, fontName="Helvetica",
                       textColor=colors.grey, alignment=TA_CENTER)

    analysis  = ai_analysis.get("analysis", {})
    target    = _clean(scan_results.get("target", "Unknown"))
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    story     = []

    # Title
    story.append(Paragraph("AI Vulnerability Scanner", title_s))
    story.append(Paragraph("Security Assessment Report", sub_s))
    story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#3B82F6")))
    story.append(Spacer(1, 10))

    # Meta table
    meta_tbl = Table([
        ["Target:",     target],
        ["Scan Date:",  timestamp],
        ["Risk Level:", _clean(analysis.get("overall_risk_level", "N/A"))],
        ["Risk Score:", f"{analysis.get('overall_risk_score', 'N/A')} / 10"],
    ], colWidths=[1.4*inch, 5.2*inch])
    meta_tbl.setStyle(TableStyle([
        ("FONTNAME",  (0,0),(0,-1), "Helvetica-Bold"),
        ("FONTNAME",  (1,0),(1,-1), "Helvetica"),
        ("FONTSIZE",  (0,0),(-1,-1), 10),
        ("TEXTCOLOR", (0,0),(0,-1), colors.HexColor("#64748B")),
        ("BOTTOMPADDING",(0,0),(-1,-1), 5),
    ]))
    story += [meta_tbl, Spacer(1,10)]

    # Executive Summary
    story.append(Paragraph("Executive Summary", h2_s))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#E2E8F0")))
    story.append(Spacer(1, 4))
    story.append(Paragraph(_clean(analysis.get("executive_summary", "No summary available.")), body_s))

    # Vulnerabilities
    vulns = analysis.get("vulnerabilities", [])
    story.append(Paragraph(f"Vulnerability Findings ({len(vulns)} found)", h2_s))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#E2E8F0")))

    if not vulns:
        story += [Spacer(1,6), Paragraph("No vulnerabilities identified.", body_s)]
    else:
        for vuln in vulns:
            sev = vuln.get("severity", "Info")
            sc  = vuln.get("severity_score", "?")
            hdr = Table([[
                Paragraph(f"<b>{_clean(vuln.get('id',''))}  {_clean(vuln.get('title','Unknown'))}</b>", body_s),
                Paragraph(f"<b>{_clean(sev)}  ({sc}/10)</b>",
                          style("SB", fontSize=10, fontName="Helvetica-Bold",
                                textColor=get_severity_color(sev), alignment=TA_RIGHT)),
            ]], colWidths=[4.3*inch, 2.3*inch])
            hdr.setStyle(TableStyle([
                ("BACKGROUND",    (0,0),(-1,-1), colors.HexColor("#F8FAFC")),
                ("LINEBELOW",     (0,0),(-1,-1), 1.5, get_severity_color(sev)),
                ("TOPPADDING",    (0,0),(-1,-1), 7),
                ("BOTTOMPADDING", (0,0),(-1,-1), 7),
                ("LEFTPADDING",   (0,0),(0,-1),  10),
                ("RIGHTPADDING",  (-1,0),(-1,-1), 10),
            ]))
            block = [Spacer(1,8), hdr]
            for lbl, key in [
                ("Affected Component",    "affected_component"),
                ("Description",           "description"),
                ("How Attackers Exploit", "how_attackers_exploit"),
                ("Real-World Impact",     "real_world_impact"),
                ("Remediation Steps",     "remediation"),
            ]:
                val = _clean(vuln.get(key, ""))
                if val:
                    block.append(Paragraph(f"<b>{lbl}:</b>", label_s))
                    block.append(Paragraph(val, body_s))
            refs = vuln.get("references", [])
            if refs:
                block.append(Paragraph(f"<b>References:</b> {_clean(', '.join(refs))}", body_s))
            story.append(KeepTogether(block))

    # Priority Action Plan
    actions = analysis.get("priority_action_plan", [])
    if actions:
        story.append(Paragraph("Priority Action Plan", h2_s))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#E2E8F0")))
        story.append(Spacer(1,4))
        rows = [["#", "Action", "Reason"]] + [
            [str(a.get("priority","")), _clean(a.get("action","")), _clean(a.get("reason",""))]
            for a in actions
        ]
        at = Table(rows, colWidths=[0.4*inch, 3.1*inch, 3.1*inch])
        at.setStyle(TableStyle([
            ("BACKGROUND",    (0,0),(-1,0),  colors.HexColor("#1E293B")),
            ("TEXTCOLOR",     (0,0),(-1,0),  colors.white),
            ("FONTNAME",      (0,0),(-1,0),  "Helvetica-Bold"),
            ("FONTNAME",      (0,1),(-1,-1), "Helvetica"),
            ("FONTSIZE",      (0,0),(-1,-1), 9),
            ("ROWBACKGROUNDS",(0,1),(-1,-1), [colors.white, colors.HexColor("#F8FAFC")]),
            ("GRID",          (0,0),(-1,-1), 0.5, colors.HexColor("#E2E8F0")),
            ("TOPPADDING",    (0,0),(-1,-1), 5),
            ("BOTTOMPADDING", (0,0),(-1,-1), 5),
            ("LEFTPADDING",   (0,0),(-1,-1), 7),
            ("VALIGN",        (0,0),(-1,-1), "TOP"),
        ]))
        story.append(at)

    # Positives
    positives = analysis.get("positive_findings", [])
    if positives:
        story.append(Paragraph("Positive Security Findings", h2_s))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#E2E8F0")))
        story.append(Spacer(1,4))
        for item in positives:
            story.append(Paragraph(f"[OK]  {_clean(item)}", body_s))

    # Compliance
    compliance = analysis.get("compliance_notes", "")
    if compliance:
        story.append(Paragraph("Compliance Notes", h2_s))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#E2E8F0")))
        story.append(Spacer(1,4))
        story.append(Paragraph(_clean(compliance), body_s))

    # Open ports
    ports = scan_results.get("nmap_results", {}).get("open_ports", [])
    if ports:
        story.append(Paragraph("Open Ports Detected", h2_s))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#E2E8F0")))
        story.append(Spacer(1,4))
        prows = [["Port","Protocol","Service","Product / Version","State"]] + [
            [str(p.get("port","")), _clean(p.get("protocol","")), _clean(p.get("service","")),
             _clean(f"{p.get('product','')} {p.get('version','')}".strip()), _clean(p.get("state",""))]
            for p in ports
        ]
        pt = Table(prows, colWidths=[0.6*inch, 0.8*inch, 1.2*inch, 3.0*inch, 0.8*inch])
        pt.setStyle(TableStyle([
            ("BACKGROUND",    (0,0),(-1,0),  colors.HexColor("#1E293B")),
            ("TEXTCOLOR",     (0,0),(-1,0),  colors.white),
            ("FONTNAME",      (0,0),(-1,0),  "Helvetica-Bold"),
            ("FONTNAME",      (0,1),(-1,-1), "Courier"),
            ("FONTSIZE",      (0,0),(-1,-1), 9),
            ("ROWBACKGROUNDS",(0,1),(-1,-1), [colors.white, colors.HexColor("#FEF2F2")]),
            ("GRID",          (0,0),(-1,-1), 0.5, colors.HexColor("#E2E8F0")),
            ("TOPPADDING",    (0,0),(-1,-1), 5),
            ("BOTTOMPADDING", (0,0),(-1,-1), 5),
            ("LEFTPADDING",   (0,0),(-1,-1), 7),
        ]))
        story.append(pt)

    # Footer
    story += [
        Spacer(1, 20),
        HRFlowable(width="100%", thickness=1, color=colors.HexColor("#E2E8F0")),
        Paragraph(
            f"Generated by AI Vulnerability Scanner | {timestamp} | For authorized security testing only.",
            footer_s
        ),
    ]

    doc.build(story)
    return output_path


def generate_json_report(scan_results: dict, ai_analysis: dict, output_path: str) -> str:
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    report = {
        "report_metadata": {
            "generated_at": datetime.now().isoformat(),
            "target": scan_results.get("target", "Unknown"),
            "tool": "AI Vulnerability Scanner",
        },
        "scan_results": scan_results,
        "ai_analysis": ai_analysis.get("analysis", {}),
    }
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2)
    return output_path