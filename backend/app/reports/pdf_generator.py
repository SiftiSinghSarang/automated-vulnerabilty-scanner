"""Professional PDF, CSV, and JSON report generator using ReportLab (Section 6)."""

import csv
import io
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.core.config import get_settings
from app.models.models import Assessment, SecurityFinding
from app.risk.engine import SEVERITY_ORDER

SEVERITY_COLORS = {
    "Critical": colors.HexColor("#DC2626"),
    "High": colors.HexColor("#EA580C"),
    "Medium": colors.HexColor("#D97706"),
    "Low": colors.HexColor("#2563EB"),
    "Informational": colors.HexColor("#64748B"),
}


def _safe(text: Any) -> str:
    """Escape XML special characters for safe ReportLab Paragraph rendering."""
    return escape(str(text or ""))


def _build_severity_chart(counts: Dict[str, int]) -> Drawing:
    """Create a clean ReportLab bar chart showing findings by severity."""
    drawing = Drawing(460, 170)
    chart = VerticalBarChart()
    chart.x = 45
    chart.y = 30
    chart.height = 115
    chart.width = 380

    labels = ["Critical", "High", "Medium", "Low", "Informational"]
    values = [counts.get(lbl, 0) for lbl in labels]
    chart.data = [values]
    chart.categoryAxis.categoryNames = labels
    chart.categoryAxis.labels.fontSize = 9
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(5, max(values) + 1)
    chart.valueAxis.valueStep = max(1, (max(values) + 1) // 5 or 1)
    chart.bars[0].fillColor = colors.HexColor("#0F172A")

    for idx, lbl in enumerate(labels):
        chart.bars[(0, idx)].fillColor = SEVERITY_COLORS[lbl]

    drawing.add(chart)
    return drawing


def generate_pdf_report(
    findings: List[SecurityFinding],
    assessment: Optional[Assessment] = None,
    title: Optional[str] = None,
) -> Tuple[str, Path, int]:
    """Render a multi-page enterprise PDF assessment report and return (report_uid, path, size)."""
    settings = get_settings()
    report_uid = f"RPT-{uuid.uuid4().hex[:8].upper()}"
    out_path = settings.reports_path / f"{report_uid}.pdf"
    generated_at = datetime.now(timezone.utc)

    report_title = title or (
        f"VulnScope Security Assessment Report — {assessment.target}"
        if assessment
        else "VulnScope Consolidated Security Posture Report"
    )

    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=LETTER,
        rightMargin=0.7 * inch,
        leftMargin=0.7 * inch,
        topMargin=0.75 * inch,
        bottomMargin=0.7 * inch,
        title=report_title,
        author="VulnScope Automated Assessment Platform",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "VulnTitle",
        parent=styles["Title"],
        fontSize=24,
        leading=28,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=12,
    )
    h1_style = ParagraphStyle(
        "VulnH1",
        parent=styles["Heading1"],
        fontSize=15,
        leading=20,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=14,
        spaceAfter=8,
    )
    h2_style = ParagraphStyle(
        "VulnH2",
        parent=styles["Heading2"],
        fontSize=12,
        leading=16,
        textColor=colors.HexColor("#1E293B"),
        spaceBefore=10,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "VulnBody",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=14,
        textColor=colors.HexColor("#334155"),
        spaceAfter=6,
    )
    muted_style = ParagraphStyle(
        "VulnMuted",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#64748B"),
    )

    sorted_findings = sorted(
        findings,
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), -f.internal_risk_score),
    )

    counts = {k: 0 for k in ["Critical", "High", "Medium", "Low", "Informational"]}
    for f in sorted_findings:
        if f.severity in counts:
            counts[f.severity] += 1

    story: List[Any] = []

    # --- Cover Page ---
    story.append(Spacer(1, 0.8 * inch))
    story.append(Paragraph("VULNSCOPE", ParagraphStyle(
        "BrandTag",
        parent=styles["Normal"],
        fontSize=11,
        textColor=colors.HexColor("#0284C7"),
        spaceAfter=6,
    )))
    story.append(Paragraph(_safe(report_title), title_style))
    story.append(
        Paragraph(
            "Automated Vulnerability Assessment, Cloud Configuration Audit &amp; Risk Analysis Report",
            ParagraphStyle(
                "SubTitle",
                parent=styles["Normal"],
                fontSize=12,
                textColor=colors.HexColor("#475569"),
                spaceAfter=24,
            ),
        )
    )

    cover_meta = [
        ["Report Identifier", report_uid],
        ["Generated (UTC)", generated_at.strftime("%Y-%m-%d %H:%M:%S UTC")],
        ["Assessment Scope", assessment.target if assessment else "All Authorized Laboratory Assets"],
        [
            "Modules Executed",
            ", ".join(assessment.assessment_types) if assessment else "Network, Web, TLS, Cloud",
        ],
        [
            "Assessment Duration",
            f"{assessment.duration_ms} ms" if assessment and assessment.duration_ms else "Consolidated",
        ],
        ["Total Findings", str(len(sorted_findings))],
        ["Classification", "Defensive Laboratory Assessment — Confidential"],
    ]
    cover_table = Table(cover_meta, colWidths=[2.1 * inch, 4.7 * inch])
    cover_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(cover_table)
    story.append(Spacer(1, 0.5 * inch))
    story.append(
        Paragraph(
            "<b>Ethical &amp; Scope Notice:</b> All active checks documented in this report were executed "
            "exclusively against explicitly authorized localhost or private laboratory targets under defensive "
            "validation controls. No exploitation or unauthorized scanning was performed.",
            muted_style,
        )
    )
    story.append(PageBreak())

    # --- Executive Summary & Risk Overview ---
    story.append(Paragraph("1. Executive Summary", h1_style))
    story.append(
        Paragraph(
            f"VulnScope evaluated the target environment and identified <b>{len(sorted_findings)}</b> security "
            f"observations across configured assessment modules: <b>{counts['Critical']}</b> Critical, "
            f"<b>{counts['High']}</b> High, <b>{counts['Medium']}</b> Medium, <b>{counts['Low']}</b> Low, and "
            f"<b>{counts['Informational']}</b> Informational.",
            body_style,
        )
    )
    story.append(
        Paragraph(
            "This report clearly separates <i>directly observed technical evidence</i> (such as absent HTTP "
            "response headers, X.509 certificate metadata, reachable TCP sockets, or JSON policy statements) "
            "from <i>inferred security impact</i> and recommended remediation steps.",
            body_style,
        )
    )

    story.append(Paragraph("2. Assessment Scope &amp; Methodology", h1_style))
    story.append(
        Paragraph(
            "Assessments follow a non-destructive, read-only verification methodology: "
            "(A) bounded TCP connect service discovery without exploitation; "
            "(B) HTTP security header and cookie flag inspection with SSRF-protected redirect validation; "
            "(C) X.509 TLS certificate and cipher inspection via standard cryptographic libraries; and "
            "(E) static analysis of synthetic AWS JSON policies against least-privilege benchmarks. "
            "Official CVSS v3.x scores are used where CVE intelligence applies, while internal risk scores "
            "(0.0–10.0) weight configuration findings by severity and observation confidence.",
            body_style,
        )
    )

    story.append(Paragraph("3. Risk Overview &amp; Severity Distribution", h1_style))
    sev_rows = [["Severity", "Count", "Prioritization SLA Guidance"]]
    sla_notes = {
        "Critical": "Immediate remediation required (expose of admin/storage or CVSS >= 9.0)",
        "High": "Remediate promptly in current sprint (transport/TLS/broad IAM risks)",
        "Medium": "Plan remediation in near-term hardening cycle (missing CSP, cookie flags)",
        "Low": "Defense-in-depth improvement (headers, dev self-signed cert in lab)",
        "Informational": "Baseline inventory observation; no direct weakness implied",
    }
    for sev in ["Critical", "High", "Medium", "Low", "Informational"]:
        sev_rows.append([sev, str(counts[sev]), sla_notes[sev]])

    sev_table = Table(sev_rows, colWidths=[1.3 * inch, 0.8 * inch, 4.7 * inch])
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(sev_table)
    story.append(Spacer(1, 0.2 * inch))
    story.append(_build_severity_chart(counts))

    # --- Prioritized Remediation Plan ---
    story.append(Paragraph("4. Prioritized Remediation Plan", h1_style))
    actionable = [f for f in sorted_findings if f.severity in {"Critical", "High", "Medium", "Low"}]
    if not actionable:
        story.append(
            Paragraph("No Critical, High, Medium, or Low remediation items were recorded.", body_style)
        )
    else:
        plan_rows = [["Priority", "Finding ID", "Severity", "Recommended Action"]]
        for idx, item in enumerate(actionable[:15], start=1):
            plan_rows.append(
                [
                    f"P{idx}",
                    item.finding_uid,
                    item.severity,
                    Paragraph(_safe(item.remediation[:180]), muted_style),
                ]
            )
        plan_table = Table(plan_rows, colWidths=[0.65 * inch, 1.25 * inch, 0.9 * inch, 4.0 * inch])
        plan_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(plan_table)

    story.append(PageBreak())

    # --- Detailed Findings ---
    story.append(Paragraph("5. Detailed Security Findings", h1_style))
    for item in sorted_findings:
        story.append(
            Paragraph(
                f"[{_safe(item.severity.upper())}] {_safe(item.finding_uid)} — {_safe(item.title)}",
                h2_style,
            )
        )
        cvss_text = f"CVSS {item.cvss_score}" if item.cvss_score is not None else "N/A (Config/Internal)"
        story.append(
            Paragraph(
                f"<b>Module:</b> {_safe(item.module)} | <b>Category:</b> {_safe(item.category)} | "
                f"<b>Classification:</b> {_safe(item.finding_classification)} | "
                f"<b>Confidence:</b> {_safe(item.confidence)} | <b>Internal Risk Score:</b> {item.internal_risk_score}/10 | "
                f"<b>Official CVSS:</b> {cvss_text}",
                muted_style,
            )
        )
        story.append(Paragraph(f"<b>Description:</b> {_safe(item.description)}", body_style))
        story.append(Paragraph(f"<b>Observed Evidence:</b> {_safe(item.evidence)}", body_style))
        story.append(Paragraph(f"<b>Potential Impact (Inferred Risk):</b> {_safe(item.impact)}", body_style))
        story.append(Paragraph(f"<b>Remediation Recommendation:</b> {_safe(item.remediation)}", body_style))
        if item.references:
            refs_joined = ", ".join(_safe(r) for r in item.references[:4])
            story.append(Paragraph(f"<b>References:</b> {refs_joined}", muted_style))
        story.append(Spacer(1, 0.1 * inch))

    # --- Limitations, Conclusion & References ---
    story.append(Paragraph("6. Assessment Limitations &amp; Conclusion", h1_style))
    story.append(
        Paragraph(
            "Automated configuration and header checks verify observable surface controls and synthetic "
            "cloud policies; they do not replace authenticated code review, business-logic testing, or "
            "live cloud IAM runtime telemetry. Open ports and development self-signed certificates require "
            "architectural context before remediation.",
            body_style,
        )
    )
    story.append(
        Paragraph(
            "<b>References:</b> OWASP Top 10 (2021), OWASP Secure Headers Project, NIST SP 800-123, "
            "NIST NVD API v2.0, RFC 6797 (HSTS), RFC 8996 (Deprecating TLS 1.0/1.1), "
            "AWS Well-Architected Security Pillar, CIS AWS Foundations Benchmark.",
            muted_style,
        )
    )

    doc.build(story)
    file_size = out_path.stat().st_size
    return report_uid, out_path, file_size


def _csv_safe(value: Any) -> str:
    """Neutralize potential CSV formula injection (CWE-1236) in exported cells."""
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


def generate_csv_export(findings: List[SecurityFinding]) -> Tuple[str, Path, int]:
    """Export findings to a RFC-4180 CSV file."""
    settings = get_settings()
    report_uid = f"CSV-{uuid.uuid4().hex[:8].upper()}"
    out_path = settings.reports_path / f"{report_uid}.csv"

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "finding_uid",
            "title",
            "severity",
            "confidence",
            "classification",
            "module",
            "category",
            "cvss_score",
            "internal_risk_score",
            "cve_id",
            "status",
            "evidence",
            "remediation",
            "discovered_at",
        ]
    )
    for f in findings:
        writer.writerow(
            [
                _csv_safe(f.finding_uid),
                _csv_safe(f.title),
                _csv_safe(f.severity),
                _csv_safe(f.confidence),
                _csv_safe(f.finding_classification),
                _csv_safe(f.module),
                _csv_safe(f.category),
                f.cvss_score if f.cvss_score is not None else "",
                f.internal_risk_score,
                _csv_safe(f.cve_id or ""),
                _csv_safe(f.status),
                _csv_safe(f.evidence),
                _csv_safe(f.remediation),
                f.discovered_at.isoformat() if f.discovered_at else "",
            ]
        )

    out_path.write_text(buffer.getvalue(), encoding="utf-8")
    return report_uid, out_path, out_path.stat().st_size


def generate_json_export(
    findings: List[SecurityFinding],
    assessment: Optional[Assessment] = None,
) -> Tuple[str, Path, int]:
    """Export structured assessment and findings payload as formatted JSON."""
    settings = get_settings()
    report_uid = f"JSON-{uuid.uuid4().hex[:8].upper()}"
    out_path = settings.reports_path / f"{report_uid}.json"

    payload = {
        "report_uid": report_uid,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "assessment": {
            "id": assessment.id,
            "target": assessment.target,
            "assessment_types": assessment.assessment_types,
            "status": assessment.status,
            "duration_ms": assessment.duration_ms,
            "summary": assessment.summary,
        }
        if assessment
        else None,
        "findings_count": len(findings),
        "findings": [
            {
                "finding_uid": f.finding_uid,
                "title": f.title,
                "severity": f.severity,
                "confidence": f.confidence,
                "classification": f.finding_classification,
                "module": f.module,
                "category": f.category,
                "cvss_score": f.cvss_score,
                "internal_risk_score": f.internal_risk_score,
                "cve_id": f.cve_id,
                "status": f.status,
                "description": f.description,
                "evidence": f.evidence,
                "impact": f.impact,
                "remediation": f.remediation,
                "references": f.references,
                "discovered_at": f.discovered_at.isoformat() if f.discovered_at else None,
            }
            for f in findings
        ],
    }

    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return report_uid, out_path, out_path.stat().st_size


def generate_edr_incident_pdf(
    incident: Dict[str, Any],
    overview: Dict[str, Any],
) -> bytes:
    """Render a professional ReportLab PDF report for a simulated EDR incident."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=LETTER,
        leftMargin=0.7 * inch,
        rightMargin=0.7 * inch,
        topMargin=0.7 * inch,
        bottomMargin=0.7 * inch,
        title=f"VulnScope EDR Incident Report - {incident.get('incident_id', 'INC')}",
        author="VulnScope Defensive EDR Simulator",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "EdrTitle",
        parent=styles["Title"],
        fontSize=19,
        leading=24,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "EdrH2",
        parent=styles["Heading2"],
        fontSize=12.5,
        leading=16,
        textColor=colors.HexColor("#0369A1"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "EdrBody",
        parent=styles["BodyText"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1E293B"),
    )
    notice_style = ParagraphStyle(
        "EdrNotice",
        parent=styles["BodyText"],
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#7C2D12"),
        backColor=colors.HexColor("#FEF3C7"),
        borderPadding=8,
    )

    inc_id = incident.get("incident_id", "INC-UNKNOWN")
    story: List[Any] = [
        Paragraph("VulnScope v3.0 — Simulated EDR Incident Report", title_style),
        Paragraph(
            f"<b>Incident ID:</b> {_safe(inc_id)} &nbsp;|&nbsp; "
            f"<b>Status:</b> {_safe(incident.get('status'))} &nbsp;|&nbsp; "
            f"<b>Severity:</b> {_safe(incident.get('severity'))}",
            body_style,
        ),
        Spacer(1, 8),
        Paragraph(
            "<b>SIMULATED ENTERPRISE ENVIRONMENT DISCLAIMER:</b> All endpoints, telemetry events, "
            "detection timestamps, isolation states, and incident response timelines in this report "
            "belong exclusively to VulnScope's synthetic educational EDR simulation. No real endpoint "
            "agents, operating system commands, malware samples, or live corporate assets were impacted.",
            notice_style,
        ),
        Paragraph("1. Executive Summary", h2_style),
        Paragraph(
            f"Incident <b>{_safe(inc_id)}</b> ({_safe(incident.get('title'))}) was detected on fictional endpoint "
            f"<b>{_safe(incident.get('hostname'))}</b> ({_safe(incident.get('endpoint_id'))}) assigned to "
            f"<b>{_safe(incident.get('assigned_employee'))}</b> ({_safe(incident.get('department'))}). "
            f"The alert correlation engine grouped <b>{incident.get('raw_event_count', 1)}</b> synthetic event(s) "
            f"(with <b>{incident.get('suppressed_duplicates', 0)}</b> duplicate alerts suppressed) under category "
            f"<b>{_safe(incident.get('category'))}</b>. "
            f"Fleet EDR operational metrics at export time: Mean Time to Detect (MTTD) = "
            f"<b>{_safe(overview.get('mttd_minutes', 0))} min</b>, Mean Time to Respond (MTTR) = "
            f"<b>{_safe(overview.get('mttr_minutes', 0))} min</b>.",
            body_style,
        ),
        Paragraph("2. Incident &amp; Affected Synthetic Endpoint Details", h2_style),
    ]

    meta_rows = [
        ["Field", "Value"],
        ["Incident ID", str(inc_id)],
        ["Affected Fictional Host", f"{incident.get('hostname')} ({incident.get('endpoint_id')})"],
        ["Operating System / Dept", f"{incident.get('operating_system')} — {incident.get('department')}"],
        ["Assigned Employee", str(incident.get("assigned_employee", ""))],
        ["Alert Category & Source", f"{incident.get('category')} ({incident.get('detection_source')})"],
        ["Correlation Rationale", str(incident.get("correlation_reason", ""))],
        ["Investigation Status", str(incident.get("status", ""))],
        ["Assigned Analyst", str(incident.get("assigned_analyst") or "Unassigned")],
        ["Endpoint Isolated (Simulated)", "Yes — Virtual Quarantine" if incident.get("isolated_endpoint") else "No"],
        ["Quarantined Artifacts (Sim)", ", ".join(incident.get("quarantined_files") or []) or "None"],
        ["False Positive Verdict", "Marked False Positive" if incident.get("false_positive") else "No"],
    ]
    meta_table = Table(meta_rows, colWidths=[1.9 * inch, 5.1 * inch])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ]
        )
    )
    story.append(meta_table)

    story.append(Paragraph("3. Chronological Investigation Timeline", h2_style))
    tl_rows = [["Stage", "Timestamp (UTC)", "State", "Details"]]
    for stage in incident.get("timeline", []):
        tl_rows.append(
            [
                Paragraph(_safe(stage.get("label", "")), body_style),
                Paragraph(_safe(stage.get("timestamp") or "Pending"), body_style),
                Paragraph("Completed" if stage.get("completed") else "Pending", body_style),
                Paragraph(_safe(stage.get("detail", "")), body_style),
            ]
        )
    tl_table = Table(tl_rows, colWidths=[1.3 * inch, 1.55 * inch, 0.75 * inch, 3.4 * inch])
    tl_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0369A1")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(tl_table)

    story.append(Paragraph("4. Defensive Response History &amp; Analyst Notes", h2_style))
    hist_items = incident.get("response_history") or []
    if not hist_items:
        story.append(Paragraph("No analyst response actions recorded yet.", body_style))
    else:
        for h_entry in hist_items[-15:]:
            story.append(
                Paragraph(
                    f"• <b>{_safe(h_entry.get('timestamp'))}</b> — [{_safe(h_entry.get('actor', 'SOC'))}] "
                    f"<b>{_safe(h_entry.get('action'))}</b>: {_safe(h_entry.get('detail', ''))}",
                    body_style,
                )
            )

    notes = incident.get("analyst_notes") or []
    if notes:
        story.append(Spacer(1, 6))
        for n in notes:
            story.append(
                Paragraph(
                    f"<i>Note ({_safe(n.get('timestamp'))}, {_safe(n.get('author', 'Analyst'))}):</i> "
                    f"{_safe(n.get('note'))}",
                    body_style,
                )
            )

    story.append(Paragraph("5. Defensive Recommendations &amp; Resolution Status", h2_style))
    for rec in incident.get("recommendations", []):
        story.append(Paragraph(f"• {_safe(rec)}", body_style))
    story.append(Spacer(1, 6))
    story.append(
        Paragraph(
            f"<b>Current Resolution Status:</b> {_safe(incident.get('status'))}"
            + (f" (Resolved at {_safe(incident.get('resolved_at'))})" if incident.get("resolved_at") else " (Investigation Open)"),
            body_style,
        )
    )

    doc.build(story)
    return buf.getvalue()

