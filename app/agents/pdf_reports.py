from collections import defaultdict
from datetime import datetime, timezone
import html
import io
import re

from app.agents.risk_assessment import build_risk_assessment
from app.agents.security_graph import SEVERITY_RANK, _extract_cves, _extract_cwes, _extract_owasp

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import LETTER, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False


# -------------------- Industry-Wide Compliance Mapping --------------------

OWASP_CATEGORIES = {
    "A01:2021": ("Broken Access Control", ["CWE-22", "CWE-200", "CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863"]),
    "A02:2021": ("Cryptographic Failures", ["CWE-259", "CWE-326", "CWE-327", "CWE-328", "CWE-330", "CWE-522", "CWE-798"]),
    "A03:2021": ("Injection", ["CWE-20", "CWE-74", "CWE-77", "CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-95"]),
    "A04:2021": ("Insecure Design", ["CWE-209", "CWE-256", "CWE-501", "CWE-522", "CWE-602", "CWE-840"]),
    "A05:2021": ("Security Misconfiguration", ["CWE-16", "CWE-611", "CWE-693", "CWE-732", "CWE-942", "CWE-1021"]),
    "A06:2021": ("Vulnerable & Outdated Components", ["CWE-1104", "CWE-1395"]),
    "A07:2021": ("Identification & Authentication Failures", ["CWE-287", "CWE-290", "CWE-306", "CWE-384", "CWE-613", "CWE-798"]),
    "A08:2021": ("Software & Data Integrity Failures", ["CWE-345", "CWE-494", "CWE-502", "CWE-829"]),
    "A09:2021": ("Security Logging & Monitoring Failures", ["CWE-117", "CWE-223", "CWE-532", "CWE-778"]),
    "A10:2021": ("Server-Side Request Forgery (SSRF)", ["CWE-918"]),
}

INDUSTRY_FRAMEWORKS = [
    {
        "id": "OWASP_TOP_10",
        "name": "OWASP Top 10:2021 & OWASP ASVS v4.0",
        "authority": "OWASP Foundation",
        "domains": {"SAST", "DAST", "SCA", "IAC", "CONTAINER"},
        "controls": [
            ("OWASP A01-A03", "Access Control, Cryptography & Injection Prevention", {"SAST", "DAST"}),
            ("OWASP A05", "Security Misconfiguration & Hardening Headers", {"DAST", "IAC"}),
            ("OWASP A06", "Vulnerable & Outdated Third-Party Components", {"SCA", "CONTAINER"}),
            ("OWASP A07", "Authentication & Secrets Management", {"SAST", "SCA", "DAST"}),
        ],
    },
    {
        "id": "ISO_27001",
        "name": "ISO/IEC 27001:2022 (Annex A)",
        "authority": "ISO / IEC",
        "domains": {"SAST", "SCA", "IAC", "CONTAINER", "DAST"},
        "controls": [
            ("Annex A.8.8", "Management of Technical Vulnerabilities", {"SCA", "CONTAINER", "DAST"}),
            ("Annex A.8.9", "Configuration Management (IaC & Runtime)", {"IAC", "DAST"}),
            ("Annex A.8.24", "Use of Cryptography & Secret Protection", {"SAST", "SCA", "DAST"}),
            ("Annex A.8.25 / A.8.28", "Secure Development Lifecycle & Secure Coding", {"SAST"}),
            ("Annex A.5.21", "Managing Information Security in ICT Supply Chain", {"SCA", "CONTAINER"}),
        ],
    },
    {
        "id": "NIST_CSF_800_53",
        "name": "NIST CSF 2.0 & NIST SP 800-53 Rev. 5",
        "authority": "NIST",
        "domains": {"SAST", "SCA", "IAC", "CONTAINER", "DAST"},
        "controls": [
            ("ID.RA-01 / RA-5", "Vulnerability Identification & Scanning", {"SAST", "SCA", "CONTAINER", "DAST"}),
            ("PR.PS-01 / CM-6", "Configuration Management & Hardening", {"IAC", "CONTAINER", "DAST"}),
            ("PR.DS-01 / SC-12", "Data-at-Rest, Secrets & Cryptographic Protection", {"SAST", "SCA"}),
            ("PR.AA-01 / IA-5", "Identity, Authentication & Credential Hygiene", {"SAST", "SCA", "DAST"}),
            ("SA-11 / SI-10", "Developer Security Testing & Input Validation", {"SAST", "DAST"}),
        ],
    },
    {
        "id": "PCI_DSS_4",
        "name": "PCI-DSS v4.0",
        "authority": "PCI Security Standards Council",
        "domains": {"SAST", "SCA", "IAC", "CONTAINER", "DAST"},
        "controls": [
            ("Req 6.2 & 6.3", "Bespoke Software Security & Known Vulnerability Patching", {"SAST", "SCA", "CONTAINER"}),
            ("Req 6.4", "Public-Facing Web Application Protection (WAF / DAST)", {"DAST"}),
            ("Req 3.5 & 4.2", "Protect Stored Account Data & Strong Cryptography", {"SAST", "SCA", "DAST"}),
            ("Req 2.2 & 8.6", "System Hardening & Application/System Secret Hygiene", {"IAC", "SCA"}),
        ],
    },
    {
        "id": "SOC2_TYPE_II",
        "name": "SOC 2 Type II (AICPA Trust Services Criteria)",
        "authority": "AICPA",
        "domains": {"SAST", "SCA", "IAC", "CONTAINER", "DAST"},
        "controls": [
            ("CC6.1 / CC6.6", "Logical Access Controls & Boundary Protection", {"SAST", "DAST", "IAC"}),
            ("CC7.1 / CC7.2", "System Operations Vulnerability & Threat Detection", {"SCA", "CONTAINER", "DAST"}),
            ("CC8.1", "Change Management & Secure SDLC Verification", {"SAST", "IAC"}),
        ],
    },
    {
        "id": "HIPAA",
        "name": "HIPAA Security Rule (45 CFR § 164.312)",
        "authority": "HHS / OCR",
        "domains": {"SAST", "SCA", "DAST", "IAC"},
        "controls": [
            ("§ 164.312(a)(1)", "Access Control & Credential Protection", {"SAST", "SCA", "DAST"}),
            ("§ 164.312(c)(1)", "Integrity Controls (Injection & Tampering Prevention)", {"SAST", "DAST"}),
            ("§ 164.312(e)(1)", "Transmission Security & Transport Hardening", {"DAST", "IAC"}),
        ],
    },
    {
        "id": "GDPR_ART32",
        "name": "GDPR Article 32 (Security of Processing)",
        "authority": "European Union",
        "domains": {"SAST", "SCA", "DAST", "IAC", "CONTAINER"},
        "controls": [
            ("Art. 32(1)(a)", "Encryption & Secret Protection of Personal Data", {"SAST", "SCA", "DAST"}),
            ("Art. 32(1)(b)", "Ongoing Confidentiality, Integrity & Resilience", {"IAC", "CONTAINER", "DAST"}),
            ("Art. 32(1)(d)", "Regular Testing & Evaluation of Security Effectiveness", {"SAST", "SCA", "DAST"}),
        ],
    },
    {
        "id": "CIS_V8",
        "name": "CIS Controls v8 & CIS Docker/K8s Benchmarks",
        "authority": "Center for Internet Security",
        "domains": {"IAC", "CONTAINER", "SCA", "SAST"},
        "controls": [
            ("CIS Control 4", "Secure Configuration of Enterprise & Cloud Assets", {"IAC", "CONTAINER"}),
            ("CIS Control 7", "Continuous Vulnerability Management & Patching", {"SCA", "CONTAINER"}),
            ("CIS Control 16", "Application Software Security & Code Analysis", {"SAST", "SCA"}),
        ],
    },
]


def _classify_owasp_for_finding(f: dict) -> list[str]:
    cats = list(_extract_owasp(f.get("standards") or []))
    cwes = set(_extract_cwes(f.get("standards") or []))
    for cat_id, (_, cat_cwes) in OWASP_CATEGORIES.items():
        if cwes & set(cat_cwes) and cat_id not in cats:
            cats.append(cat_id)
    dom = str(f.get("domain") or "").upper()
    if not cats:
        if dom in ("SCA", "CONTAINER"):
            cats.append("A06:2021")
        elif dom == "IAC":
            cats.append("A05:2021")
        elif dom == "SAST":
            cats.append("A03:2021")
        elif dom == "DAST":
            cats.append("A05:2021")
    return cats


def build_industry_compliance_report(report: dict, dossier: dict | None = None) -> dict:
    """
    Evaluates scan findings against global industry compliance frameworks:
    OWASP Top 10:2021 / ASVS, ISO/IEC 27001:2022, NIST CSF 2.0 / SP 800-53,
    PCI-DSS v4.0, SOC 2 Type II, HIPAA, GDPR Art. 32, and CIS Controls v8.
    """
    findings = report.get("findings") or []
    summary = report.get("summary") or {}
    if dossier is None:
        dossier = build_risk_assessment(report)

    by_domain: dict[str, list[dict]] = defaultdict(list)
    owasp_hits: dict[str, list[dict]] = defaultdict(list)
    all_cwes = set()
    all_cves = set()

    for idx, f in enumerate(findings, 1):
        fid = f.get("id") or f"FND-{idx:04d}"
        f_copy = {**f, "id": fid}
        dom = str(f.get("domain") or "UNKNOWN").upper()
        by_domain[dom].append(f_copy)
        for oc in _classify_owasp_for_finding(f_copy):
            owasp_hits[oc].append(f_copy)
        all_cwes.update(_extract_cwes(f.get("standards") or []))
        all_cves.update(_extract_cves(f))

    frameworks_out = []
    compliant_count = 0
    for fw in INDUSTRY_FRAMEWORKS:
        control_results = []
        fw_failed_findings = []
        seen_fids = set()

        for ctrl_id, ctrl_desc, ctrl_domains in fw["controls"]:
            matched = []
            for dom in ctrl_domains:
                for f in by_domain.get(dom, []):
                    if f["id"] not in seen_fids:
                        fw_failed_findings.append(f)
                        seen_fids.add(f["id"])
                    matched.append(f)

            crit_high = sum(1 for f in matched if str(f.get("severity")).upper() in ("CRITICAL", "HIGH"))
            if crit_high > 0:
                c_status = "NON_COMPLIANT"
            elif matched:
                c_status = "NEEDS_REMEDIATION"
            else:
                c_status = "COMPLIANT"

            control_results.append({
                "control_id": ctrl_id,
                "control_title": ctrl_desc,
                "status": c_status,
                "findings_count": len(matched),
                "critical_high_count": crit_high,
                "sample_finding_ids": [f["id"] for f in matched[:8]],
            })

        total_ctrls = len(control_results)
        passed_ctrls = sum(1 for c in control_results if c["status"] == "COMPLIANT")
        non_comp_ctrls = sum(1 for c in control_results if c["status"] == "NON_COMPLIANT")
        readiness_pct = round((passed_ctrls / total_ctrls) * 100) if total_ctrls else 100

        if non_comp_ctrls > 0:
            fw_status = "NON_COMPLIANT"
        elif passed_ctrls < total_ctrls:
            fw_status = "NEEDS_REMEDIATION"
        else:
            fw_status = "COMPLIANT"
            compliant_count += 1

        frameworks_out.append({
            "id": fw["id"],
            "framework": fw["name"],
            "authority": fw["authority"],
            "status": fw_status,
            "readiness_percent": readiness_pct,
            "controls_passed": passed_ctrls,
            "controls_total": total_ctrls,
            "impacted_findings_count": len(fw_failed_findings),
            "controls": control_results,
        })

    owasp_matrix = []
    for cat_id, (cat_name, _) in OWASP_CATEGORIES.items():
        hits = owasp_hits.get(cat_id, [])
        ch = sum(1 for f in hits if str(f.get("severity")).upper() in ("CRITICAL", "HIGH"))
        owasp_matrix.append({
            "category": cat_id,
            "name": cat_name,
            "findings_count": len(hits),
            "critical_high": ch,
            "status": "FAIL" if ch > 0 else ("WARN" if hits else "PASS"),
            "finding_ids": [f["id"] for f in hits[:6]],
        })

    avg_readiness = round(sum(f["readiness_percent"] for f in frameworks_out) / len(frameworks_out)) if frameworks_out else 100

    return {
        "scan_id": report.get("scan_id"),
        "app_tag": report.get("app_tag"),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan_timestamp": report.get("timestamp"),
        "targets": report.get("targets") or {},
        "scanners_executed": report.get("scanners_executed") or [],
        "overall_readiness_percent": avg_readiness,
        "frameworks_compliant": compliant_count,
        "frameworks_total": len(frameworks_out),
        "total_findings": len(findings),
        "unique_cves": sorted(all_cves),
        "unique_cwes": sorted(all_cwes),
        "risk_summary": dossier.get("summary") or {},
        "frameworks": frameworks_out,
        "owasp_top_10_matrix": owasp_matrix,
        "remediation_plan": report.get("remediation_plan") or [],
    }


# -------------------- Minimal Pure-Python PDF Fallback --------------------

def _minimal_pdf_fallback(title: str, lines: list[str]) -> bytes:
    """Valid pure-Python PDF generator fallback if reportlab is absent in minimal test envs."""
    clean_lines = [title, "=" * min(72, len(title)), ""] + [str(ln)[:110] for ln in lines[:120]]
    esc_pdf = lambda s: s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream_ops = ["BT", "/F1 10 Tf", "40 750 Td", "13 TL"]
    for idx, ln in enumerate(clean_lines):
        if idx == 0:
            stream_ops.append(f"({esc_pdf(ln)}) Tj")
        else:
            stream_ops.append(f"T* ({esc_pdf(ln)}) Tj")
    stream_ops.append("ET")
    stream_data = "\n".join(stream_ops).encode("latin-1", errors="replace")

    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        f"4 0 obj << /Length {len(stream_data)} >> stream\n".encode("ascii") + stream_data + b"\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


# -------------------- ReportLab Styled PDF Helpers --------------------

def _rl_styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("SMTitle", parent=base["Heading1"], fontSize=18, leading=22, textColor=colors.HexColor("#0f172a"), spaceAfter=4),
        "subtitle": ParagraphStyle("SMSub", parent=base["Normal"], fontSize=9.5, leading=13, textColor=colors.HexColor("#475569"), spaceAfter=10),
        "h2": ParagraphStyle("SMH2", parent=base["Heading2"], fontSize=12.5, leading=16, textColor=colors.HexColor("#0369a1"), spaceBefore=10, spaceAfter=6),
        "h3": ParagraphStyle("SMH3", parent=base["Heading3"], fontSize=10.5, leading=14, textColor=colors.HexColor("#1e293b"), spaceBefore=8, spaceAfter=4),
        "body": ParagraphStyle("SMBody", parent=base["Normal"], fontSize=8.8, leading=12.5, textColor=colors.HexColor("#1e293b")),
        "small": ParagraphStyle("SMSmall", parent=base["Normal"], fontSize=7.8, leading=10.5, textColor=colors.HexColor("#334155")),
        "code": ParagraphStyle("SMCode", parent=base["Code"], fontSize=7.5, leading=10, textColor=colors.HexColor("#0f172a"), backColor=colors.HexColor("#f1f5f9")),
        "th": ParagraphStyle("SMTh", parent=base["Normal"], fontSize=8, leading=10, textColor=colors.white, fontName="Helvetica-Bold"),
    }


def _p(text, style):
    return Paragraph(html.escape(str(text or "")).replace("\n", "<br/>"), style)


def _sev_hex(sev: str) -> str:
    return {
        "CRITICAL": "#dc2626",
        "HIGH": "#ea580c",
        "MEDIUM": "#ca8a04",
        "LOW": "#2563eb",
        "INFO": "#64748b",
        "PASS": "#059669",
        "COMPLIANT": "#059669",
        "NON_COMPLIANT": "#dc2626",
        "NEEDS_REMEDIATION": "#d97706",
        "FAIL": "#dc2626",
        "WARN": "#d97706",
        "MINIMAL": "#059669",
    }.get(str(sev or "").upper(), "#475569")


def _styled_table(rows, col_widths, header_bg="#0f172a"):
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    t.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(header_bg)),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ])
    )
    return t


def _draw_footer(canvas, doc, doc_label: str):
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(0.55 * inch, 0.35 * inch, f"Edama Security Enterprise Platform — {doc_label}")
    canvas.drawRightString(doc.pagesize[0] - 0.55 * inch, 0.35 * inch, f"Page {doc.page}")
    canvas.restoreState()


def _build_rl_pdf(story_builder, doc_label: str, use_landscape: bool = False) -> bytes:
    buf = io.BytesIO()
    pagesize = landscape(LETTER) if use_landscape else LETTER
    doc = SimpleDocTemplate(
        buf,
        pagesize=pagesize,
        leftMargin=0.55 * inch,
        rightMargin=0.55 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
        title=doc_label,
    )
    story = story_builder(doc.width)
    doc.build(
        story,
        onFirstPage=lambda c, d: _draw_footer(c, d, doc_label),
        onLaterPages=lambda c, d: _draw_footer(c, d, doc_label),
    )
    return buf.getvalue()


# -------------------- 1. Detailed Vulnerability Report PDF --------------------

def generate_vulnerability_pdf(report: dict, vulns: list[dict] | None = None) -> bytes:
    app_tag = report.get("app_tag", "application")
    scan_id = report.get("scan_id", "unknown")
    summary = report.get("summary") or {}
    targets = report.get("targets") or {}
    findings = list(report.get("findings") or [])
    branch = (targets.get("git") or {}).get("branch") or "N/A"

    triage_map = {v.get("finding_id"): v for v in (vulns or []) if v.get("finding_id")}

    if not HAS_REPORTLAB:
        lines = [
            f"App: {app_tag} | Scan ID: {scan_id} | Branch: {branch}",
            f"Total Findings: {summary.get('total', len(findings))} | Threat Score: {summary.get('threat_score', 0)}/100",
        ]
        for f in findings[:60]:
            lines.append(f"[{f.get('severity')}] {f.get('id', '')} ({f.get('domain')}) {f.get('rule_id')} - {f.get('title')} @ {f.get('location')}")
        return _minimal_pdf_fallback(f"Vulnerability Report: {app_tag}", lines)

    st = _rl_styles()

    def build(width):
        story = [
            _p(f"Detailed Vulnerability Security Report: {app_tag}", st["title"]),
            _p(
                f"Scan ID: {scan_id} | Branch: {branch} | Completed (UTC): {report.get('timestamp', 'N/A')} | "
                f"Threat Score: {summary.get('threat_score', 0)}/100 ({summary.get('threat_level', 'MINIMAL')}) | "
                f"Risk Rating: {summary.get('risk_rating', 'PASS')} ({summary.get('risk_score', 0)}/100)",
                st["subtitle"],
            ),
            HRFlowable(width="100%", thickness=1, color=colors.HexColor("#0ea5e9")),
            Spacer(1, 8),
        ]

        # Targets & Severity Summary
        story.append(_p("1. Executive Severity & Target Summary", st["h2"]))
        target_lines = []
        if targets.get("git"):
            target_lines.append(f"Git: {targets['git'].get('url')} (branch: {targets['git'].get('branch', 'main')})")
        if targets.get("docker"):
            target_lines.append(f"Container: {targets['docker'].get('image')}")
        if targets.get("web_url"):
            target_lines.append(f"Web URL (DAST): {targets['web_url']}")
        if target_lines:
            story.append(_p("Targets: " + " | ".join(target_lines), st["body"]))
            story.append(Spacer(1, 6))

        sev_rows = [
            [_p(h, st["th"]) for h in ("Critical", "High", "Medium", "Low", "Info", "Total", "Unique CVEs", "Unique CWEs")],
            [
                _p(str(summary.get("critical", 0)), st["body"]),
                _p(str(summary.get("high", 0)), st["body"]),
                _p(str(summary.get("medium", 0)), st["body"]),
                _p(str(summary.get("low", 0)), st["body"]),
                _p(str(summary.get("info", 0)), st["body"]),
                _p(str(summary.get("total", len(findings))), st["body"]),
                _p(str(summary.get("unique_cves_count", 0)), st["body"]),
                _p(str(summary.get("unique_cwes_count", 0)), st["body"]),
            ],
        ]
        story.append(_styled_table(sev_rows, [width / 8.0] * 8))
        story.append(Spacer(1, 8))

        # Scanner Telemetry
        s_details = report.get("scanner_details") or []
        if s_details:
            story.append(_p("2. Scanner Execution & Health Telemetry", st["h2"]))
            t_rows = [[_p(h, st["th"]) for h in ("Domain", "Tool", "Status", "Exit", "Findings", "Duration (s)", "Notes")]]
            for sd in s_details:
                errs = "; ".join(sd.get("errors") or [])[:120] or "OK"
                t_rows.append([
                    _p(sd.get("domain"), st["small"]),
                    _p(sd.get("tool"), st["small"]),
                    _p(sd.get("status"), st["small"]),
                    _p(str(sd.get("exit_code")), st["small"]),
                    _p(str(sd.get("findings_count", 0)), st["small"]),
                    _p(str(sd.get("duration_seconds", "N/A")), st["small"]),
                    _p(errs, st["small"]),
                ])
            story.append(_styled_table(t_rows, [width * 0.11, width * 0.14, width * 0.18, width * 0.07, width * 0.09, width * 0.11, width * 0.30]))
            story.append(Spacer(1, 8))

        # Package Upgrade Targets
        pkg_targets = summary.get("package_upgrade_targets") or []
        if pkg_targets:
            story.append(_p("3. Vulnerable Package Upgrade Targets (SCA & Container)", st["h2"]))
            p_rows = [[_p(h, st["th"]) for h in ("Package", "Installed", "Fixed Version(s)", "Severity", "CVEs")]]
            for p in pkg_targets:
                p_rows.append([
                    _p(p.get("package"), st["small"]),
                    _p(", ".join(p.get("installed_versions") or []), st["small"]),
                    _p(", ".join(p.get("fixed_versions") or []) or "No upstream fix", st["small"]),
                    _p(p.get("highest_severity"), st["small"]),
                    _p(", ".join(p.get("cves") or []), st["small"]),
                ])
            story.append(_styled_table(p_rows, [width * 0.18, width * 0.15, width * 0.18, width * 0.12, width * 0.37]))
            story.append(Spacer(1, 8))

        # Detailed Findings Index + Specs
        story.append(_p(f"4. Detailed Vulnerability Findings ({len(findings)} Total)", st["h2"]))
        if not findings:
            story.append(_p("No security vulnerabilities or misconfigurations were detected during this scan.", st["body"]))
        else:
            idx_rows = [[_p(h, st["th"]) for h in ("ID", "Severity", "Domain", "Triage", "Rule / CVE", "Title", "Location")]]
            for idx, f in enumerate(findings, 1):
                fid = f.get("id") or f"FND-{idx:04d}"
                triage_st = (triage_map.get(fid) or {}).get("status", "OPEN")
                idx_rows.append([
                    _p(fid, st["small"]),
                    _p(f.get("severity"), st["small"]),
                    _p(f.get("domain"), st["small"]),
                    _p(triage_st, st["small"]),
                    _p(f.get("rule_id"), st["small"]),
                    _p(str(f.get("title", ""))[:95], st["small"]),
                    _p(str(f.get("location", ""))[:70], st["small"]),
                ])
            story.append(_styled_table(idx_rows, [width * 0.09, width * 0.09, width * 0.09, width * 0.10, width * 0.16, width * 0.25, width * 0.22]))
            story.append(Spacer(1, 10))

            story.append(_p("5. Full Technical Finding Specifications", st["h2"]))
            for idx, f in enumerate(findings[:150], 1):
                fid = f.get("id") or f"FND-{idx:04d}"
                triage_info = triage_map.get(fid) or {}
                triage_st = triage_info.get("status", "OPEN")
                cvss = f.get("cvss") or {}
                cvss_str = f" | CVSS {cvss.get('score')} ({cvss.get('source', '')})" if cvss.get("score") is not None else ""
                stds = ", ".join(f.get("standards") or [])
                story.append(_p(f"{fid} — [{f.get('severity')}] {f.get('title')}", st["h3"]))
                story.append(_p(
                    f"Domain: {f.get('domain')} | Scanner: {f.get('scanner')} | Rule: {f.get('rule_id')} | "
                    f"Status: {triage_st}{cvss_str}<br/>Location: {f.get('location')}"
                    + (f"<br/>Standards: {stds}" if stds else ""),
                    st["small"],
                ))
                story.append(_p(f"Description: {str(f.get('description', ''))[:900]}", st["body"]))
                story.append(_p(f"Remediation: {str(f.get('remediation', 'N/A'))[:700]}", st["body"]))
                snippet = (f.get("code_location") or {}).get("snippet")
                if snippet:
                    story.append(_p(str(snippet)[:500], st["code"]))
                dast_insts = (f.get("dast_details") or {}).get("instances") or []
                if dast_insts:
                    uris = "; ".join(f"{i.get('method', 'GET')} {i.get('uri', '')}" for i in dast_insts[:6])
                    story.append(_p(f"Affected URLs: {uris}", st["small"]))
                story.append(Spacer(1, 5))

        if report.get("ai_compliance_analysis"):
            story.append(_p("6. AI Compliance & Remediation Analysis", st["h2"]))
            story.append(_p(str(report["ai_compliance_analysis"])[:3500], st["body"]))

        return story

    return _build_rl_pdf(build, f"Vulnerability Report ({app_tag} / {scan_id})")


# -------------------- 2. Industry-Wide Compliance Report PDF --------------------

def generate_compliance_pdf(report: dict, dossier: dict | None = None) -> bytes:
    comp = build_industry_compliance_report(report, dossier=dossier)
    app_tag = comp.get("app_tag", "application")
    scan_id = comp.get("scan_id", "unknown")
    branch = ((comp.get("targets") or {}).get("git") or {}).get("branch") or "N/A"

    if not HAS_REPORTLAB:
        lines = [
            f"App: {app_tag} | Scan ID: {scan_id} | Overall Readiness: {comp['overall_readiness_percent']}%",
        ]
        for fw in comp["frameworks"]:
            lines.append(f"{fw['framework']}: {fw['status']} ({fw['readiness_percent']}%) - {fw['controls_passed']}/{fw['controls_total']} controls")
        return _minimal_pdf_fallback(f"Compliance Report: {app_tag}", lines)

    st = _rl_styles()

    def build(width):
        story = [
            _p(f"Industry-Wide Security Compliance Report: {app_tag}", st["title"]),
            _p(
                f"Scan ID: {scan_id} | Branch: {branch} | Generated (UTC): {comp['generated_at']} | "
                f"Overall Readiness: {comp['overall_readiness_percent']}% ({comp['frameworks_compliant']}/{comp['frameworks_total']} Frameworks Compliant)",
                st["subtitle"],
            ),
            HRFlowable(width="100%", thickness=1, color=colors.HexColor("#818cf8")),
            Spacer(1, 8),
            _p("1. Executive Compliance Readiness Scorecard", st["h2"]),
        ]

        fw_rows = [[_p(h, st["th"]) for h in ("Framework / Standard", "Authority", "Status", "Readiness", "Controls Passed", "Impacted Findings")]]
        for fw in comp["frameworks"]:
            fw_rows.append([
                _p(fw["framework"], st["small"]),
                _p(fw["authority"], st["small"]),
                _p(fw["status"], st["small"]),
                _p(f"{fw['readiness_percent']}%", st["small"]),
                _p(f"{fw['controls_passed']} / {fw['controls_total']}", st["small"]),
                _p(str(fw["impacted_findings_count"]), st["small"]),
            ])
        story.append(_styled_table(fw_rows, [width * 0.31, width * 0.16, width * 0.16, width * 0.11, width * 0.13, width * 0.13]))
        story.append(Spacer(1, 10))

        story.append(_p("2. OWASP Top 10:2021 Compliance Breakdown", st["h2"]))
        ow_rows = [[_p(h, st["th"]) for h in ("Category", "Control Domain", "Status", "Total Hits", "Crit/High", "Finding IDs")]]
        for row in comp["owasp_top_10_matrix"]:
            ow_rows.append([
                _p(row["category"], st["small"]),
                _p(row["name"], st["small"]),
                _p(row["status"], st["small"]),
                _p(str(row["findings_count"]), st["small"]),
                _p(str(row["critical_high"]), st["small"]),
                _p(", ".join(row["finding_ids"]) or "None", st["small"]),
            ])
        story.append(_styled_table(ow_rows, [width * 0.12, width * 0.30, width * 0.10, width * 0.10, width * 0.10, width * 0.28]))
        story.append(Spacer(1, 10))

        story.append(_p("3. Detailed Industry Control Audit Matrix", st["h2"]))
        for fw in comp["frameworks"]:
            story.append(_p(f"{fw['framework']} — {fw['status']} ({fw['readiness_percent']}%)", st["h3"]))
            c_rows = [[_p(h, st["th"]) for h in ("Control ID", "Requirement Description", "Audit Status", "Hits", "Crit/High", "Impacted Findings")]]
            for c in fw["controls"]:
                c_rows.append([
                    _p(c["control_id"], st["small"]),
                    _p(c["control_title"], st["small"]),
                    _p(c["status"], st["small"]),
                    _p(str(c["findings_count"]), st["small"]),
                    _p(str(c["critical_high_count"]), st["small"]),
                    _p(", ".join(c["sample_finding_ids"]) or "Compliant (0)", st["small"]),
                ])
            story.append(_styled_table(c_rows, [width * 0.15, width * 0.35, width * 0.15, width * 0.08, width * 0.09, width * 0.18]))
            story.append(Spacer(1, 8))

        if comp.get("remediation_plan"):
            story.append(_p("4. Compliance Remediation Roadmap", st["h2"]))
            for idx, item in enumerate(comp["remediation_plan"], 1):
                story.append(_p(f"{idx}. [{item.get('priority')}] {item.get('category')}: {item.get('action')}", st["body"]))

        return story

    return _build_rl_pdf(build, f"Industry Compliance Report ({app_tag} / {scan_id})")


# -------------------- 3. Global-Standards Risk Report PDF --------------------

def generate_risk_pdf(dossier: dict) -> bytes:
    app_tag = dossier.get("app_tag", "application")
    scan_id = dossier.get("scan_id", "unknown")
    s = dossier.get("summary") or {}
    rev = dossier.get("review") or {}
    page_risks = dossier.get("page_risks") or []

    if not HAS_REPORTLAB:
        lines = [
            f"App: {app_tag} | Scan ID: {scan_id}",
            f"Inherent: {s.get('inherent_risk_score', 0)}/100 | Residual: {s.get('residual_risk_score', 0)}/100 | Review: {rev.get('review_status')}",
        ]
        for pr in page_risks[:50]:
            lines.append(f"{pr['risk_id']} {pr['display_name']} [{pr['residual_risk_level']}] {pr['likelihood']}x{pr['impact']} Residual={pr['residual_risk_score']}")
        return _minimal_pdf_fallback(f"Risk Governance Dossier: {app_tag}", lines)

    st = _rl_styles()

    def build(width):
        story = [
            _p(f"Enterprise Risk Assessment & Governance Report: {app_tag}", st["title"]),
            _p(
                f"Scan ID: {scan_id} | Methodology: {dossier.get('methodology', 'NIST SP 800-30 / ISO 27001 / ISO 31000')} | "
                f"Review Status: {rev.get('review_status', 'PENDING_REVIEW')}",
                st["subtitle"],
            ),
            HRFlowable(width="100%", thickness=1, color=colors.HexColor("#ef4444")),
            Spacer(1, 8),
        ]

        # Executive Risk Summary
        story.append(_p("1. Executive Risk Posture & Sign-Off Control", st["h2"]))
        kpi_rows = [
            [_p(h, st["th"]) for h in ("Inherent Risk", "Residual Risk", "Threat Score", "Surfaces Assessed", "Open / Mitigated", "SLA & Decision")],
            [
                _p(f"{s.get('inherent_risk_score', 0)}/100 ({s.get('inherent_risk_level', 'MINIMAL')})", st["body"]),
                _p(f"{s.get('residual_risk_score', 0)}/100 ({s.get('residual_risk_level', 'MINIMAL')})", st["body"]),
                _p(f"{s.get('threat_score', 0)}/100 ({s.get('threat_level', 'MINIMAL')})", st["body"]),
                _p(f"{s.get('pages_assessed', 0)} ({s.get('pages_at_critical_high', 0)} Crit/High)", st["body"]),
                _p(f"{s.get('open_findings', 0)} open / {s.get('mitigated_findings', 0)} fixed", st["body"]),
                _p(f"{rev.get('treatment_decision', s.get('recommended_treatment'))} (Due {rev.get('target_sla_date', 'N/A')})", st["small"]),
            ],
        ]
        story.append(_styled_table(kpi_rows, [width / 6.0] * 6))
        story.append(Spacer(1, 8))

        # 5x5 NIST Risk Matrix Table
        story.append(_p("2. NIST SP 800-30 5x5 Likelihood x Impact Matrix", st["h2"]))
        matrix_cells = dossier.get("matrix_5x5") or {}
        m_rows = [[_p("Likelihood \\ Impact", st["th"])] + [_p(f"Impact {i}", st["th"]) for i in range(1, 6)]]
        for l in range(5, 0, -1):
            row = [_p(f"L{l}", st["small"])]
            for i in range(1, 6):
                ids = matrix_cells.get(f"{l}x{i}") or []
                row.append(_p(f"{len(ids)} ({l * i}/25)" + (f"\n{', '.join(ids[:3])}" if ids else ""), st["small"]))
            m_rows.append(row)
        story.append(_styled_table(m_rows, [width * 0.16] + [width * 0.168] * 5))
        story.append(Spacer(1, 8))

        # Global Standards Matrix
        stds = dossier.get("standards_compliance") or []
        if stds:
            story.append(_p("3. Global Standards Alignment", st["h2"]))
            s_rows = [[_p(h, st["th"]) for h in ("Framework", "Posture", "Impacted Controls")]]
            for item in stds:
                s_rows.append([
                    _p(item.get("framework"), st["small"]),
                    _p(item.get("status"), st["small"]),
                    _p(", ".join((item.get("controls_impacted") or [])[:8]), st["small"]),
                ])
            story.append(_styled_table(s_rows, [width * 0.30, width * 0.12, width * 0.58]))
            story.append(Spacer(1, 8))

        # Per-Page Risk Register
        story.append(_p(f"4. Per-Page / Per-Asset Risk Register ({len(page_risks)} Surfaces)", st["h2"]))
        if not page_risks:
            story.append(_p("No affected surfaces discovered.", st["body"]))
        else:
            pr_rows = [[_p(h, st["th"]) for h in ("ID", "Page / Asset", "Domain", "Threats (STRIDE/MITRE)", "Standards", "5x5", "Residual", "Treatment & SLA")]]
            for pr in page_risks:
                th = pr.get("threats") or {}
                gs = pr.get("global_standards") or {}
                std_txt = ", ".join((gs.get("iso_27001_2022") or [])[:1] + (gs.get("nist_sp_800_30_csf") or [])[:1] + (gs.get("owasp_top_10") or [])[:1])
                pr_rows.append([
                    _p(pr["risk_id"], st["small"]),
                    _p(f"{pr['display_name']} ({pr['surface_type']})", st["small"]),
                    _p(pr["domain"], st["small"]),
                    _p(", ".join(th.get("stride") or []) + " | " + ", ".join((th.get("mitre_attack") or [])[:2]), st["small"]),
                    _p(std_txt, st["small"]),
                    _p(f"{pr['likelihood']}x{pr['impact']} ({pr['matrix_score']})", st["small"]),
                    _p(f"{pr['inherent_risk_score']}->{pr['residual_risk_score']} ({pr['residual_risk_level']})", st["small"]),
                    _p(f"{pr['treatment']} ({pr['target_sla_date']})", st["small"]),
                ])
            story.append(_styled_table(pr_rows, [width * 0.07, width * 0.18, width * 0.08, width * 0.18, width * 0.18, width * 0.08, width * 0.11, width * 0.12]))
            story.append(Spacer(1, 10))

            story.append(_p("5. Detailed Per-Page Risk Statements & Mitigation Actions", st["h2"]))
            for pr in page_risks[:80]:
                story.append(_p(f"{pr['risk_id']} — {pr['display_name']} [{pr['residual_risk_level']}]", st["h3"]))
                story.append(_p(pr.get("risk_statement", ""), st["body"]))
                for act in (pr.get("remediation_actions") or [])[:4]:
                    story.append(_p(f"• {act}", st["small"]))
                story.append(Spacer(1, 4))

        # Sign-Off Table
        story.append(_p("6. Risk Team Governance Sign-Off Record", st["h2"]))
        rev_rows = [
            [_p("Field", st["th"]), _p("Value", st["th"])],
            [_p("Review Status", st["small"]), _p(rev.get("review_status", "PENDING_REVIEW"), st["small"])],
            [_p("Reviewer", st["small"]), _p(rev.get("reviewer") or "Pending Risk Team Review", st["small"])],
            [_p("Reviewed At (UTC)", st["small"]), _p(rev.get("reviewed_at") or "N/A", st["small"])],
            [_p("Business Owner", st["small"]), _p(rev.get("business_owner") or "Unassigned", st["small"])],
            [_p("Treatment Decision", st["small"]), _p(rev.get("treatment_decision") or s.get("recommended_treatment"), st["small"])],
            [_p("Target SLA Date", st["small"]), _p(rev.get("target_sla_date") or "N/A", st["small"])],
            [_p("Reviewer Notes", st["small"]), _p(rev.get("reviewer_notes") or "No review notes recorded.", st["small"])],
        ]
        story.append(_styled_table(rev_rows, [width * 0.25, width * 0.75]))
        return story

    return _build_rl_pdf(build, f"Risk Governance Report ({app_tag} / {scan_id})", use_landscape=True)


# -------------------- 4. Zero-Day Threat Intel Export PDF --------------------

def generate_threat_intel_pdf(
    title: str,
    subtitle: str,
    entries: list[dict],
    app_matches: list[dict] | None = None,
) -> bytes:
    if not HAS_REPORTLAB:
        lines = [subtitle] + [
            f"[{e.get('severity')}] {e.get('intel_id')} KEV={e.get('is_kev')} ZD={e.get('is_zero_day')} Apps={','.join(e.get('impacted_apps') or [])} - {e.get('title')}"
            for e in entries[:80]
        ]
        return _minimal_pdf_fallback(title, lines)

    st = _rl_styles()

    def build(width):
        story = [
            _p(title, st["title"]),
            _p(subtitle, st["subtitle"]),
            HRFlowable(width="100%", thickness=1, color=colors.HexColor("#7c3aed")),
            Spacer(1, 8),
        ]

        if app_matches:
            story.append(_p(f"Matched Application Exposures ({len(app_matches)})", st["h2"]))
            m_rows = [[_p(h, st["th"]) for h in ("Advisory / CVE", "Severity", "Flags", "Impacted Apps", "Match Confidence", "Required Action")]]
            for m in app_matches[:100]:
                flags = []
                if m.get("is_kev"):
                    flags.append("CISA-KEV")
                if m.get("is_zero_day"):
                    flags.append("ZERO-DAY")
                m_rows.append([
                    _p(f"{m.get('intel_id')}\n{str(m.get('title', ''))[:80]}", st["small"]),
                    _p(m.get("severity", "HIGH"), st["small"]),
                    _p(", ".join(flags) or "Emerging", st["small"]),
                    _p(", ".join(m.get("impacted_apps") or []), st["small"]),
                    _p(m.get("match_confidence", "MEDIUM"), st["small"]),
                    _p(str(m.get("required_action") or "")[:140], st["small"]),
                ])
            story.append(_styled_table(m_rows, [width * 0.24, width * 0.10, width * 0.12, width * 0.16, width * 0.12, width * 0.26]))
            story.append(Spacer(1, 10))

        story.append(_p(f"Threat Intelligence Advisories ({len(entries)})", st["h2"]))
        if not entries:
            story.append(_p("No advisories included in this export.", st["body"]))
        else:
            e_rows = [[_p(h, st["th"]) for h in ("CVE / ID", "Sources", "Flags", "Severity / CVSS / EPSS", "Vendor / Product", "Published", "Scan Impact")]]
            for e in entries[:250]:
                flags = []
                if e.get("is_kev"):
                    flags.append("KEV")
                if e.get("is_zero_day"):
                    flags.append("0-DAY")
                epss = f"{round(e['epss_score'] * 100, 1)}%" if e.get("epss_score") is not None else "N/A"
                e_rows.append([
                    _p(f"{e.get('intel_id')}\n{str(e.get('title', ''))[:75]}", st["small"]),
                    _p(", ".join(e.get("sources") or [e.get("source") or ""]), st["small"]),
                    _p(", ".join(flags) or "CVE", st["small"]),
                    _p(f"{e.get('severity')} | CVSS {e.get('cvss_score') or 'N/A'} | EPSS {epss}", st["small"]),
                    _p(f"{e.get('vendor') or ''} / {e.get('product') or ', '.join((e.get('affected_packages') or [])[:2])}", st["small"]),
                    _p(str(e.get("published_at") or "")[:10], st["small"]),
                    _p(", ".join(e.get("impacted_apps") or []) or "Not Detected", st["small"]),
                ])
            story.append(_styled_table(e_rows, [width * 0.22, width * 0.11, width * 0.08, width * 0.16, width * 0.16, width * 0.10, width * 0.17]))
        return story

    return _build_rl_pdf(build, title, use_landscape=True)
