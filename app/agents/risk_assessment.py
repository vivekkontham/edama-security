from collections import defaultdict
import csv
from datetime import datetime, timedelta, timezone
import html
import io
import re
from urllib.parse import urlparse

from app.agents.security_graph import SEVERITY_RANK, _extract_cwes, _extract_cves, _extract_owasp, _normalize_path

LIKELIHOOD_LABELS = {
    1: "Rare",
    2: "Unlikely",
    3: "Possible",
    4: "Likely",
    5: "Almost Certain",
}

IMPACT_LABELS = {
    1: "Negligible",
    2: "Minor",
    3: "Moderate",
    4: "Major",
    5: "Catastrophic",
}

SLA_BY_LEVEL = {
    "CRITICAL": {"sla": "24-72 Hours (Emergency)", "days": 3, "treatment": "REMEDIATE_IMMEDIATELY"},
    "HIGH": {"sla": "7-14 Days", "days": 14, "treatment": "MITIGATE"},
    "MEDIUM": {"sla": "30-60 Days", "days": 45, "treatment": "MITIGATE"},
    "LOW": {"sla": "90-180 Days", "days": 90, "treatment": "ACCEPT_OR_SCHEDULE"},
    "MINIMAL": {"sla": "Monitor Only", "days": 180, "treatment": "MONITOR"},
}

MITRE_BY_STRIDE = {
    "Spoofing": ["T1078 Valid Accounts", "T1552 Unsecured Credentials"],
    "Tampering": ["T1190 Exploit Public-Facing Application", "T1195 Supply Chain Compromise"],
    "Repudiation": ["T1070 Indicator Removal", "T1562 Impair Defenses"],
    "Information Disclosure": ["T1552 Unsecured Credentials", "T1005 Data from Local System"],
    "Denial of Service": ["T1499 Endpoint Denial of Service"],
    "Elevation of Privilege": ["T1548 Abuse Elevation Control Mechanism", "T1059 Command and Scripting Interpreter"],
}

CWE_TO_STANDARDS = {
    "CWE-89": {"owasp": "A03:2021 Injection", "stride": ["Tampering", "Information Disclosure", "Elevation of Privilege"], "mitre": "T1190 Exploit Public-Facing Application", "iso": "A.8.28 Secure Coding", "nist": "PR.DS-01 / SI-10", "pci": "Req 6.2.4"},
    "CWE-78": {"owasp": "A03:2021 Injection", "stride": ["Tampering", "Elevation of Privilege"], "mitre": "T1059 Command and Scripting Interpreter", "iso": "A.8.28 Secure Coding", "nist": "PR.PS-01 / SI-10", "pci": "Req 6.2.4"},
    "CWE-95": {"owasp": "A03:2021 Injection", "stride": ["Tampering", "Elevation of Privilege"], "mitre": "T1059 Command and Scripting Interpreter", "iso": "A.8.28 Secure Coding", "nist": "PR.PS-01", "pci": "Req 6.2.4"},
    "CWE-79": {"owasp": "A03:2021 Injection", "stride": ["Spoofing", "Tampering"], "mitre": "T1189 Drive-by Compromise", "iso": "A.8.28 Secure Coding", "nist": "PR.DS-02", "pci": "Req 6.2.4"},
    "CWE-798": {"owasp": "A07:2021 Identification & Auth Failures", "stride": ["Spoofing", "Information Disclosure", "Elevation of Privilege"], "mitre": "T1552 Unsecured Credentials", "iso": "A.8.24 Use of Cryptography / A.5.17", "nist": "PR.AA-01", "pci": "Req 8.6"},
    "CWE-522": {"owasp": "A02:2021 Cryptographic Failures", "stride": ["Information Disclosure", "Spoofing"], "mitre": "T1552 Unsecured Credentials", "iso": "A.8.24 Use of Cryptography", "nist": "PR.DS-02", "pci": "Req 3.5 / 4.2"},
    "CWE-327": {"owasp": "A02:2021 Cryptographic Failures", "stride": ["Information Disclosure"], "mitre": "T1040 Network Sniffing", "iso": "A.8.24 Use of Cryptography", "nist": "PR.DS-01", "pci": "Req 4.2"},
    "CWE-918": {"owasp": "A10:2021 Server-Side Request Forgery", "stride": ["Information Disclosure", "Tampering"], "mitre": "T1190 Exploit Public-Facing Application", "iso": "A.8.26 Application Security Requirements", "nist": "PR.IR-01", "pci": "Req 6.2.4"},
    "CWE-22": {"owasp": "A01:2021 Broken Access Control", "stride": ["Information Disclosure", "Tampering"], "mitre": "T1083 File and Directory Discovery", "iso": "A.8.28 Secure Coding", "nist": "PR.AA-05", "pci": "Req 6.2.4"},
    "CWE-287": {"owasp": "A07:2021 Identification & Auth Failures", "stride": ["Spoofing", "Elevation of Privilege"], "mitre": "T1078 Valid Accounts", "iso": "A.8.5 Secure Authentication", "nist": "PR.AA-01", "pci": "Req 8.3"},
    "CWE-693": {"owasp": "A05:2021 Security Misconfiguration", "stride": ["Tampering", "Information Disclosure"], "mitre": "T1190 Exploit Public-Facing Application", "iso": "A.8.9 Configuration Management", "nist": "PR.PS-01", "pci": "Req 6.4.3"},
    "CWE-942": {"owasp": "A05:2021 Security Misconfiguration", "stride": ["Information Disclosure", "Spoofing"], "mitre": "T1189 Drive-by Compromise", "iso": "A.8.9 Configuration Management", "nist": "PR.PS-01", "pci": "Req 6.4"},
    "CWE-502": {"owasp": "A08:2021 Software & Data Integrity Failures", "stride": ["Tampering", "Elevation of Privilege"], "mitre": "T1059 Command and Scripting Interpreter", "iso": "A.8.28 Secure Coding", "nist": "PR.DS-06", "pci": "Req 6.2.4"},
}

DOMAIN_STANDARD_DEFAULTS = {
    "DAST": {
        "surface_type": "Web Page / Live Endpoint",
        "iso": ["ISO/IEC 27001 A.8.26 (Application Security Requirements)", "ISO/IEC 27001 A.8.9 (Configuration Management)"],
        "nist": ["NIST CSF DE.CM-09 (Runtime Monitoring)", "NIST SP 800-30 (External Threat Exposure)"],
        "cis": ["CIS Control 16 (Application Software Security)"],
        "owasp_default": "A05:2021 Security Misconfiguration",
    },
    "SAST": {
        "surface_type": "Application Source Page / Module",
        "iso": ["ISO/IEC 27001 A.8.28 (Secure Coding)", "ISO/IEC 27001 A.8.25 (Secure SDLC)"],
        "nist": ["NIST CSF PR.PS-01 (Platform Security)", "NIST SP 800-53 SA-11 (Developer Testing)"],
        "cis": ["CIS Control 16.12 (Static Code Analysis)"],
        "owasp_default": "A03:2021 Injection",
    },
    "SCA": {
        "surface_type": "Dependency Manifest / Supply Chain",
        "iso": ["ISO/IEC 27001 A.8.8 (Technical Vulnerabilities)", "ISO/IEC 27001 A.5.21 (ICT Supply Chain)"],
        "nist": ["NIST CSF ID.RA-01 (Asset Vulnerabilities)", "NIST SP 800-161 (Supply Chain Risk)"],
        "cis": ["CIS Control 7 (Continuous Vulnerability Management)"],
        "owasp_default": "A06:2021 Vulnerable & Outdated Components",
    },
    "CONTAINER": {
        "surface_type": "Container Image / Runtime Layer",
        "iso": ["ISO/IEC 27001 A.8.8 (Technical Vulnerabilities)", "ISO/IEC 27001 A.8.9 (Configuration Management)"],
        "nist": ["NIST SP 800-190 (Container Security)", "NIST CSF PR.PS-01"],
        "cis": ["CIS Docker / Kubernetes Benchmark"],
        "owasp_default": "A06:2021 Vulnerable & Outdated Components",
    },
    "IAC": {
        "surface_type": "Infrastructure / Deployment Template",
        "iso": ["ISO/IEC 27001 A.8.9 (Configuration Management)", "ISO/IEC 27001 A.8.20 (Networks Security)"],
        "nist": ["NIST CSF PR.PS-01 (Configuration Management)", "NIST SP 800-53 CM-6"],
        "cis": ["CIS Control 4 (Secure Configuration of Enterprise Assets)"],
        "owasp_default": "A05:2021 Security Misconfiguration",
    },
}


def _risk_level_from_score(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 55:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    if score >= 10:
        return "LOW"
    return "MINIMAL"


def _matrix_level(matrix_score: int) -> str:
    if matrix_score >= 20:
        return "CRITICAL"
    if matrix_score >= 12:
        return "HIGH"
    if matrix_score >= 6:
        return "MEDIUM"
    if matrix_score >= 1:
        return "LOW"
    return "MINIMAL"


def _infer_stride_and_mitre(finding: dict) -> tuple[list[str], list[str], dict]:
    cwes = _extract_cwes(finding.get("standards") or [])
    stride_set: list[str] = []
    mitre_set: list[str] = []
    iso_controls: list[str] = []
    nist_controls: list[str] = []
    owasp_refs: list[str] = []
    pci_refs: list[str] = []

    def add_unique(lst: list[str], val: str):
        if val and val not in lst:
            lst.append(val)

    for cwe in cwes:
        if cwe in CWE_TO_STANDARDS:
            m = CWE_TO_STANDARDS[cwe]
            add_unique(owasp_refs, m["owasp"])
            for st in m["stride"]:
                add_unique(stride_set, st)
            add_unique(mitre_set, m["mitre"])
            add_unique(iso_controls, f"ISO/IEC 27001 {m['iso']}")
            add_unique(nist_controls, f"NIST {m['nist']}")
            add_unique(pci_refs, f"PCI-DSS v4.0 {m['pci']}")

    for ow in _extract_owasp(finding.get("standards") or []):
        add_unique(owasp_refs, ow)

    text_blob = " ".join(
        str(x or "")
        for x in (
            finding.get("title"),
            finding.get("rule_id"),
            finding.get("scanner"),
            finding.get("description"),
        )
    ).lower()

    if "secret" in text_blob or "key" in text_blob or "password" in text_blob or "token" in text_blob or "credential" in text_blob:
        add_unique(stride_set, "Spoofing")
        add_unique(stride_set, "Information Disclosure")
        add_unique(mitre_set, "T1552 Unsecured Credentials")
        add_unique(iso_controls, "ISO/IEC 27001 A.5.17 (Authentication Information)")
    if "sql" in text_blob or "exec" in text_blob or "command" in text_blob or "inject" in text_blob or "rce" in text_blob:
        add_unique(stride_set, "Tampering")
        add_unique(stride_set, "Elevation of Privilege")
        add_unique(mitre_set, "T1190 Exploit Public-Facing Application")
    if "cors" in text_blob or "csp" in text_blob or "header" in text_blob or "cookie" in text_blob or "tls" in text_blob:
        add_unique(stride_set, "Information Disclosure")
        add_unique(stride_set, "Tampering")
        add_unique(iso_controls, "ISO/IEC 27001 A.8.9 (Configuration Management)")
    if "dos" in text_blob or "denial" in text_blob or "overflow" in text_blob or "regex" in text_blob:
        add_unique(stride_set, "Denial of Service")
        add_unique(mitre_set, "T1499 Endpoint Denial of Service")
    if "root" in text_blob or "privilege" in text_blob or "user" in text_blob or "admin" in text_blob:
        add_unique(stride_set, "Elevation of Privilege")
        add_unique(mitre_set, "T1548 Abuse Elevation Control Mechanism")

    dom = str(finding.get("domain") or "SAST").upper()
    dom_defaults = DOMAIN_STANDARD_DEFAULTS.get(dom, DOMAIN_STANDARD_DEFAULTS["SAST"])
    if not stride_set:
        stride_set = ["Tampering", "Information Disclosure"] if dom in ("DAST", "SAST") else ["Information Disclosure", "Elevation of Privilege"]
    if not mitre_set:
        mitre_set = [MITRE_BY_STRIDE[stride_set[0]][0]]
    if not owasp_refs:
        owasp_refs.append(dom_defaults["owasp_default"])
    for c in dom_defaults["iso"]:
        add_unique(iso_controls, c)
    for c in dom_defaults["nist"]:
        add_unique(nist_controls, c)
    for c in dom_defaults["cis"]:
        add_unique(pci_refs, c)

    return stride_set, mitre_set, {
        "owasp": owasp_refs,
        "iso_27001": iso_controls,
        "nist": nist_controls,
        "cis_pci": pci_refs,
        "cwes": cwes,
        "cves": _extract_cves(finding),
    }


def _extract_pages_for_finding(finding: dict, report_targets: dict) -> list[dict]:
    """
    Maps a finding to one or more concrete Pages / Endpoints / Code Modules / Infra Assets.
    Returns list of dicts: {page_key, page_name, surface_type, domain, url_or_path}.
    """
    dom = str(finding.get("domain") or "UNKNOWN").upper()
    dom_defaults = DOMAIN_STANDARD_DEFAULTS.get(dom, DOMAIN_STANDARD_DEFAULTS["SAST"])
    pages = []

    if dom == "DAST":
        dast_det = finding.get("dast_details") or {}
        instances = dast_det.get("instances") or []
        seen_paths = set()
        for inst in instances:
            uri = str(inst.get("uri") or "").strip()
            if not uri:
                continue
            parsed = urlparse(uri)
            page_path = parsed.path or "/"
            host = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else (dast_det.get("site") or "")
            display = f"{page_path} ({host})" if host else page_path
            key = f"DAST::{host}{page_path}"
            if key not in seen_paths:
                seen_paths.add(key)
                pages.append({
                    "page_key": key,
                    "page_name": page_path,
                    "display_name": display,
                    "surface_type": dom_defaults["surface_type"],
                    "domain": "DAST",
                    "target_ref": uri,
                })
        if not pages:
            site = dast_det.get("site") or report_targets.get("web_url") or finding.get("location") or "/ (Web Root)"
            parsed = urlparse(str(site))
            page_path = parsed.path or "/"
            pages.append({
                "page_key": f"DAST::{site}",
                "page_name": page_path,
                "display_name": str(site),
                "surface_type": dom_defaults["surface_type"],
                "domain": "DAST",
                "target_ref": str(site),
            })
        return pages

    if dom == "SAST":
        code_loc = finding.get("code_location") or {}
        raw_file = code_loc.get("file") or finding.get("location") or "application-code"
        norm_file = _normalize_path(raw_file) or str(raw_file)
        return [{
            "page_key": f"SAST::{norm_file}",
            "page_name": norm_file,
            "display_name": norm_file,
            "surface_type": dom_defaults["surface_type"],
            "domain": "SAST",
            "target_ref": norm_file,
        }]

    if dom == "IAC":
        iac_det = finding.get("iac_details") or {}
        code_loc = finding.get("code_location") or {}
        raw_file = code_loc.get("file") or iac_det.get("resource") or finding.get("location") or "infrastructure"
        norm_file = _normalize_path(raw_file) or str(raw_file)
        return [{
            "page_key": f"IAC::{norm_file}",
            "page_name": norm_file,
            "display_name": f"{norm_file}" + (f" [{iac_det.get('resource')}]" if iac_det.get("resource") and iac_det.get("resource") not in norm_file else ""),
            "surface_type": dom_defaults["surface_type"],
            "domain": "IAC",
            "target_ref": norm_file,
        }]

    if dom == "CONTAINER":
        img = (report_targets.get("docker") or {}).get("image") or "container-image"
        pkg = finding.get("package") or {}
        target = pkg.get("target") or img
        return [{
            "page_key": f"CONTAINER::{img}",
            "page_name": img,
            "display_name": f"{img} ({target})" if target != img else img,
            "surface_type": dom_defaults["surface_type"],
            "domain": "CONTAINER",
            "target_ref": img,
        }]

    if dom == "SCA":
        pkg = finding.get("package") or {}
        code_loc = finding.get("code_location") or {}
        target = code_loc.get("file") or pkg.get("target") or finding.get("location") or "dependencies"
        norm_target = _normalize_path(str(target).split(" (")[0]) or str(target)
        return [{
            "page_key": f"SCA::{norm_target}",
            "page_name": norm_target,
            "display_name": norm_target,
            "surface_type": dom_defaults["surface_type"],
            "domain": "SCA",
            "target_ref": norm_target,
        }]

    loc = str(finding.get("location") or "application-surface")
    return [{
        "page_key": f"{dom}::{loc}",
        "page_name": loc,
        "display_name": loc,
        "surface_type": dom_defaults["surface_type"],
        "domain": dom,
        "target_ref": loc,
    }]


def _finding_cvss_score(f: dict) -> float:
    cvss = f.get("cvss") or {}
    if cvss.get("score") is not None:
        try:
            return float(cvss["score"])
        except (TypeError, ValueError):
            pass
    sev = str(f.get("severity") or "MEDIUM").upper()
    return {"CRITICAL": 9.3, "HIGH": 7.8, "MEDIUM": 5.3, "LOW": 3.1, "INFO": 1.0}.get(sev, 4.0)


def _compute_page_scores(findings_on_page: list[dict], domain: str, attack_chains: list[dict]) -> dict:
    """Computes NIST SP 800-30 / ISO 31000 / FAIR Likelihood, Impact, 5x5 Matrix, Inherent & Residual scores."""
    if not findings_on_page:
        return {
            "likelihood": 1,
            "impact": 1,
            "matrix_score": 1,
            "inherent_risk_score": 0,
            "residual_risk_score": 0,
            "risk_level": "MINIMAL",
            "residual_risk_level": "MINIMAL",
            "max_cvss": 0.0,
        }

    f_ids_on_page = {f.get("id") for f in findings_on_page if f.get("id")}
    in_chain = any(bool(f_ids_on_page & set(c.get("linked_finding_ids") or [])) for c in attack_chains)

    def calc_for_subset(sub: list[dict]) -> tuple[int, int, int, int, float]:
        if not sub:
            return 1, 1, 1, 0, 0.0
        max_cvss = max(_finding_cvss_score(f) for f in sub)
        sevs = [str(f.get("severity") or "INFO").upper() for f in sub]
        has_crit = "CRITICAL" in sevs
        has_high = "HIGH" in sevs
        has_secret = any("Secret" in str(f.get("scanner", "")) for f in sub)
        high_conf = any(str(f.get("confidence", "")).upper() == "HIGH" for f in sub)

        # Likelihood (1..5): exposure + exploitability + confidence + attack chain
        l_score = 2
        if domain == "DAST":
            l_score += 1  # Internet / HTTP runtime reachable
        if has_crit or has_secret or high_conf:
            l_score += 1
        if in_chain or len(sub) >= 3 or max_cvss >= 8.5:
            l_score += 1
        if any(f.get("dast_details") for f in sub) and (has_crit or has_high):
            l_score = max(l_score, 4)
        likelihood = max(1, min(5, l_score))

        # Impact (1..5): CVSS + severity + secret/RCE/auth impact
        if has_crit or max_cvss >= 9.0 or has_secret:
            impact = 5
        elif has_high or max_cvss >= 7.0:
            impact = 4
        elif "MEDIUM" in sevs or max_cvss >= 4.0:
            impact = 3
        elif "LOW" in sevs:
            impact = 2
        else:
            impact = 1

        matrix = likelihood * impact  # 1..25
        # Normalized 0..100 score combining 5x5 matrix (65%) + CVSS peak (20%) + density/chain (15%)
        density_bonus = min(10, len(sub) * 2) + (5 if in_chain else 0)
        norm = min(100, round((matrix / 25.0) * 65 + (max_cvss / 10.0) * 20 + density_bonus))
        return likelihood, impact, matrix, norm, round(max_cvss, 1)

    l_inh, i_inh, mat_inh, inh_score, max_cvss = calc_for_subset(findings_on_page)

    active_findings = [
        f for f in findings_on_page
        if str(f.get("triage_status") or "OPEN").upper() not in ("MITIGATED", "FALSE_POSITIVE")
    ]
    l_res, i_res, mat_res, res_score, _ = calc_for_subset(active_findings)

    return {
        "likelihood": l_inh,
        "likelihood_label": LIKELIHOOD_LABELS[l_inh],
        "impact": i_inh,
        "impact_label": IMPACT_LABELS[i_inh],
        "matrix_score": mat_inh,
        "inherent_risk_score": inh_score,
        "residual_risk_score": res_score,
        "residual_matrix_score": mat_res,
        "risk_level": _risk_level_from_score(inh_score),
        "residual_risk_level": _risk_level_from_score(res_score) if active_findings else "MINIMAL",
        "max_cvss": max_cvss,
        "in_attack_chain": in_chain,
    }


def build_risk_assessment(
    report: dict,
    vuln_records: list[dict] | None = None,
    existing_review: dict | None = None,
) -> dict:
    """
    Produces a complete, global-standards-aligned Risk Assessment & Per-Page Risk Dossier
    from a unified scan report (and live vulnerability triage statuses).
    """
    scan_id = report.get("scan_id", "unknown")
    app_tag = report.get("app_tag", "application")
    project_id = report.get("project_id")
    targets = report.get("targets") or {}
    findings = list(report.get("findings") or [])
    sec_graph = report.get("security_graph") or {}
    attack_chains = sec_graph.get("attack_chains") or []
    summary = report.get("summary") or {}

    # Overlay triage status from DB vulnerabilities when provided
    triage_by_fid = {}
    for vr in vuln_records or []:
        fid = vr.get("finding_id")
        if fid:
            triage_by_fid[fid] = {
                "status": vr.get("status", "OPEN"),
                "assignee": vr.get("assignee"),
                "triage_note": vr.get("triage_note"),
            }

    enriched_findings = []
    for idx, f in enumerate(findings, 1):
        fid = f.get("id") or f"FND-{idx:04d}"
        t_info = triage_by_fid.get(fid, {})
        enriched_findings.append({
            **f,
            "id": fid,
            "triage_status": t_info.get("status") or f.get("triage_status") or "OPEN",
            "assignee": t_info.get("assignee") or f.get("assignee"),
        })

    # Group findings per Page / Asset Surface
    page_buckets: dict[str, dict] = {}
    for f in enriched_findings:
        pages = _extract_pages_for_finding(f, targets)
        for p in pages:
            pk = p["page_key"]
            if pk not in page_buckets:
                page_buckets[pk] = {
                    **p,
                    "findings": [],
                }
            page_buckets[pk]["findings"].append(f)

    # Also ensure every configured scan target appears as a monitored surface even if 0 findings
    if targets.get("web_url") and not any(v["domain"] == "DAST" for v in page_buckets.values()):
        wurl = str(targets["web_url"])
        parsed = urlparse(wurl)
        page_buckets[f"DAST::{wurl}"] = {
            "page_key": f"DAST::{wurl}",
            "page_name": parsed.path or "/",
            "display_name": wurl,
            "surface_type": DOMAIN_STANDARD_DEFAULTS["DAST"]["surface_type"],
            "domain": "DAST",
            "target_ref": wurl,
            "findings": [],
        }

    now_dt = datetime.now(timezone.utc)
    page_risks = []
    all_iso_controls = set()
    all_nist_controls = set()
    all_owasp_refs = set()
    all_cis_pci = set()
    stride_totals: dict[str, int] = defaultdict(int)
    mitre_totals: dict[str, int] = defaultdict(int)

    for idx, (pk, bucket) in enumerate(page_buckets.items(), 1):
        p_findings = sorted(
            bucket["findings"],
            key=lambda x: SEVERITY_RANK.get(str(x.get("severity", "INFO")).upper(), 5),
        )
        scores = _compute_page_scores(p_findings, bucket["domain"], attack_chains)

        p_stride: list[str] = []
        p_mitre: list[str] = []
        p_iso: list[str] = []
        p_nist: list[str] = []
        p_owasp: list[str] = []
        p_cis_pci: list[str] = []
        p_cwes: list[str] = []
        p_cves: list[str] = []
        remediation_actions: list[str] = []

        for f in p_findings:
            st, mt, stds = _infer_stride_and_mitre(f)
            for s in st:
                if s not in p_stride:
                    p_stride.append(s)
                stride_totals[s] += 1
            for m in mt:
                if m not in p_mitre:
                    p_mitre.append(m)
                mitre_totals[m] += 1
            for c in stds["iso_27001"]:
                if c not in p_iso:
                    p_iso.append(c)
                all_iso_controls.add(c)
            for c in stds["nist"]:
                if c not in p_nist:
                    p_nist.append(c)
                all_nist_controls.add(c)
            for c in stds["owasp"]:
                if c not in p_owasp:
                    p_owasp.append(c)
                all_owasp_refs.add(c)
            for c in stds["cis_pci"]:
                if c not in p_cis_pci:
                    p_cis_pci.append(c)
                all_cis_pci.add(c)
            for c in stds["cwes"]:
                if c not in p_cwes:
                    p_cwes.append(c)
            for c in stds["cves"]:
                if c not in p_cves:
                    p_cves.append(c)
            rem = str(f.get("remediation") or "").strip()
            if rem and rem not in remediation_actions:
                remediation_actions.append(rem)

        if not p_findings:
            dom_def = DOMAIN_STANDARD_DEFAULTS.get(bucket["domain"], DOMAIN_STANDARD_DEFAULTS["DAST"])
            p_iso = list(dom_def["iso"])
            p_nist = list(dom_def["nist"])
            p_cis_pci = list(dom_def["cis"])

        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        open_count = 0
        mitigated_count = 0
        for f in p_findings:
            sv = str(f.get("severity") or "INFO").upper()
            if sv in sev_counts:
                sev_counts[sv] += 1
            ts = str(f.get("triage_status") or "OPEN").upper()
            if ts in ("MITIGATED", "FALSE_POSITIVE"):
                mitigated_count += 1
            else:
                open_count += 1

        sla_cfg = SLA_BY_LEVEL.get(scores["residual_risk_level"] if p_findings else "MINIMAL", SLA_BY_LEVEL["LOW"])
        due_date = (now_dt + timedelta(days=sla_cfg["days"])).strftime("%Y-%m-%d")

        # Build concise executive risk statement for the Risk Team
        top_titles = [f.get("title") or f.get("rule_id") for f in p_findings[:3]]
        if p_findings:
            risk_statement = (
                f"Page/Asset `{bucket['page_name']}` ({bucket['surface_type']}) exhibits {scores['risk_level']} inherent risk "
                f"({scores['inherent_risk_score']}/100, {scores['likelihood']}x{scores['impact']} NIST matrix) driven by "
                f"{len(p_findings)} finding(s): {'; '.join(str(t) for t in top_titles)}."
            )
        else:
            risk_statement = f"Page/Asset `{bucket['page_name']}` ({bucket['surface_type']}) passed automated checks with no active vulnerabilities."

        page_risks.append({
            "risk_id": f"RSK-{idx:03d}",
            "page_key": pk,
            "page_name": bucket["page_name"],
            "display_name": bucket["display_name"],
            "surface_type": bucket["surface_type"],
            "domain": bucket["domain"],
            "target_ref": bucket["target_ref"],
            "findings_count": len(p_findings),
            "open_findings": open_count,
            "mitigated_findings": mitigated_count,
            "severity_counts": sev_counts,
            **scores,
            "risk_statement": risk_statement,
            "threats": {
                "stride": p_stride,
                "mitre_attack": p_mitre,
                "threat_actors": ["External Opportunistic / Automated Exploiters"] if bucket["domain"] in ("DAST", "CONTAINER") else ["Supply-Chain / Compromised Credential / Insider"],
            },
            "global_standards": {
                "nist_sp_800_30_csf": p_nist,
                "iso_27001_2022": p_iso,
                "owasp_top_10": p_owasp,
                "cis_pci": p_cis_pci,
                "cwes": p_cwes,
                "cves": p_cves,
            },
            "treatment": sla_cfg["treatment"],
            "sla_window": sla_cfg["sla"],
            "target_sla_date": due_date,
            "remediation_actions": remediation_actions[:8],
            "linked_findings": [
                {
                    "id": f["id"],
                    "rule_id": f.get("rule_id"),
                    "title": f.get("title"),
                    "severity": f.get("severity"),
                    "triage_status": f.get("triage_status", "OPEN"),
                    "cvss_score": _finding_cvss_score(f),
                    "location": f.get("location"),
                    "remediation": f.get("remediation"),
                }
                for f in p_findings
            ],
        })

    # Sort pages by highest residual risk then inherent risk
    page_risks.sort(key=lambda r: (-r["residual_risk_score"], -r["inherent_risk_score"], r["page_name"]))
    for idx, pr in enumerate(page_risks, 1):
        pr["risk_id"] = f"RSK-{idx:03d}"

    # Aggregate Portfolio / Application Risk Scores
    if page_risks:
        peak_inherent = max(r["inherent_risk_score"] for r in page_risks)
        avg_inherent = sum(r["inherent_risk_score"] for r in page_risks) / len(page_risks)
        overall_inherent = min(100, round(peak_inherent * 0.72 + avg_inherent * 0.28))

        peak_residual = max(r["residual_risk_score"] for r in page_risks)
        avg_residual = sum(r["residual_risk_score"] for r in page_risks) / len(page_risks)
        overall_residual = min(100, round(peak_residual * 0.72 + avg_residual * 0.28))
    else:
        overall_inherent = int(summary.get("threat_score") or summary.get("risk_score") or 0)
        overall_residual = overall_inherent

    overall_level = _risk_level_from_score(overall_residual if enriched_findings else overall_inherent)
    inherent_level = _risk_level_from_score(overall_inherent)

    # 5x5 Matrix Heatmap counts (likelihood 1..5, impact 1..5)
    matrix_cells: dict[str, list[str]] = defaultdict(list)
    for pr in page_risks:
        if pr["findings_count"] > 0:
            key = f"{pr['likelihood']}x{pr['impact']}"
            matrix_cells[key].append(pr["risk_id"])

    review_state = existing_review or {}
    review_status = review_state.get("review_status") or "PENDING_REVIEW"

    # Build Global Standards Executive Sign-Off Checklist
    standards_summary = [
        {
            "framework": "NIST SP 800-30 & NIST CSF 2.0",
            "scope": "Threat-Vulnerability-Likelihood-Impact Risk Scoring & Govern/Identify/Protect Controls",
            "status": "FAIL" if overall_residual >= 55 else ("WARN" if overall_residual >= 30 else "PASS"),
            "controls_impacted": sorted(all_nist_controls) or ["NIST CSF GV.RM-01 (Risk Management Strategy)"],
        },
        {
            "framework": "ISO/IEC 27001:2022 & ISO 31000",
            "scope": "Information Security Risk Assessment, Annex A Technical Vulnerability & Secure SDLC Controls",
            "status": "FAIL" if overall_residual >= 55 else ("WARN" if overall_residual >= 30 else "PASS"),
            "controls_impacted": sorted(all_iso_controls) or ["ISO/IEC 27001 A.8.8 (Technical Vulnerabilities)"],
        },
        {
            "framework": "OWASP Top 10:2021 & ASVS v4.0",
            "scope": "Application & API Security Weakness Classification",
            "status": "FAIL" if any(r["severity_counts"]["CRITICAL"] or r["severity_counts"]["HIGH"] for r in page_risks) else ("WARN" if enriched_findings else "PASS"),
            "controls_impacted": sorted(all_owasp_refs) or ["OWASP ASVS Verified"],
        },
        {
            "framework": "CVSS v3.1 & CIS Controls v8 / PCI-DSS v4.0",
            "scope": "Base Severity Scoring, Hardening Benchmarks & Payment/Data Protection",
            "status": "FAIL" if overall_residual >= 55 else ("WARN" if overall_residual >= 30 else "PASS"),
            "controls_impacted": sorted(all_cis_pci) or ["CIS Control 7 & 16"],
        },
    ]

    overall_sla = SLA_BY_LEVEL.get(overall_level, SLA_BY_LEVEL["LOW"])

    return {
        "dossier_version": "1.0",
        "assessment_id": scan_id,
        "scan_id": scan_id,
        "project_id": project_id,
        "app_tag": app_tag,
        "generated_at": now_dt.isoformat(),
        "scan_timestamp": report.get("timestamp") or now_dt.isoformat(),
        "scanners_executed": report.get("scanners_executed") or [],
        "targets": targets,
        "methodology": "NIST SP 800-30 + ISO/IEC 27001:2022 + ISO 31000 + CVSS v3.1 + STRIDE + MITRE ATT&CK + OWASP Top 10",
        "summary": {
            "inherent_risk_score": overall_inherent,
            "inherent_risk_level": inherent_level,
            "residual_risk_score": overall_residual,
            "residual_risk_level": overall_level,
            "threat_score": int(summary.get("threat_score") or sec_graph.get("threat_score") or 0),
            "threat_level": summary.get("threat_level") or sec_graph.get("threat_level") or "MINIMAL",
            "pages_assessed": len(page_risks),
            "pages_at_critical_high": sum(1 for r in page_risks if r["residual_risk_level"] in ("CRITICAL", "HIGH")),
            "total_findings": len(enriched_findings),
            "open_findings": sum(r["open_findings"] for r in page_risks),
            "mitigated_findings": sum(r["mitigated_findings"] for r in page_risks),
            "cross_domain_chains": len(attack_chains),
            "recommended_treatment": overall_sla["treatment"],
            "recommended_sla": overall_sla["sla"],
            "stride_distribution": dict(sorted(stride_totals.items(), key=lambda kv: -kv[1])),
            "top_mitre_techniques": [
                {"technique": k, "count": v}
                for k, v in sorted(mitre_totals.items(), key=lambda kv: -kv[1])[:10]
            ],
        },
        "matrix_5x5": dict(matrix_cells),
        "standards_compliance": standards_summary,
        "attack_chains": attack_chains,
        "page_risks": page_risks,
        "review": {
            "review_status": review_status,
            "reviewer": review_state.get("reviewer"),
            "reviewed_at": review_state.get("reviewed_at"),
            "reviewer_notes": review_state.get("reviewer_notes") or "",
            "business_owner": review_state.get("business_owner") or "",
            "treatment_decision": review_state.get("treatment_decision") or overall_sla["treatment"],
            "target_sla_date": review_state.get("target_sla_date") or (now_dt + timedelta(days=overall_sla["days"])).strftime("%Y-%m-%d"),
        },
    }


def render_risk_dossier_markdown(dossier: dict) -> str:
    s = dossier.get("summary") or {}
    rev = dossier.get("review") or {}
    lines = [
        f"# Enterprise Risk Assessment & Governance Dossier: `{dossier.get('app_tag')}`",
        "",
        "## Document Control & Risk Team Sign-Off",
        f"- **Assessment / Scan ID:** `{dossier.get('scan_id')}`",
        f"- **Methodology:** {dossier.get('methodology')}",
        f"- **Generated (UTC):** {dossier.get('generated_at')}",
        f"- **Review Status:** **{rev.get('review_status', 'PENDING_REVIEW')}**",
        f"- **Reviewer:** {rev.get('reviewer') or 'Pending Risk Team Review'}",
        f"- **Reviewed At (UTC):** {rev.get('reviewed_at') or 'N/A'}",
        f"- **Business Owner:** {rev.get('business_owner') or 'Unassigned'}",
        f"- **Treatment Decision:** `{rev.get('treatment_decision', s.get('recommended_treatment'))}` (Target SLA: `{rev.get('target_sla_date')}`)",
        "",
        "## Executive Risk Posture",
        "| Metric | Value | Rating / Status |",
        "| :--- | :---: | :--- |",
        f"| **Inherent Risk Score** | {s.get('inherent_risk_score', 0)}/100 | **{s.get('inherent_risk_level', 'MINIMAL')}** |",
        f"| **Residual Risk Score** (after triage) | {s.get('residual_risk_score', 0)}/100 | **{s.get('residual_risk_level', 'MINIMAL')}** |",
        f"| **Threat Score** | {s.get('threat_score', 0)}/100 | **{s.get('threat_level', 'MINIMAL')}** |",
        f"| **Pages / Surfaces Assessed** | {s.get('pages_assessed', 0)} | {s.get('pages_at_critical_high', 0)} Critical/High |",
        f"| **Open vs. Mitigated Findings** | {s.get('open_findings', 0)} open / {s.get('mitigated_findings', 0)} mitigated | {s.get('total_findings', 0)} total |",
        "",
        "## Global Standards Compliance Summary",
        "| Standard / Framework | Status | Impacted Controls |",
        "| :--- | :---: | :--- |",
    ]
    for st in dossier.get("standards_compliance") or []:
        ctrls = ", ".join((st.get("controls_impacted") or [])[:6]).replace("|", "/")
        lines.append(f"| **{st.get('framework')}** | **{st.get('status')}** | {ctrls} |")
    lines.append("")

    if dossier.get("page_risks"):
        lines.extend([
            "## Per-Page / Per-Asset Risk Register",
            "| Risk ID | Page / Asset | Domain | Threats (STRIDE) | LxI (5x5) | Inherent | Residual | Level | Open Findings | Treatment & SLA |",
            "| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |",
        ])
        for pr in dossier["page_risks"]:
            stride_str = ", ".join(pr.get("threats", {}).get("stride", []))
            lines.append(
                f"| `{pr['risk_id']}` | `{str(pr['page_name']).replace('|', '/')}` | {pr['domain']} | {stride_str} | "
                f"{pr['likelihood']}x{pr['impact']} ({pr['matrix_score']}/25) | {pr['inherent_risk_score']} | "
                f"{pr['residual_risk_score']} | **{pr['residual_risk_level']}** | {pr['open_findings']} | "
                f"{pr['treatment']} ({pr['target_sla_date']}) |"
            )
        lines.append("")
        lines.append("### Detailed Per-Page Threat & Control Specifications")
        for pr in dossier["page_risks"]:
            gs = pr.get("global_standards") or {}
            th = pr.get("threats") or {}
            lines.extend([
                f"#### {pr['risk_id']} — `{pr['display_name']}` [{pr['residual_risk_level']}]",
                f"- **Surface Type / Domain:** {pr['surface_type']} ({pr['domain']})",
                f"- **Risk Statement:** {pr['risk_statement']}",
                f"- **NIST 800-30 5x5 Score:** Likelihood {pr['likelihood']}/5 ({pr.get('likelihood_label')}) x Impact {pr['impact']}/5 ({pr.get('impact_label')}) = **{pr['matrix_score']}/25**",
                f"- **STRIDE Threats:** {', '.join(th.get('stride') or [])}",
                f"- **MITRE ATT&CK:** {', '.join(th.get('mitre_attack') or [])}",
                f"- **ISO/IEC 27001:2022:** {', '.join(gs.get('iso_27001_2022') or [])}",
                f"- **NIST Controls:** {', '.join(gs.get('nist_sp_800_30_csf') or [])}",
                f"- **OWASP / CIS / PCI:** {', '.join((gs.get('owasp_top_10') or []) + (gs.get('cis_pci') or []))}",
            ])
            if pr.get("remediation_actions"):
                lines.append("- **Required Risk Mitigation Actions:**")
                for act in pr["remediation_actions"]:
                    lines.append(f"  - {act}")
            lines.append("")

    if rev.get("reviewer_notes"):
        lines.extend([
            "## Risk Team Review Notes",
            rev["reviewer_notes"],
            "",
        ])
    return "\n".join(lines) + "\n"


def render_risk_register_csv(dossier: dict) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Risk ID", "App Tag", "Scan ID", "Page / Asset", "Surface Type", "Domain",
        "STRIDE Threats", "MITRE ATT&CK", "NIST Controls", "ISO 27001 Controls",
        "OWASP / CWE / CVE", "Likelihood (1-5)", "Impact (1-5)", "5x5 Matrix Score",
        "Inherent Risk (0-100)", "Residual Risk (0-100)", "Risk Level",
        "Open Findings", "Mitigated Findings", "Max CVSS", "Treatment", "Target SLA Date",
        "Risk Team Review Status", "Reviewer",
    ])
    rev = dossier.get("review") or {}
    for pr in dossier.get("page_risks") or []:
        gs = pr.get("global_standards") or {}
        th = pr.get("threats") or {}
        writer.writerow([
            pr["risk_id"],
            dossier.get("app_tag", ""),
            dossier.get("scan_id", ""),
            pr["display_name"],
            pr["surface_type"],
            pr["domain"],
            "; ".join(th.get("stride") or []),
            "; ".join(th.get("mitre_attack") or []),
            "; ".join(gs.get("nist_sp_800_30_csf") or []),
            "; ".join(gs.get("iso_27001_2022") or []),
            "; ".join((gs.get("owasp_top_10") or []) + (gs.get("cwes") or []) + (gs.get("cves") or [])),
            pr["likelihood"],
            pr["impact"],
            pr["matrix_score"],
            pr["inherent_risk_score"],
            pr["residual_risk_score"],
            pr["residual_risk_level"],
            pr["open_findings"],
            pr["mitigated_findings"],
            pr["max_cvss"],
            pr["treatment"],
            pr["target_sla_date"],
            rev.get("review_status", "PENDING_REVIEW"),
            rev.get("reviewer") or "",
        ])
    return buf.getvalue()


def render_risk_dossier_html(dossier: dict) -> str:
    esc = html.escape
    s = dossier.get("summary") or {}
    rev = dossier.get("review") or {}
    sev_colors = {
        "CRITICAL": "#dc2626",
        "HIGH": "#ea580c",
        "MEDIUM": "#ca8a04",
        "LOW": "#2563eb",
        "MINIMAL": "#059669",
        "PASS": "#059669",
        "WARN": "#ca8a04",
        "FAIL": "#dc2626",
    }

    standards_rows = ""
    for st in dossier.get("standards_compliance") or []:
        c = sev_colors.get(st.get("status", "PASS"), "#475569")
        standards_rows += (
            f"<tr><td><strong>{esc(str(st.get('framework')))}</strong><div class='sub'>{esc(str(st.get('scope')))}</div></td>"
            f"<td><span class='badge' style='background:{c}'>{esc(str(st.get('status')))}</span></td>"
            f"<td>{esc(', '.join((st.get('controls_impacted') or [])[:8]))}</td></tr>"
        )

    page_rows = ""
    for pr in dossier.get("page_risks") or []:
        gs = pr.get("global_standards") or {}
        th = pr.get("threats") or {}
        c = sev_colors.get(pr.get("residual_risk_level", "MINIMAL"), "#475569")
        rems = "".join(f"<li>{esc(a)}</li>" for a in (pr.get("remediation_actions") or [])[:3])
        page_rows += (
            f"<tr>"
            f"<td><code>{esc(pr['risk_id'])}</code></td>"
            f"<td><strong>{esc(pr['display_name'])}</strong><div class='sub'>{esc(pr['surface_type'])} ({esc(pr['domain'])})</div></td>"
            f"<td><div>{esc(', '.join(th.get('stride') or []))}</div><div class='sub'>{esc(', '.join((th.get('mitre_attack') or [])[:2]))}</div></td>"
            f"<td class='sub'><strong>ISO:</strong> {esc(', '.join((gs.get('iso_27001_2022') or [])[:2]))}<br/><strong>NIST:</strong> {esc(', '.join((gs.get('nist_sp_800_30_csf') or [])[:2]))}<br/><strong>OWASP:</strong> {esc(', '.join((gs.get('owasp_top_10') or [])[:2]))}</td>"
            f"<td><strong>{pr['likelihood']}x{pr['impact']}</strong> ({pr['matrix_score']}/25)</td>"
            f"<td>{pr['inherent_risk_score']} &rarr; <strong>{pr['residual_risk_score']}</strong></td>"
            f"<td><span class='badge' style='background:{c}'>{esc(pr['residual_risk_level'])}</span></td>"
            f"<td>{pr['open_findings']} open / {pr['mitigated_findings']} mitigated</td>"
            f"<td><strong>{esc(pr['treatment'])}</strong><div class='sub'>Due {esc(pr['target_sla_date'])}</div>{f'<ul>{rems}</ul>' if rems else ''}</td>"
            f"</tr>"
        )

    res_color = sev_colors.get(s.get("residual_risk_level", "MINIMAL"), "#059669")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Risk Assessment Dossier - {esc(str(dossier.get('app_tag', '')))}</title>
  <style>
    body {{ font-family: Inter, system-ui, -apple-system, sans-serif; background:#0b1120; color:#e2e8f0; margin:0; padding:28px; line-height:1.5; }}
    .wrap {{ max-width:1280px; margin:0 auto; }}
    .card {{ background:#111827; border:1px solid #1f2937; border-radius:12px; padding:18px; margin-bottom:18px; }}
    .kpis {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(170px, 1fr)); gap:12px; margin-bottom:18px; }}
    .kpi {{ background:#0f172a; border:1px solid #1e293b; border-radius:10px; padding:14px; }}
    .kpi .val {{ font-size:26px; font-weight:800; }}
    .badge {{ display:inline-block; padding:2px 9px; border-radius:999px; color:#fff; font-size:11px; font-weight:700; }}
    table {{ width:100%; border-collapse:collapse; font-size:12.5px; }}
    th, td {{ border-bottom:1px solid #1f2937; padding:9px 8px; text-align:left; vertical-align:top; }}
    th {{ color:#94a3b8; text-transform:uppercase; font-size:11px; }}
    .sub {{ color:#94a3b8; font-size:11.5px; margin-top:2px; }}
    ul {{ margin:4px 0 0; padding-left:16px; font-size:11.5px; color:#cbd5e1; }}
    @media print {{ body {{ background:#fff; color:#111; padding:12px; }} .card, .kpi {{ background:#fff; border-color:#cbd5e1; }} .sub, th {{ color:#475569; }} }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:12px;">
        <div>
          <h1 style="margin:0 0 4px;">Enterprise Risk Assessment &amp; Governance Dossier</h1>
          <div class="sub">Application: <strong>{esc(str(dossier.get('app_tag')))}</strong> | Scan ID: <code>{esc(str(dossier.get('scan_id')))}</code> | Methodology: {esc(str(dossier.get('methodology')))}</div>
        </div>
        <div style="text-align:right;">
          <span class="badge" style="background:{res_color}; font-size:13px; padding:5px 14px;">RESIDUAL RISK: {s.get('residual_risk_score', 0)}/100 ({esc(str(s.get('residual_risk_level')))})</span>
          <div class="sub" style="margin-top:4px;">Review Status: <strong>{esc(str(rev.get('review_status', 'PENDING_REVIEW')))}</strong></div>
        </div>
      </div>
    </div>

    <div class="kpis">
      <div class="kpi"><div class="sub">Inherent Risk</div><div class="val">{s.get('inherent_risk_score', 0)}/100</div><div class="sub">{esc(str(s.get('inherent_risk_level')))}</div></div>
      <div class="kpi"><div class="sub">Residual Risk</div><div class="val" style="color:{res_color}">{s.get('residual_risk_score', 0)}/100</div><div class="sub">{esc(str(s.get('residual_risk_level')))}</div></div>
      <div class="kpi"><div class="sub">Pages / Surfaces</div><div class="val">{s.get('pages_assessed', 0)}</div><div class="sub">{s.get('pages_at_critical_high', 0)} Critical/High</div></div>
      <div class="kpi"><div class="sub">Findings</div><div class="val">{s.get('open_findings', 0)} open</div><div class="sub">{s.get('mitigated_findings', 0)} mitigated of {s.get('total_findings', 0)}</div></div>
      <div class="kpi"><div class="sub">Recommended SLA</div><div class="val" style="font-size:18px;">{esc(str(rev.get('target_sla_date')))}</div><div class="sub">{esc(str(rev.get('treatment_decision')))}</div></div>
    </div>

    <div class="card">
      <h2 style="margin-top:0;">Global Standards Compliance Matrix</h2>
      <table>
        <thead><tr><th>Framework</th><th>Posture</th><th>Impacted Controls</th></tr></thead>
        <tbody>{standards_rows}</tbody>
      </table>
    </div>

    <div class="card">
      <h2 style="margin-top:0;">Per-Page / Per-Asset Risk Register ({len(dossier.get('page_risks') or [])} Surfaces)</h2>
      <table>
        <thead>
          <tr><th>ID</th><th>Page / Asset</th><th>Threats (STRIDE / MITRE)</th><th>Global Standards</th><th>5x5 (LxI)</th><th>Inherent &rarr; Residual</th><th>Level</th><th>Findings</th><th>Treatment &amp; Actions</th></tr>
        </thead>
        <tbody>{page_rows}</tbody>
      </table>
    </div>

    <div class="card">
      <h2 style="margin-top:0;">Risk Team Sign-Off &amp; Governance Record</h2>
      <table>
        <tbody>
          <tr><th>Review Status</th><td>{esc(str(rev.get('review_status')))}</td><th>Reviewer</th><td>{esc(str(rev.get('reviewer') or 'Pending Review'))}</td></tr>
          <tr><th>Reviewed At (UTC)</th><td>{esc(str(rev.get('reviewed_at') or 'N/A'))}</td><th>Business Owner</th><td>{esc(str(rev.get('business_owner') or 'Unassigned'))}</td></tr>
          <tr><th>Treatment Decision</th><td>{esc(str(rev.get('treatment_decision')))}</td><th>Target SLA Date</th><td>{esc(str(rev.get('target_sla_date')))}</td></tr>
          <tr><th>Reviewer Notes</th><td colspan="3">{esc(str(rev.get('reviewer_notes') or 'No review notes recorded yet.'))}</td></tr>
        </tbody>
      </table>
    </div>
  </div>
</body>
</html>"""
