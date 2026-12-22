from collections import Counter, defaultdict
from datetime import datetime, timezone
import html
import json
import os
import re
import shutil
import socket
import struct
import urllib.request
from openai import OpenAI
from app import db
from app.celery_app import celery_app
from app.agents.pdf_reports import (
    build_industry_compliance_report,
    generate_compliance_pdf,
    generate_risk_pdf,
    generate_vulnerability_pdf,
)
from app.agents.risk_assessment import build_risk_assessment
from app.agents.security_graph import build_security_graph_and_threat_score
from app.logging_service import clean_console_output, log_app_event, log_scan_event

REPORTS_DIR = os.getenv("REPORTS_DIR", "/app/reports")

SEVERITY_RANK = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
    "UNKNOWN": 5,
}


def _safe_load_json(path: str):
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        return {"error": f"Failed to parse scanner output JSON: {exc}"}


def _clean_html(raw: str | None) -> str:
    if not raw:
        return ""
    text = html.unescape(str(raw))
    text = re.sub(r"<\s*br\s*/?>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"</\s*(p|div|li|tr|h[1-6])\s*>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"<\s*li\s*>", "- ", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _dedupe_list(items: list[str]) -> list[str]:
    seen = set()
    out = []
    for item in items:
        s = str(item).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _redact_secret(value: str | None) -> str:
    if not value:
        return "***REDACTED***"
    val = str(value).strip()
    if len(val) <= 8:
        return "***REDACTED***"
    return f"{val[:3]}{'*' * min(12, len(val) - 5)}{val[-2:]}"


def _normalize_severity(raw: str | None, default: str = "MEDIUM") -> str:
    sev = str(raw or default).strip().upper()
    mapping = {
        "ERROR": "HIGH",
        "WARNING": "MEDIUM",
        "WARN": "MEDIUM",
        "NOTE": "LOW",
        "INFORMATIONAL": "INFO",
    }
    sev = mapping.get(sev, sev)
    if sev not in SEVERITY_RANK:
        return default
    return sev


def _empty_sev_counts() -> dict:
    return {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}


def _count_severities(findings: list[dict]) -> dict:
    counts = _empty_sev_counts()
    counts["total"] = len(findings)
    for f in findings:
        sev = f.get("severity", "INFO")
        if sev == "CRITICAL":
            counts["critical"] += 1
        elif sev == "HIGH":
            counts["high"] += 1
        elif sev == "MEDIUM":
            counts["medium"] += 1
        elif sev == "LOW":
            counts["low"] += 1
        else:
            counts["info"] += 1
    return counts


def _parse_semgrep(path: str) -> tuple[list[dict], dict]:
    data = _safe_load_json(path)
    telemetry = {
        "tool_version": None,
        "scanned_targets": 0,
        "skipped_targets": 0,
        "errors": [],
        "metadata": {},
    }
    if not isinstance(data, dict):
        telemetry["errors"].append("Semgrep output file missing or invalid.")
        return [], telemetry
    if data.get("error"):
        telemetry["errors"].append(clean_console_output(str(data["error"]), max_chars=2000))
        return [], telemetry

    telemetry["tool_version"] = data.get("version")
    paths_info = data.get("paths") or {}
    scanned = paths_info.get("scanned") or []
    skipped = paths_info.get("skipped") or []
    telemetry["scanned_targets"] = len(scanned) if isinstance(scanned, list) else 0
    telemetry["skipped_targets"] = len(skipped) if isinstance(skipped, list) else 0
    for err in data.get("errors") or []:
        if isinstance(err, dict):
            telemetry["errors"].append(err.get("message") or err.get("long_msg") or json.dumps(err))
        else:
            telemetry["errors"].append(str(err))

    findings = []
    for r in data.get("results", []):
        extra = r.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        start = r.get("start", {}) or {}
        end = r.get("end", {}) or {}

        raw_sev = str(extra.get("severity", "MEDIUM")).upper()
        severity = _normalize_severity(raw_sev, default="MEDIUM")
        if severity == "HIGH" and str(meta.get("impact", "")).upper() == "CRITICAL":
            severity = "CRITICAL"

        owasp = meta.get("owasp", [])
        cwe = meta.get("cwe", [])
        vuln_cls = meta.get("vulnerability_class", [])
        standards = (
            (owasp if isinstance(owasp, list) else [owasp])
            + (cwe if isinstance(cwe, list) else [cwe])
            + (vuln_cls if isinstance(vuln_cls, list) else [vuln_cls])
        )

        refs = []
        if isinstance(meta.get("references"), list):
            refs.extend(str(x) for x in meta["references"] if x)
        if meta.get("source"):
            refs.append(str(meta["source"]))

        start_line = start.get("line", 0)
        end_line = end.get("line", start_line)
        file_path = r.get("path", "unknown")
        loc = f"{file_path}:{start_line}" if end_line == start_line else f"{file_path}:{start_line}-{end_line}"

        message = str(extra.get("message", "SAST Issue")).strip()
        first_line_title = message.splitlines()[0] if message else "SAST Issue"
        if len(first_line_title) > 180:
            first_line_title = first_line_title[:177] + "..."

        remediation = meta.get("fix")
        if not remediation and meta.get("fix_regex"):
            remediation = f"Apply suggested regex replacement pattern: {meta.get('fix_regex')}"
        if not remediation:
            remediation = "Review the flagged code path, validate untrusted inputs, and refactor using secure library primitives."

        findings.append({
            "scanner": "Semgrep",
            "domain": "SAST",
            "rule_id": r.get("check_id", "N/A"),
            "title": first_line_title,
            "severity": severity,
            "location": loc,
            "description": message,
            "standards": _dedupe_list([str(s) for s in standards if s]),
            "remediation": str(remediation),
            "confidence": meta.get("confidence"),
            "impact": meta.get("impact"),
            "likelihood": meta.get("likelihood"),
            "code_location": {
                "file": file_path,
                "start_line": start_line,
                "end_line": end_line,
                "start_col": start.get("col"),
                "end_col": end.get("col"),
                "snippet": extra.get("lines"),
            },
            "references": _dedupe_list(refs),
            "raw_metadata": {
                k: v
                for k, v in {
                    "category": meta.get("category"),
                    "subcategory": meta.get("subcategory"),
                    "technology": meta.get("technology"),
                    "fingerprint": extra.get("fingerprint"),
                    "has_dataflow_trace": bool(extra.get("dataflow_trace")),
                }.items()
                if v is not None
            },
        })
    return findings, telemetry


def _extract_trivy_cvss(cvss_dict: dict | None) -> dict | None:
    if not isinstance(cvss_dict, dict) or not cvss_dict:
        return None
    best = None
    for source, vals in cvss_dict.items():
        if not isinstance(vals, dict):
            continue
        score = vals.get("V3Score") if vals.get("V3Score") is not None else vals.get("V2Score")
        vector = vals.get("V3Vector") or vals.get("V2Vector")
        if score is not None and (best is None or float(score) > float(best.get("score", 0))):
            best = {"source": source, "score": score, "vector": vector}
    return best


def _parse_trivy(path: str, domain: str) -> tuple[list[dict], dict]:
    data = _safe_load_json(path)
    telemetry = {
        "tool_version": None,
        "scanned_targets": 0,
        "skipped_targets": 0,
        "errors": [],
        "metadata": {},
    }
    if not isinstance(data, dict):
        telemetry["errors"].append("Trivy output file missing or invalid.")
        return [], telemetry
    if data.get("error"):
        telemetry["errors"].append(clean_console_output(str(data["error"]), max_chars=2000))
        return [], telemetry

    meta = data.get("Metadata") or {}
    os_info = meta.get("OS") or {}
    telemetry["metadata"] = {
        k: v
        for k, v in {
            "artifact_name": data.get("ArtifactName"),
            "artifact_type": data.get("ArtifactType"),
            "schema_version": data.get("SchemaVersion"),
            "os": f"{os_info.get('Family', '')} {os_info.get('Name', '')}".strip() or None,
            "image_id": meta.get("ImageID"),
            "repo_tags": meta.get("RepoTags"),
        }.items()
        if v
    }

    results = data.get("Results") or []
    telemetry["scanned_targets"] = len(results)
    findings = []

    for result in results:
        target = result.get("Target", "unknown")
        target_class = result.get("Class")
        target_type = result.get("Type")

        for v in result.get("Vulnerabilities") or []:
            cwe_ids = v.get("CweIDs") or []
            vuln_id = v.get("VulnerabilityID", "N/A")
            pkg_name = v.get("PkgName", "unknown")
            installed = v.get("InstalledVersion", "unknown")
            fixed = v.get("FixedVersion")
            cvss = _extract_trivy_cvss(v.get("CVSS"))

            refs = []
            if v.get("PrimaryURL"):
                refs.append(v["PrimaryURL"])
            refs.extend(v.get("References") or [])

            remediation = (
                f"Upgrade `{pkg_name}` from `{installed}` to `{fixed}`."
                if fixed
                else f"No upstream patched version is currently published for `{pkg_name}@{installed}`; apply vendor mitigations or evaluate alternative packages."
            )

            findings.append({
                "scanner": "Trivy",
                "domain": domain,
                "rule_id": vuln_id,
                "title": v.get("Title") or f"Vulnerable package: {pkg_name} ({vuln_id})",
                "severity": _normalize_severity(v.get("Severity"), default="UNKNOWN"),
                "location": f"{target} ({pkg_name}@{installed})",
                "description": (v.get("Description") or f"Vulnerability {vuln_id} affecting {pkg_name}@{installed}.").strip(),
                "standards": _dedupe_list([f"CVE:{vuln_id}"] + [str(c) for c in cwe_ids if c]),
                "remediation": remediation,
                "cvss": cvss,
                "package": {
                    "name": pkg_name,
                    "pkg_id": v.get("PkgID"),
                    "installed_version": installed,
                    "fixed_version": fixed,
                    "status": v.get("Status"),
                    "ecosystem": target_type,
                    "class": target_class,
                    "target": target,
                    "path": v.get("PkgPath"),
                },
                "references": _dedupe_list([str(r) for r in refs if r]),
                "raw_metadata": {
                    k: val
                    for k, val in {
                        "severity_source": v.get("SeveritySource"),
                        "published_date": v.get("PublishedDate"),
                        "last_modified_date": v.get("LastModifiedDate"),
                        "layer": v.get("Layer"),
                        "data_source": (v.get("DataSource") or {}).get("Name"),
                    }.items()
                    if val is not None
                },
            })

        for s in result.get("Secrets") or []:
            start_line = s.get("StartLine", 0)
            end_line = s.get("EndLine", start_line)
            redacted = _redact_secret(s.get("Match"))
            code_lines = s.get("Code", {}).get("Lines") if isinstance(s.get("Code"), dict) else None
            snippet = None
            if isinstance(code_lines, list):
                snippet_lines = []
                for ln in code_lines:
                    num = ln.get("Number", "")
                    content = ln.get("Content", "")
                    if ln.get("IsCause") and s.get("Match"):
                        content = str(content).replace(str(s["Match"]), redacted)
                    snippet_lines.append(f"{num}: {content}")
                snippet = "\n".join(snippet_lines)

            findings.append({
                "scanner": "Trivy-Secret",
                "domain": domain,
                "rule_id": s.get("RuleID", "SECRET"),
                "title": s.get("Title", "Hardcoded Secret Detected"),
                "severity": _normalize_severity(s.get("Severity"), default="CRITICAL"),
                "location": f"{target}:{start_line}" if end_line == start_line else f"{target}:{start_line}-{end_line}",
                "description": (
                    f"Exposed secret detected in `{target}` matching rule `{s.get('RuleID')}` "
                    f"(category: {s.get('Category', 'Secret')}). Matched token preview: `{redacted}`."
                ),
                "standards": ["OWASP A02:2021", "CWE-798"],
                "remediation": "Revoke and rotate the exposed credential immediately, purge it from repository history, and store secrets in a vault or environment secret manager.",
                "code_location": {
                    "file": target,
                    "start_line": start_line,
                    "end_line": end_line,
                    "snippet": snippet,
                },
                "raw_metadata": {
                    "category": s.get("Category"),
                    "redacted_match": redacted,
                },
            })

        for m in result.get("Misconfigurations") or []:
            cause = m.get("CauseMetadata") or {}
            start_line = cause.get("StartLine", 0)
            end_line = cause.get("EndLine", start_line)
            refs = []
            if m.get("PrimaryURL"):
                refs.append(m["PrimaryURL"])
            refs.extend(m.get("References") or [])
            loc = f"{target}:{start_line}" if start_line else target
            findings.append({
                "scanner": "Trivy-Misconfig",
                "domain": domain,
                "rule_id": m.get("AVDID") or m.get("ID", "MISCONFIG"),
                "title": m.get("Title") or "Configuration Misconfiguration",
                "severity": _normalize_severity(m.get("Severity"), default="MEDIUM"),
                "location": loc,
                "description": (m.get("Description") or m.get("Message") or "").strip(),
                "standards": ["CIS Benchmark", "OWASP A05:2021"],
                "remediation": m.get("Resolution") or "Review and harden the configuration setting.",
                "code_location": {
                    "file": target,
                    "start_line": start_line,
                    "end_line": end_line,
                },
                "references": _dedupe_list([str(r) for r in refs if r]),
                "raw_metadata": {
                    "provider": cause.get("Provider"),
                    "service": cause.get("Service"),
                    "resource": cause.get("Resource"),
                    "message": m.get("Message"),
                },
            })

    return findings, telemetry


def _parse_checkov(path: str) -> tuple[list[dict], dict]:
    data = _safe_load_json(path)
    telemetry = {
        "tool_version": None,
        "scanned_targets": 0,
        "skipped_targets": 0,
        "passed_checks": 0,
        "skipped_checks": 0,
        "parsing_errors": 0,
        "errors": [],
        "metadata": {"check_types": []},
    }
    if not data:
        telemetry["errors"].append("Checkov output file missing or empty.")
        return [], telemetry
    if isinstance(data, dict) and data.get("error"):
        telemetry["errors"].append(clean_console_output(str(data["error"]), max_chars=2000))
        return [], telemetry

    blocks = data if isinstance(data, list) else [data]
    findings = []
    check_types = []

    for block in blocks:
        if not isinstance(block, dict):
            continue
        check_type = block.get("check_type")
        if check_type:
            check_types.append(check_type)

        blk_summary = block.get("summary") or {}
        if blk_summary.get("checkov_version") and not telemetry["tool_version"]:
            telemetry["tool_version"] = blk_summary.get("checkov_version")
        telemetry["passed_checks"] += int(blk_summary.get("passed") or 0)
        telemetry["skipped_checks"] += int(blk_summary.get("skipped") or 0)
        telemetry["parsing_errors"] += int(blk_summary.get("parsing_errors") or 0)
        telemetry["scanned_targets"] += int(blk_summary.get("resource_count") or 0)

        for check in (block.get("results") or {}).get("failed_checks", []):
            line_range = check.get("file_line_range") or []
            start_line = line_range[0] if isinstance(line_range, list) and len(line_range) >= 1 else 0
            end_line = line_range[1] if isinstance(line_range, list) and len(line_range) >= 2 else start_line
            file_path = check.get("file_path") or check.get("repo_file_path") or "unknown"
            loc = f"{file_path}:L{start_line}-L{end_line}" if start_line else str(file_path)

            code_block = check.get("code_block") or []
            snippet = None
            if isinstance(code_block, list) and code_block:
                snippet = "\n".join(
                    f"{pair[0]}: {str(pair[1]).rstrip()}"
                    for pair in code_block
                    if isinstance(pair, (list, tuple)) and len(pair) >= 2
                )

            guideline = check.get("guideline")
            refs = [str(guideline)] if guideline and str(guideline).startswith("http") else []

            resource = check.get("resource", "unknown")
            check_id = check.get("check_id", "N/A")
            bc_id = check.get("bc_check_id")
            desc_parts = [
                f"Resource `{resource}` ({check_type or 'IaC'}) failed policy `{check_id}`"
                + (f" ({bc_id})" if bc_id else "")
                + "."
            ]
            if check.get("short_description"):
                desc_parts.append(str(check["short_description"]))

            fixed_def = check.get("fixed_definition")
            if fixed_def:
                remediation = f"Update resource configuration as suggested:\n{fixed_def}"
            elif guideline:
                remediation = f"Remediate IaC resource configuration following CIS/Checkov guideline: {guideline}"
            else:
                remediation = "Remediate IaC resource configuration to follow CIS benchmarks and least-privilege principles."

            findings.append({
                "scanner": "Checkov",
                "domain": "IAC",
                "rule_id": check_id,
                "title": check.get("check_name", "IaC Misconfiguration"),
                "severity": _normalize_severity(check.get("severity"), default="MEDIUM"),
                "location": loc,
                "description": " ".join(desc_parts),
                "standards": ["CIS Benchmark", "NIST CSF"],
                "remediation": remediation,
                "code_location": {
                    "file": file_path,
                    "repo_file_path": check.get("repo_file_path"),
                    "start_line": start_line,
                    "end_line": end_line,
                    "snippet": snippet,
                },
                "iac_details": {
                    "resource": resource,
                    "check_type": check_type,
                    "bc_check_id": bc_id,
                    "check_class": check.get("check_class"),
                    "fixed_definition": fixed_def,
                },
                "references": _dedupe_list(refs),
            })

    telemetry["metadata"]["check_types"] = _dedupe_list(check_types)
    return findings, telemetry


def _parse_zap(path: str) -> tuple[list[dict], dict]:
    data = _safe_load_json(path)
    telemetry = {
        "tool_version": None,
        "scanned_targets": 0,
        "skipped_targets": 0,
        "errors": [],
        "metadata": {"sites": []},
    }
    if not isinstance(data, dict):
        telemetry["errors"].append("OWASP ZAP output file missing or invalid.")
        return [], telemetry
    if data.get("error"):
        telemetry["errors"].append(clean_console_output(str(data["error"]), max_chars=2000))
        return [], telemetry

    telemetry["tool_version"] = data.get("@version")
    sites = data.get("site") or []
    telemetry["scanned_targets"] = len(sites)

    risk_map = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}
    conf_map = {"0": "False Positive", "1": "Low", "2": "Medium", "3": "High", "4": "User Confirmed"}
    findings = []

    for site in sites:
        site_name = site.get("@name", "web-target")
        telemetry["metadata"]["sites"].append({
            "name": site_name,
            "host": site.get("@host"),
            "port": site.get("@port"),
            "ssl": site.get("@ssl"),
        })
        for alert in site.get("alerts", []):
            cwe = alert.get("cweid")
            wasc = alert.get("wascid")
            standards = ["OWASP Top 10"]
            if cwe and str(cwe) != "-1":
                standards.append(f"CWE-{cwe}")
            if wasc and str(wasc) != "-1":
                standards.append(f"WASC-{wasc}")

            raw_instances = alert.get("instances") or []
            instances = []
            for inst in raw_instances[:50]:
                if not isinstance(inst, dict):
                    continue
                instances.append({
                    k: v
                    for k, v in {
                        "uri": inst.get("uri"),
                        "method": inst.get("method"),
                        "param": inst.get("param"),
                        "attack": inst.get("attack"),
                        "evidence": inst.get("evidence"),
                        "otherinfo": _clean_html(inst.get("otherinfo")),
                    }.items()
                    if v
                })

            ref_text = _clean_html(alert.get("reference"))
            refs = re.findall(r"https?://[^\s<>\"']+", ref_text)
            desc = _clean_html(alert.get("desc"))
            solution = _clean_html(alert.get("solution")) or "Apply recommended web security headers, strict CSP/CORS, and input/output validation."
            other_info = _clean_html(alert.get("otherinfo"))

            first_uri = instances[0].get("uri") if instances else site_name
            count = alert.get("count") or len(raw_instances) or 1
            loc = f"{first_uri} ({count} occurrence{'s' if int(count) != 1 else ''})" if instances else site_name

            findings.append({
                "scanner": "OWASP ZAP",
                "domain": "DAST",
                "rule_id": f"ZAP-{alert.get('pluginid', '0')}",
                "title": alert.get("name") or alert.get("alert") or "DAST Alert",
                "severity": risk_map.get(str(alert.get("riskcode", "1")), "LOW"),
                "location": loc,
                "description": desc or f"OWASP ZAP reported {alert.get('name', 'an issue')} at {site_name}.",
                "standards": _dedupe_list(standards),
                "remediation": solution,
                "confidence": conf_map.get(str(alert.get("confidence", "")), alert.get("confidence")),
                "dast_details": {
                    "site": site_name,
                    "alert_ref": alert.get("alertRef"),
                    "plugin_id": alert.get("pluginid"),
                    "risk_desc": alert.get("riskdesc"),
                    "count": int(count) if str(count).isdigit() else len(raw_instances),
                    "other_info": other_info,
                    "instances": instances,
                },
                "references": _dedupe_list(refs),
            })
    return findings, telemetry


def _sanitize_targets(plan: dict) -> dict:
    if plan.get("target_summary"):
        return plan["target_summary"]

    targets = plan.get("targets") or {}
    sanitized = {}
    if targets.get("repo_dir"):
        sanitized["git"] = {"repo_dir": "[ephemeral workspace]"}
    if isinstance(targets.get("docker"), dict):
        d = targets["docker"]
        sanitized["docker"] = {
            "image": d.get("image"),
            "registry_url": d.get("registry_url"),
            "auth_configured": bool(d.get("username") and d.get("password")),
        }
    if targets.get("web_url"):
        sanitized["web_url"] = targets["web_url"]
    return sanitized


def _compute_risk_posture(summary: dict) -> tuple[int, str]:
    score = min(
        100,
        summary["critical"] * 25
        + summary["high"] * 12
        + summary["medium"] * 4
        + summary["low"] * 1,
    )
    if summary["critical"] > 0 or score >= 75:
        rating = "CRITICAL"
    elif summary["high"] > 0 or score >= 40:
        rating = "HIGH"
    elif summary["medium"] > 0 or score >= 15:
        rating = "MEDIUM"
    elif summary["low"] > 0:
        rating = "LOW"
    else:
        rating = "PASS"
    return score, rating


def _build_detailed_analytics(findings: list[dict], scanner_details: list[dict]) -> dict:
    by_domain: dict[str, dict] = {}
    by_scanner: dict[str, int] = Counter()
    cves = set()
    cwes = set()
    owasp_counts = Counter()
    location_stats = defaultdict(lambda: {"count": 0, "highest_severity": "INFO", "domains": set()})
    upgrade_targets = defaultdict(lambda: {"installed": set(), "fixed": set(), "cves": set(), "highest_severity": "INFO"})

    for f in findings:
        dom = f.get("domain", "UNKNOWN")
        if dom not in by_domain:
            by_domain[dom] = _empty_sev_counts()
        by_domain[dom]["total"] += 1
        sev = f.get("severity", "INFO")
        if sev == "CRITICAL":
            by_domain[dom]["critical"] += 1
        elif sev == "HIGH":
            by_domain[dom]["high"] += 1
        elif sev == "MEDIUM":
            by_domain[dom]["medium"] += 1
        elif sev == "LOW":
            by_domain[dom]["low"] += 1
        else:
            by_domain[dom]["info"] += 1

        by_scanner[f.get("scanner", "Unknown")] += 1

        for std in f.get("standards", []):
            s_str = str(std)
            if s_str.startswith("CVE:"):
                cves.add(s_str.replace("CVE:", "", 1))
            elif s_str.upper().startswith("CVE-"):
                cves.add(s_str.upper())
            if "CWE-" in s_str.upper():
                match = re.search(r"CWE-\d+", s_str.upper())
                if match:
                    cwes.add(match.group(0))
            if re.match(r"^A\d{2}:\d{4}", s_str) or "OWASP" in s_str.upper():
                owasp_counts[s_str] += 1

        loc = f.get("location", "unknown")
        loc_entry = location_stats[loc]
        loc_entry["count"] += 1
        loc_entry["domains"].add(dom)
        if SEVERITY_RANK.get(sev, 5) < SEVERITY_RANK.get(loc_entry["highest_severity"], 5):
            loc_entry["highest_severity"] = sev

        pkg = f.get("package")
        if isinstance(pkg, dict) and pkg.get("name"):
            pname = pkg["name"]
            up = upgrade_targets[pname]
            if pkg.get("installed_version"):
                up["installed"].add(pkg["installed_version"])
            if pkg.get("fixed_version"):
                up["fixed"].add(pkg["fixed_version"])
            if str(f.get("rule_id", "")).startswith("CVE-"):
                up["cves"].add(f["rule_id"])
            if SEVERITY_RANK.get(sev, 5) < SEVERITY_RANK.get(up["highest_severity"], 5):
                up["highest_severity"] = sev

    top_locations = sorted(
        [
            {
                "location": loc,
                "count": info["count"],
                "highest_severity": info["highest_severity"],
                "domains": sorted(info["domains"]),
            }
            for loc, info in location_stats.items()
        ],
        key=lambda x: (SEVERITY_RANK.get(x["highest_severity"], 5), -x["count"]),
    )[:15]

    package_upgrades = sorted(
        [
            {
                "package": pkg,
                "installed_versions": sorted(info["installed"]),
                "fixed_versions": sorted(info["fixed"]),
                "cve_count": len(info["cves"]),
                "cves": sorted(info["cves"])[:10],
                "highest_severity": info["highest_severity"],
            }
            for pkg, info in upgrade_targets.items()
        ],
        key=lambda x: (SEVERITY_RANK.get(x["highest_severity"], 5), -x["cve_count"]),
    )[:20]

    failed_scanners = [s["domain"] for s in scanner_details if s.get("status") == "FAILED"]

    return {
        "by_domain": by_domain,
        "by_scanner": dict(by_scanner),
        "unique_cves": sorted(cves),
        "unique_cves_count": len(cves),
        "unique_cwes": sorted(cwes),
        "unique_cwes_count": len(cwes),
        "owasp_breakdown": dict(owasp_counts.most_common(15)),
        "top_affected_locations": top_locations,
        "package_upgrade_targets": package_upgrades,
        "failed_scanners": failed_scanners,
    }


def _build_deterministic_executive_summary(
    app_tag: str,
    summary: dict,
    scanner_details: list[dict],
) -> dict:
    failed = [s for s in scanner_details if s["status"] == "FAILED"]
    succeeded = [s for s in scanner_details if s["status"] != "FAILED"]

    highlights = [
        f"Application `{app_tag}` completed {len(succeeded)}/{len(scanner_details)} security domain scans with an overall risk rating of {summary['risk_rating']} (risk score: {summary['risk_score']}/100).",
        f"Total findings detected: {summary['total']} ({summary['critical']} Critical, {summary['high']} High, {summary['medium']} Medium, {summary['low']} Low, {summary['info']} Info).",
    ]
    if summary.get("unique_cves_count"):
        highlights.append(f"Identified {summary['unique_cves_count']} distinct CVEs across dependencies and container layers.")
    if summary.get("unique_cwes_count"):
        highlights.append(f"Mapped weaknesses to {summary['unique_cwes_count']} distinct CWE categories.")
    if failed:
        highlights.append(
            "Scanner warnings/failures occurred in: "
            + ", ".join(f"{s['domain']} ({s['tool']})" for s in failed)
            + ". Review Scanner Execution Telemetry for error details."
        )

    remediation_actions = []
    secrets = [s for s in summary.get("by_scanner", {}) if "Secret" in s]
    if secrets:
        remediation_actions.append({
            "priority": "P0 - Immediate",
            "category": "Exposed Secrets",
            "action": "Revoke and rotate all hardcoded secrets detected by Trivy Secret scanning and migrate them to a secrets manager.",
        })
    if summary["critical"] > 0 or summary["high"] > 0:
        remediation_actions.append({
            "priority": "P1 - Urgent",
            "category": "Critical & High Vulnerabilities",
            "action": f"Address {summary['critical']} critical and {summary['high']} high severity issues across code, packages, and web endpoints before production release.",
        })
    if summary.get("package_upgrade_targets"):
        top_pkgs = ", ".join(p["package"] for p in summary["package_upgrade_targets"][:5] if p["fixed_versions"])
        if top_pkgs:
            remediation_actions.append({
                "priority": "P1 - Dependency Patching",
                "category": "Software Composition & Container",
                "action": f"Upgrade vulnerable packages with available fixes: {top_pkgs}.",
            })
    if "IAC" in summary.get("by_domain", {}):
        remediation_actions.append({
            "priority": "P2 - Infrastructure Hardening",
            "category": "Infrastructure as Code",
            "action": f"Remediate {summary['by_domain']['IAC']['total']} IaC policy failures to align Terraform/Docker/Kubernetes manifests with CIS Benchmarks.",
        })
    if "DAST" in summary.get("by_domain", {}):
        remediation_actions.append({
            "priority": "P2 - Runtime & HTTP Hardening",
            "category": "Dynamic Application Security",
            "action": f"Resolve {summary['by_domain']['DAST']['total']} runtime web alerts (security headers, transport/cookie hardening, input validation).",
        })
    if not remediation_actions and summary["total"] == 0 and not failed:
        remediation_actions.append({
            "priority": "Info",
            "category": "Posture Maintained",
            "action": "No vulnerabilities detected across executed scanners. Continue scheduled scans to catch newly disclosed CVEs.",
        })

    return {
        "highlights": highlights,
        "remediation_plan": remediation_actions,
    }


def _strip_think_tags(text: str) -> str:
    """Removes <think>...</think> reasoning blocks emitted by thinking models."""
    cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL | re.IGNORECASE)
    return cleaned.strip()


def _is_in_docker() -> bool:
    return os.path.exists("/.dockerenv")


def _get_docker_gateway_ip() -> str | None:
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                fields = line.strip().split()
                if len(fields) >= 3 and fields[1] == "00000000":
                    gw_hex = int(fields[2], 16)
                    return socket.inet_ntoa(struct.pack("<L", gw_hex))
    except Exception:
        pass
    return None


def get_llm_config() -> dict:
    """Returns non-sensitive LLM configuration merged from env and encrypted DB settings."""
    db_override = {}
    try:
        db_override = db.get_setting("llm_config", {}) or {}
    except Exception:
        db_override = {}

    env_key = os.getenv("LLM_API_KEY", "").strip()
    api_key = str(db_override.get("api_key") if db_override.get("api_key") is not None else env_key).strip()
    base_url = str(
        db_override.get("base_url") or os.getenv("LLM_BASE_URL", "")
    ).strip()
    model = str(db_override.get("model") or os.getenv("LLM_MODEL", "")).strip()
    timeout = float(db_override.get("timeout_seconds") or os.getenv("LLM_TIMEOUT", "180"))
    max_tokens = int(db_override.get("max_tokens") or os.getenv("LLM_MAX_TOKENS", "2500"))
    temperature = float(
        db_override.get("temperature")
        if db_override.get("temperature") is not None
        else os.getenv("LLM_TEMPERATURE", "0.2")
    )
    num_ctx = int(db_override.get("num_ctx") or os.getenv("LLM_NUM_CTX", "4096"))
    is_ollama = "11434" in base_url or "ollama" in api_key.lower() or "ollama" in base_url.lower()
    return {
        "enabled": bool(api_key == "ollama" and model and base_url in {
            "http://localhost:11434/v1", "http://127.0.0.1:11434/v1",
            "http://host.docker.internal:11434/v1",
        }),
        "provider": "ollama" if is_ollama else "openai-compatible",
        "base_url": base_url,
        "model": model,
        "timeout_seconds": timeout,
        "max_tokens": max_tokens,
        "temperature": temperature,
        "num_ctx": num_ctx,
    }


def _candidate_base_urls(primary_url: str) -> list[str]:
    """Builds ordered candidate base URLs so Ollama works both on host and inside Docker."""
    in_docker = _is_in_docker()
    urls: list[str] = []

    def add_host_variants(url: str) -> None:
        if "127.0.0.1" in url:
            urls.append(url.replace("127.0.0.1", "host.docker.internal"))
            gw = _get_docker_gateway_ip()
            if gw:
                urls.append(url.replace("127.0.0.1", gw))
        elif "localhost" in url:
            urls.append(url.replace("localhost", "host.docker.internal"))
            gw = _get_docker_gateway_ip()
            if gw:
                urls.append(url.replace("localhost", gw))

    if in_docker and ("127.0.0.1" in primary_url or "localhost" in primary_url):
        add_host_variants(primary_url)
        urls.append(primary_url)
    else:
        urls.append(primary_url)
        add_host_variants(primary_url)
        if "host.docker.internal" in primary_url:
            urls.append(primary_url.replace("host.docker.internal", "127.0.0.1"))

    return _dedupe_list(urls)


def _ollama_root_from_v1(base_url: str) -> str:
    root = base_url.rstrip("/")
    if root.endswith("/v1"):
        root = root[:-3]
    return root.rstrip("/")


def probe_llm_connection(cfg: dict | None = None, timeout: float = 2.5) -> dict:
    """Probes configured LLM / local Ollama endpoint and returns reachability and available models."""
    cfg = cfg or get_llm_config()
    if not cfg.get("enabled"):
        return {
            "connected": False,
            "resolved_base_url": None,
            "available_models": [],
            "model_installed": False,
            "error": "Local AI is off. Only local Ollama endpoints are supported.",
        }

    last_error = None
    candidates = _candidate_base_urls(cfg["base_url"])

    if cfg["provider"] == "ollama":
        for candidate in candidates:
            tags_url = f"{_ollama_root_from_v1(candidate)}/api/tags"
            try:
                req = urllib.request.Request(tags_url, method="GET")
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    body = json.loads(resp.read().decode("utf-8", errors="ignore"))
                models = [
                    m.get("name") or m.get("model")
                    for m in (body.get("models") or [])
                    if isinstance(m, dict) and (m.get("name") or m.get("model"))
                ]
                model_installed = cfg["model"] in models or any(
                    m.split(":")[0] == cfg["model"] for m in models
                )
                return {
                    "connected": True,
                    "resolved_base_url": candidate,
                    "available_models": models,
                    "model_installed": model_installed,
                    "error": None if model_installed else f"Model '{cfg['model']}' not pulled in Ollama (available: {', '.join(models) or 'none'}).",
                }
            except Exception as exc:
                last_error = f"{candidate}: {exc}"
        return {
            "connected": False,
            "resolved_base_url": None,
            "available_models": [],
            "model_installed": False,
            "error": last_error or "Unable to reach Ollama server.",
        }

    # OpenAI-compatible non-Ollama endpoint probe
    api_key = os.getenv("LLM_API_KEY", "").strip()
    try:
        db_override = db.get_setting("llm_config", {}) or {}
        if db_override.get("api_key"):
            api_key = str(db_override["api_key"]).strip()
    except Exception:
        pass
    for candidate in candidates:
        models_url = f"{candidate.rstrip('/')}/models"
        try:
            req = urllib.request.Request(
                models_url,
                headers={"Authorization": f"Bearer {api_key}"},
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status < 400:
                    return {
                        "connected": True,
                        "resolved_base_url": candidate,
                        "available_models": [cfg["model"]],
                        "model_installed": True,
                        "error": None,
                    }
        except Exception as exc:
            last_error = f"{candidate}: {exc}"
    return {
        "connected": False,
        "resolved_base_url": None,
        "available_models": [],
        "model_installed": False,
        "error": last_error or "Unable to reach OpenAI-compatible endpoint.",
    }


def _compact_scanner_details_for_llm(scanner_details: list[dict]) -> list[dict]:
    compact = []
    for sd in scanner_details or []:
        errs = [clean_console_output(str(e), max_chars=240) for e in (sd.get("errors") or [])[:2]]
        compact.append({
            "domain": sd.get("domain"),
            "tool": sd.get("tool"),
            "status": sd.get("status"),
            "findings_count": sd.get("findings_count", 0),
            "duration_seconds": sd.get("duration_seconds"),
            "errors": [e[:240] for e in errs if e],
        })
    return compact


def _enrich_with_ai(
    app_tag: str,
    summary: dict,
    findings: list[dict],
    scanner_details: list[dict],
    security_graph: dict | None = None,
) -> tuple[str, dict]:
    cfg = get_llm_config()
    meta = {
        "enabled": cfg["enabled"],
        "provider": cfg["provider"],
        "model": cfg["model"],
        "base_url": cfg["base_url"],
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "status": "skipped",
    }
    api_key = os.getenv("LLM_API_KEY", "").strip()
    try:
        db_override = db.get_setting("llm_config", {}) or {}
        if db_override.get("api_key"):
            api_key = str(db_override["api_key"]).strip()
    except Exception:
        pass
    if not cfg["enabled"] or api_key != "ollama":
        return "Optional local AI is off.", meta
    if not findings:
        meta["status"] = "no_findings"
        return "No security vulnerabilities detected across executed scanners.", meta

    compact_findings = [
        {
            "id": f.get("id"),
            "severity": f.get("severity"),
            "domain": f.get("domain"),
            "scanner": f.get("scanner"),
            "rule_id": f.get("rule_id"),
            "title": f.get("title"),
            "location": f.get("location"),
            "standards": (f.get("standards") or [])[:4],
            "cvss": (f.get("cvss") or {}).get("score"),
            "package": (
                {
                    "name": f["package"].get("name"),
                    "installed": f["package"].get("installed_version"),
                    "fixed": f["package"].get("fixed_version"),
                }
                if f.get("package")
                else None
            ),
            "remediation": str(f.get("remediation") or "")[:180],
        }
        for f in findings[:15]
    ]
    graph_context = {}
    if security_graph:
        graph_context = {
            "threat_score": security_graph.get("threat_score"),
            "threat_level": security_graph.get("threat_level"),
            "score_breakdown": security_graph.get("score_breakdown"),
            "domain_threat_scores": security_graph.get("domain_threat_scores"),
            "attack_chains": [
                {
                    "type": c.get("type"),
                    "title": c.get("title"),
                    "severity": c.get("severity"),
                    "domains": c.get("domains"),
                    "description": str(c.get("description") or "")[:200],
                }
                for c in (security_graph.get("attack_chains") or [])[:8]
            ],
        }
    compact_summary = {
        k: summary.get(k)
        for k in (
            "total",
            "critical",
            "high",
            "medium",
            "low",
            "info",
            "risk_score",
            "risk_rating",
            "threat_score",
            "threat_level",
            "by_domain",
            "unique_cves_count",
            "unique_cwes_count",
            "package_upgrade_targets",
        )
        if k in summary
    }
    compact_telemetry = _compact_scanner_details_for_llm(scanner_details)

    prompt = (
        f"You are an advanced Principal DevSecOps Security Architect analyzing unified multi-agent scan results for '{app_tag}'.\n"
        f"Summary & Risk Posture: {json.dumps(compact_summary)}\n"
        f"Security Graph & Cross-Domain Attack Chains: {json.dumps(graph_context)}\n"
        f"Scanner Execution Telemetry: {json.dumps(compact_telemetry)}\n\n"
        "Write a clear, structured, actionable Advanced Security Report covering:\n"
        "1. **Executive Risk & Threat Score Analysis**: Explain the overall Threat Score, Risk Rating, and the highest-impact exposures.\n"
        "2. **Cross-Domain Attack Chain Analysis**: Explain how SAST, SCA, IaC, Container, and DAST findings connect or amplify blast radius.\n"
        "3. **Compliance & Standards Mapping**: Map findings to OWASP Top 10 2021, CWE, CVE, CIS Benchmarks, and NIST CSF.\n"
        "4. **Prioritized Remediation Playbook**: Concrete, step-by-step fixes (exact package version upgrades, code/Dockerfile/IaC changes, runtime hardening).\n"
        "5. **Verification Checklist**: How engineers should validate fixes before production.\n\n"
        f"Top Findings:\n{json.dumps(compact_findings)}"
    )

    candidate_urls = _candidate_base_urls(cfg["base_url"])
    models_to_try = [cfg["model"]]

    # Fast probe for Ollama to avoid wasting time on unreachable URLs and discover fallback models
    if cfg["provider"] == "ollama":
        probe = probe_llm_connection(cfg, timeout=2.0)
        if probe.get("connected") and probe.get("resolved_base_url"):
            resolved = probe["resolved_base_url"]
            candidate_urls = _dedupe_list([resolved] + candidate_urls)
            available = probe.get("available_models") or []
            if available:
                if not probe.get("model_installed"):
                    models_to_try = available
                else:
                    # Keep configured model first, then lighter fallback models if OOM/crash occurs
                    others = [m for m in available if m != cfg["model"]]
                    models_to_try = [cfg["model"]] + others

    last_err = None
    for candidate_url in candidate_urls:
        for model_name in models_to_try:
            try:
                client = OpenAI(
                    api_key=api_key,
                    base_url=candidate_url,
                    timeout=cfg["timeout_seconds"],
                )
                create_kwargs = {
                    "model": model_name,
                    "messages": [
                        {
                            "role": "system",
                            "content": "You are a senior DevSecOps security architect. Be concise, technical, accurate, and grounded only in the provided scan findings.",
                        },
                        {"role": "user", "content": prompt},
                    ],
                    "temperature": cfg["temperature"],
                    "max_tokens": cfg["max_tokens"],
                }
                if cfg["provider"] == "ollama":
                    create_kwargs["extra_body"] = {
                        "options": {"num_ctx": cfg["num_ctx"]},
                        "keep_alive": "10m",
                    }
                resp = client.chat.completions.create(**create_kwargs)
                raw_content = resp.choices[0].message.content or ""
                cleaned = _strip_think_tags(raw_content)
                meta["base_url"] = candidate_url
                meta["model"] = model_name
                if model_name != cfg["model"]:
                    meta["fallback_from"] = cfg["model"]
                meta["status"] = "completed"
                return cleaned or raw_content, meta
            except Exception as e:
                last_err = e
                err_lower = str(e).lower()
                # Only try fallback model on model-specific errors (OOM crash or model not found), not connection errors
                if any(tok in err_lower for tok in ("connection", "refused", "timed out", "timeout", "name resolution")):
                    break

    err_str = str(last_err)
    meta["status"] = "failed"
    meta["error"] = err_str
    hint = ""
    if "llama-server process no longer running" in err_str:
        hint = (
            "\n\nHint: Ollama's llama-server crashed (typically Out-of-Memory on the host when loading "
            f"'{cfg['model']}'). Try switching LLM_MODEL in .env to a smaller model (e.g. qwen2.5:0.5b) "
            "or increasing WSL2/host RAM."
        )
    elif "connection" in err_str.lower():
        hint = (
            "\n\nHint: Ensure Ollama is running (`ollama serve`) on your host. If running Docker on native Linux, "
            "start Ollama with `OLLAMA_HOST=0.0.0.0:11434 ollama serve` so containers can reach it."
        )
    return (
        f"AI enrichment failed gracefully ({cfg['provider']} @ {cfg['base_url']} model={cfg['model']}): {err_str}{hint}",
        meta,
    )


def regenerate_ai_analysis(report: dict) -> dict:
    """Re-runs advanced AI analysis on an existing report using the currently configured LLM."""
    if not report.get("security_graph"):
        sg = build_security_graph_and_threat_score(report)
        report["security_graph"] = sg
        report.setdefault("summary", {})
        report["summary"]["threat_score"] = sg["threat_score"]
        report["summary"]["threat_level"] = sg["threat_level"]

    ai_text, ai_meta = _enrich_with_ai(
        report.get("app_tag", "application"),
        report.get("summary") or {},
        report.get("findings") or [],
        report.get("scanner_details") or report.get("scanner_statuses") or [],
        report.get("security_graph"),
    )
    report["ai_compliance_analysis"] = ai_text
    report["ai_metadata"] = ai_meta
    return report


def _write_markdown_report(report: dict, md_path: str) -> None:
    s = report["summary"]
    targets = report.get("targets") or {}
    lines = [
        f"# Unified DevSecOps Security Report: `{report['app_tag']}`",
        "",
        "## Scan Overview",
        f"- **Scan ID:** `{report['scan_id']}`",
        f"- **Report Version:** {report.get('report_version', '2.0')}",
        f"- **Started (UTC):** {report.get('started_at', 'N/A')}",
        f"- **Completed (UTC):** {report['timestamp']}",
        f"- **Duration (seconds):** {report.get('duration_seconds', 'N/A')}",
        f"- **Risk Rating:** **{s.get('risk_rating', 'N/A')}** (Risk Score: {s.get('risk_score', 0)}/100)",
        f"- **Threat Score:** **{s.get('threat_score', s.get('risk_score', 0))}/100** ({s.get('threat_level', s.get('risk_rating', 'N/A'))})",
        f"- **Scanners Executed:** {', '.join(report['scanners_executed'])}",
    ]

    if targets.get("git"):
        g = targets["git"]
        lines.append(
            f"- **Git Target:** `{g.get('url', 'N/A')}` (branch: `{g.get('branch', 'N/A')}`"
            + (f", commit: `{g.get('commit_short')}`" if g.get("commit_short") else "")
            + ")"
        )
    if targets.get("docker"):
        d = targets["docker"]
        lines.append(f"- **Container Target:** `{d.get('image', 'N/A')}`")
    if targets.get("web_url"):
        lines.append(f"- **Web Target (DAST):** `{targets['web_url']}`")

    lines.extend([
        "",
        "## Severity Summary",
        "| Critical | High | Medium | Low | Info | Total | Risk Score | Rating |",
        "| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| {s['critical']} | {s['high']} | {s['medium']} | {s['low']} | {s['info']} | **{s['total']}** | {s.get('risk_score', 0)}/100 | **{s.get('risk_rating', 'N/A')}** |",
        "",
    ])

    by_domain = s.get("by_domain") or {}
    if by_domain:
        lines.extend([
            "## Breakdown by Security Domain",
            "| Domain | Critical | High | Medium | Low | Info | Total |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
        ])
        for dom, counts in by_domain.items():
            lines.append(
                f"| **{dom}** | {counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} | {counts['info']} | **{counts['total']}** |"
            )
        lines.append("")

    scanner_details = report.get("scanner_details") or []
    if scanner_details:
        lines.extend([
            "## Scanner Execution & Health Telemetry",
            "| Domain | Tool | Status | Exit Code | Findings | Duration (s) | Version | Notes / Errors |",
            "| :--- | :--- | :--- | :---: | :---: | :---: | :--- | :--- |",
        ])
        for sd in scanner_details:
            errs = "; ".join(sd.get("errors") or []).replace("|", "/").replace("\n", " ")
            if len(errs) > 160:
                errs = errs[:157] + "..."
            lines.append(
                f"| {sd.get('domain')} | {sd.get('tool')} | **{sd.get('status')}** | {sd.get('exit_code')} | "
                f"{sd.get('findings_count', 0)} | {sd.get('duration_seconds', 'N/A')} | "
                f"{sd.get('tool_version') or 'N/A'} | {errs or 'OK'} |"
            )
        lines.append("")

    exec_sum = report.get("executive_summary") or {}
    if exec_sum.get("highlights"):
        lines.append("## Executive Risk Summary")
        for h in exec_sum["highlights"]:
            lines.append(f"- {h}")
        lines.append("")

    rem_plan = report.get("remediation_plan") or []
    if rem_plan:
        lines.append("## Prioritized Remediation Roadmap")
        for idx, item in enumerate(rem_plan, 1):
            lines.append(f"{idx}. **[{item['priority']}] {item['category']}:** {item['action']}")
        lines.append("")

    sec_graph = report.get("security_graph") or {}
    if sec_graph:
        bd = sec_graph.get("score_breakdown") or {}
        chains = sec_graph.get("attack_chains") or []
        gstats = (sec_graph.get("graph") or {}).get("stats") or {}
        lines.extend([
            "## Threat Score & Cross-Domain Security Graph",
            f"- **Composite Threat Score:** **{sec_graph.get('threat_score', 0)}/100** ({sec_graph.get('threat_level', 'MINIMAL')})",
            f"- **Score Breakdown:** Severity Exposure={bd.get('severity_exposure', 0)}/45, Exploitability & Secrets={bd.get('exploitability_and_secrets', 0)}/20, Cross-Domain Correlation={bd.get('cross_domain_correlation', 0)}/25, Remediation Friction={bd.get('remediation_friction', 0)}/10",
            f"- **Graph Topology:** {gstats.get('total_nodes', 0)} nodes, {gstats.get('total_edges', 0)} edges, {gstats.get('cross_domain_chains', 0)} cross-domain attack chains",
        ])
        if chains:
            lines.append("")
            lines.append("### Correlated Attack Chains (SAST / SCA / IaC / Container / DAST)")
            for ch in chains:
                lines.append(
                    f"- **[{ch.get('severity')}] {ch.get('title')}** (+{ch.get('threat_contribution', 0)} threat pts): {ch.get('description')}"
                )
        lines.append("")

    if s.get("package_upgrade_targets"):
        lines.extend([
            "## Package Upgrade Targets (SCA & Container)",
            "| Package | Installed | Fixed Version(s) | Highest Severity | CVEs |",
            "| :--- | :--- | :--- | :---: | :--- |",
        ])
        for pkg in s["package_upgrade_targets"]:
            inst = ", ".join(pkg["installed_versions"]) or "N/A"
            fixed = ", ".join(pkg["fixed_versions"]) or "No fix available"
            cves = ", ".join(pkg["cves"])
            lines.append(
                f"| `{pkg['package']}` | `{inst}` | `{fixed}` | **{pkg['highest_severity']}** | {cves} |"
            )
        lines.append("")

    if s.get("top_affected_locations"):
        lines.extend([
            "## Top Affected Files / Assets",
            "| Location | Findings | Highest Severity | Domains |",
            "| :--- | :---: | :---: | :--- |",
        ])
        for loc in s["top_affected_locations"]:
            safe_loc = str(loc["location"]).replace("|", "/")
            lines.append(
                f"| `{safe_loc}` | {loc['count']} | **{loc['highest_severity']}** | {', '.join(loc['domains'])} |"
            )
        lines.append("")

    lines.extend([
        "## AI Compliance & Remediation Analysis",
        report.get("ai_compliance_analysis", ""),
        "",
        f"## All Detailed Findings ({len(report['findings'])} Total)",
    ])

    if not report["findings"]:
        lines.append("No vulnerabilities or misconfigurations were reported.")
    else:
        lines.extend([
            "| ID | Severity | Domain | Scanner | Rule ID | Title | Location |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for f in report["findings"]:
            title = str(f.get("title", "")).replace("|", "/").replace("\n", " ")
            loc = str(f.get("location", "")).replace("|", "/")
            lines.append(
                f"| `{f.get('id', '')}` | **{f['severity']}** | {f['domain']} | {f['scanner']} | `{f['rule_id']}` | {title} | `{loc}` |"
            )
        lines.append("")
        lines.append("### Full Finding Specifications")
        for f in report["findings"]:
            lines.extend([
                "",
                f"#### {f.get('id', '')} — [{f['severity']}] {f.get('title')}",
                f"- **Domain / Scanner:** {f['domain']} / {f['scanner']}",
                f"- **Rule ID:** `{f['rule_id']}`",
                f"- **Location:** `{f['location']}`",
            ])
            if f.get("cvss"):
                cvss = f["cvss"]
                lines.append(
                    f"- **CVSS:** {cvss.get('score')} ({cvss.get('source')}) `{cvss.get('vector') or ''}`"
                )
            if f.get("confidence") or f.get("impact") or f.get("likelihood"):
                meta_parts = [
                    f"{k.title()}: {f[k]}"
                    for k in ("confidence", "impact", "likelihood")
                    if f.get(k)
                ]
                lines.append(f"- **Risk Attributes:** {', '.join(meta_parts)}")
            if f.get("package"):
                pkg = f["package"]
                lines.append(
                    f"- **Package:** `{pkg.get('name')}` | Installed: `{pkg.get('installed_version')}` | "
                    f"Fixed: `{pkg.get('fixed_version') or 'None'}` | Ecosystem: `{pkg.get('ecosystem') or 'N/A'}`"
                )
            if f.get("iac_details"):
                iac = f["iac_details"]
                lines.append(
                    f"- **IaC Resource:** `{iac.get('resource')}` (Type: `{iac.get('check_type') or 'N/A'}`)"
                )
            if f.get("standards"):
                lines.append(f"- **Standards:** {', '.join(f['standards'])}")
            lines.append(f"- **Description:** {f.get('description', '')}")
            lines.append(f"- **Remediation:** {f.get('remediation', '')}")

            code_loc = f.get("code_location") or {}
            if code_loc.get("snippet"):
                lines.extend([
                    "- **Code / Config Snippet:**",
                    "```",
                    str(code_loc["snippet"]).rstrip(),
                    "```",
                ])

            dast = f.get("dast_details") or {}
            if dast.get("instances"):
                lines.append(f"- **Affected Instances ({len(dast['instances'])} shown):**")
                for inst in dast["instances"][:20]:
                    parts = [f"`{inst.get('method', 'GET')} {inst.get('uri', '')}`"]
                    if inst.get("param"):
                        parts.append(f"param=`{inst['param']}`")
                    if inst.get("evidence"):
                        parts.append(f"evidence=`{inst['evidence']}`")
                    lines.append("  - " + " | ".join(parts))

            if f.get("references"):
                lines.append("- **References:** " + ", ".join(f["references"][:8]))

    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def render_html_report(report: dict) -> str:
    """Renders a self-contained, printable HTML security report with full details."""
    esc = html.escape
    s = report.get("summary") or {}
    findings = report.get("findings") or []
    scanner_details = report.get("scanner_details") or []
    exec_sum = report.get("executive_summary") or {}
    rem_plan = report.get("remediation_plan") or []
    targets = report.get("targets") or {}

    sev_colors = {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#eab308",
        "LOW": "#3b82f6",
        "INFO": "#64748b",
        "UNKNOWN": "#64748b",
        "PASS": "#10b981",
    }

    target_rows = []
    if targets.get("git"):
        g = targets["git"]
        target_rows.append(f"<li><strong>Git Repo:</strong> <code>{esc(str(g.get('url', 'N/A')))}</code> (branch <code>{esc(str(g.get('branch', 'N/A')))}</code>)</li>")
    if targets.get("docker"):
        d = targets["docker"]
        target_rows.append(f"<li><strong>Container Image:</strong> <code>{esc(str(d.get('image', 'N/A')))}</code></li>")
    if targets.get("web_url"):
        target_rows.append(f"<li><strong>Web URL (DAST):</strong> <code>{esc(str(targets['web_url']))}</code></li>")

    scanner_rows = ""
    for sd in scanner_details:
        errs = ", ".join(sd.get("errors") or []) or "OK"
        scanner_rows += (
            f"<tr><td>{esc(str(sd.get('domain', '')))}</td>"
            f"<td>{esc(str(sd.get('tool', '')))}</td>"
            f"<td><strong>{esc(str(sd.get('status', '')))}</strong></td>"
            f"<td>{esc(str(sd.get('exit_code', '')))}</td>"
            f"<td>{esc(str(sd.get('findings_count', 0)))}</td>"
            f"<td>{esc(str(sd.get('duration_seconds', 'N/A')))}</td>"
            f"<td>{esc(errs)}</td></tr>"
        )

    finding_cards = ""
    for f in findings:
        sev = f.get("severity", "INFO")
        color = sev_colors.get(sev, "#64748b")
        stds = ", ".join(f.get("standards") or [])
        code_html = ""
        if (f.get("code_location") or {}).get("snippet"):
            code_html = f"<pre class='code'>{esc(str(f['code_location']['snippet']))}</pre>"
        inst_html = ""
        instances = (f.get("dast_details") or {}).get("instances") or []
        if instances:
            items = "".join(
                f"<li><code>{esc(str(i.get('method', 'GET')))} {esc(str(i.get('uri', '')))}</code>"
                + (f" — param: <code>{esc(str(i['param']))}</code>" if i.get("param") else "")
                + (f" — evidence: <code>{esc(str(i['evidence']))}</code>" if i.get("evidence") else "")
                + "</li>"
                for i in instances[:20]
            )
            inst_html = f"<div><strong>Affected Instances:</strong><ul>{items}</ul></div>"
        refs_html = ""
        if f.get("references"):
            links = " ".join(
                f"<a href='{esc(r)}' target='_blank' rel='noopener'>{esc(r)}</a>"
                for r in f["references"][:6]
            )
            refs_html = f"<div class='meta'><strong>References:</strong> {links}</div>"
        cvss_html = ""
        if f.get("cvss"):
            cvss_html = f"<span class='pill'>CVSS {esc(str(f['cvss'].get('score')))} ({esc(str(f['cvss'].get('source')))})</span>"

        finding_cards += f"""
        <div class="card finding">
          <div class="finding-head">
            <span class="badge" style="background:{color}">{esc(sev)}</span>
            <span class="pill">{esc(str(f.get('domain', '')))}</span>
            <span class="pill">{esc(str(f.get('scanner', '')))}</span>
            {cvss_html}
            <strong>{esc(str(f.get('id', '')))} — {esc(str(f.get('title', '')))}</strong>
          </div>
          <div class="meta"><strong>Rule:</strong> <code>{esc(str(f.get('rule_id', '')))}</code> | <strong>Location:</strong> <code>{esc(str(f.get('location', '')))}</code></div>
          {f"<div class='meta'><strong>Standards:</strong> {esc(stds)}</div>" if stds else ""}
          <p>{esc(str(f.get('description', '')))}</p>
          <p><strong>Remediation:</strong> {esc(str(f.get('remediation', '')))}</p>
          {code_html}
          {inst_html}
          {refs_html}
        </div>
        """

    highlights_html = "".join(f"<li>{esc(h)}</li>" for h in exec_sum.get("highlights", []))
    rem_html = "".join(
        f"<li><strong>[{esc(r['priority'])}] {esc(r['category'])}:</strong> {esc(r['action'])}</li>"
        for r in rem_plan
    )
    rating = s.get("risk_rating", "N/A")
    rating_color = sev_colors.get(rating, "#64748b")
    sec_graph = report.get("security_graph") or build_security_graph_and_threat_score(report)
    threat_score = sec_graph.get("threat_score", 0)
    threat_level = sec_graph.get("threat_level", "MINIMAL")
    threat_color = sev_colors.get(threat_level, "#10b981")
    chains_html = "".join(
        f"<li><span class='badge' style='background:{sev_colors.get(c.get('severity', 'MEDIUM'), '#64748b')}'>{esc(str(c.get('severity')))}</span>"
        f"<strong>{esc(str(c.get('title')))}</strong>: {esc(str(c.get('description')))}</li>"
        for c in (sec_graph.get("attack_chains") or [])
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Security Report - {esc(str(report.get('scan_id', '')))}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:#0b1120; color:#e2e8f0; margin:0; padding:32px; line-height:1.55; }}
    .container {{ max-width:1160px; margin:0 auto; }}
    h1,h2,h3 {{ color:#f8fafc; }}
    code, pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:0.9em; }}
    pre.code {{ background:#020617; border:1px solid #1e293b; border-radius:8px; padding:12px; overflow-x:auto; color:#cbd5e1; }}
    .card {{ background:#111827; border:1px solid #1f2937; border-radius:12px; padding:18px; margin-bottom:16px; }}
    .grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(130px, 1fr)); gap:12px; margin-bottom:20px; }}
    .stat {{ background:#111827; border:1px solid #1f2937; border-radius:10px; padding:14px; text-align:center; }}
    .stat .num {{ font-size:26px; font-weight:700; }}
    .badge {{ display:inline-block; padding:2px 10px; border-radius:999px; color:#fff; font-weight:700; font-size:12px; margin-right:6px; }}
    .pill {{ display:inline-block; padding:2px 8px; border-radius:6px; background:#1e293b; color:#cbd5e1; font-size:12px; margin-right:6px; }}
    table {{ width:100%; border-collapse:collapse; margin-bottom:16px; }}
    th, td {{ border-bottom:1px solid #1f2937; padding:10px; text-align:left; font-size:14px; }}
    th {{ color:#94a3b8; }}
    .meta {{ color:#94a3b8; font-size:13px; margin:6px 0; }}
    a {{ color:#38bdf8; word-break:break-all; }}
    @media print {{ body {{ background:#fff; color:#111; }} .card, .stat {{ background:#fff; border-color:#cbd5e1; }} pre.code {{ background:#f8fafc; color:#111; }} }}
  </style>
</head>
<body>
  <div class="container">
    <h1>Unified DevSecOps Security Report: {esc(str(report.get('app_tag', '')))}</h1>
    <div class="card">
      <div><strong>Scan ID:</strong> <code>{esc(str(report.get('scan_id', '')))}</code> | <strong>Timestamp (UTC):</strong> {esc(str(report.get('timestamp', '')))} | <strong>Risk Rating:</strong> <span class="badge" style="background:{rating_color}">{esc(rating)} ({s.get('risk_score', 0)}/100)</span> | <strong>Threat Score:</strong> <span class="badge" style="background:{threat_color}">{threat_score}/100 ({esc(threat_level)})</span></div>
      <ul>{''.join(target_rows)}</ul>
    </div>
    {f'<div class="card"><h2>Cross-Domain Attack Chains &amp; Correlations</h2><ul>{chains_html}</ul></div>' if chains_html else ''}
    <div class="grid">
      <div class="stat"><div class="num" style="color:#ef4444">{s.get('critical', 0)}</div><div>Critical</div></div>
      <div class="stat"><div class="num" style="color:#f97316">{s.get('high', 0)}</div><div>High</div></div>
      <div class="stat"><div class="num" style="color:#eab308">{s.get('medium', 0)}</div><div>Medium</div></div>
      <div class="stat"><div class="num" style="color:#3b82f6">{s.get('low', 0)}</div><div>Low</div></div>
      <div class="stat"><div class="num" style="color:#94a3b8">{s.get('info', 0)}</div><div>Info</div></div>
      <div class="stat"><div class="num">{s.get('total', 0)}</div><div>Total</div></div>
    </div>
    <div class="card">
      <h2>Executive Summary & Prioritized Remediation</h2>
      <ul>{highlights_html}</ul>
      <ol>{rem_html}</ol>
      <h3>AI Compliance & Remediation Analysis</h3>
      <pre class="code" style="white-space:pre-wrap">{esc(str(report.get('ai_compliance_analysis', '')))}</pre>
    </div>
    <div class="card">
      <h2>Scanner Execution Telemetry</h2>
      <table>
        <thead><tr><th>Domain</th><th>Tool</th><th>Status</th><th>Exit Code</th><th>Findings</th><th>Duration (s)</th><th>Notes</th></tr></thead>
        <tbody>{scanner_rows}</tbody>
      </table>
    </div>
    <h2>Detailed Findings ({len(findings)})</h2>
    {finding_cards if finding_cards else '<div class="card">No security findings detected.</div>'}
  </div>
</body>
</html>"""


@celery_app.task(name="agent.reporting")
def generate_unified_report(scan_results: list[dict], plan: dict) -> dict:
    all_findings = []
    scanner_details = []

    for res in scan_results:
        domain = res["domain"]
        path = res.get("output_file", "")
        if domain == "SAST":
            parsed, telemetry = _parse_semgrep(path)
        elif domain in ("SCA", "CONTAINER"):
            parsed, telemetry = _parse_trivy(path, domain)
        elif domain == "IAC":
            parsed, telemetry = _parse_checkov(path)
        elif domain == "DAST":
            parsed, telemetry = _parse_zap(path)
        else:
            parsed, telemetry = [], {"errors": [f"Unknown domain {domain}"]}

        all_findings.extend(parsed)
        sev_counts = _count_severities(parsed)
        errors = telemetry.get("errors") or []
        exit_code = res.get("exit_code")
        if errors and not parsed and (exit_code == -1 or any("missing" in e.lower() or "failed" in e.lower() or "error" in e.lower() for e in errors)):
            status = "FAILED"
        elif exit_code == -1:
            status = "FAILED"
        elif parsed:
            status = "SUCCEEDED_WITH_FINDINGS"
        else:
            status = "SUCCEEDED"

        scanner_details.append({
            "domain": domain,
            "tool": res.get("tool"),
            "exit_code": exit_code,
            "duration_seconds": res.get("duration_seconds"),
            "status": status,
            "findings_count": len(parsed),
            "severity_breakdown": sev_counts,
            **telemetry,
        })

    # Deduplicate by (domain, rule_id, location)
    seen = set()
    deduped = []
    for item in all_findings:
        key = (item["domain"], item["rule_id"], item["location"])
        if key not in seen:
            seen.add(key)
            deduped.append(item)

    deduped.sort(key=lambda x: SEVERITY_RANK.get(x["severity"], 5))
    for idx, item in enumerate(deduped, 1):
        item["id"] = f"FND-{idx:04d}"

    base_summary = _count_severities(deduped)
    risk_score, risk_rating = _compute_risk_posture(base_summary)
    analytics = _build_detailed_analytics(deduped, scanner_details)
    summary = {
        **base_summary,
        "risk_score": risk_score,
        "risk_rating": risk_rating,
        **analytics,
    }

    exec_summary = _build_deterministic_executive_summary(
        plan["app_tag"], summary, scanner_details
    )

    completed_dt = datetime.now(timezone.utc)
    duration_seconds = None
    if plan.get("started_at"):
        try:
            started_dt = datetime.fromisoformat(plan["started_at"])
            duration_seconds = round((completed_dt - started_dt).total_seconds(), 2)
        except Exception:
            duration_seconds = None

    report = {
        "report_version": "2.0",
        "scan_id": plan["scan_id"],
        "project_id": plan.get("project_id"),
        "app_tag": plan["app_tag"],
        "started_at": plan.get("started_at"),
        "timestamp": completed_dt.isoformat(),
        "duration_seconds": duration_seconds,
        "targets": _sanitize_targets(plan),
        "scanners_executed": plan["scanners_to_run"],
        "scanner_statuses": scan_results,
        "scanner_details": scanner_details,
        "summary": summary,
        "executive_summary": exec_summary,
        "remediation_plan": exec_summary["remediation_plan"],
        "ai_compliance_analysis": "",
        "findings": deduped,
    }

    security_graph = build_security_graph_and_threat_score(report)
    report["security_graph"] = security_graph
    report["summary"]["threat_score"] = security_graph["threat_score"]
    report["summary"]["threat_level"] = security_graph["threat_level"]

    log_scan_event(
        plan["scan_id"],
        f"Generating unified report ({len(deduped)} findings, threat_score={security_graph['threat_score']})",
        stage="reporting",
    )

    ai_analysis, ai_meta = _enrich_with_ai(
        plan["app_tag"],
        report["summary"],
        deduped,
        scanner_details,
        security_graph,
    )
    report["ai_compliance_analysis"] = ai_analysis
    report["ai_metadata"] = ai_meta
    risk_dossier = build_risk_assessment(report)
    report["compliance_summary"] = build_industry_compliance_report(report, dossier=risk_dossier)

    os.makedirs(REPORTS_DIR, exist_ok=True)
    json_path = os.path.join(REPORTS_DIR, f"{plan['scan_id']}_unified.json")
    md_path = os.path.join(REPORTS_DIR, f"{plan['scan_id']}_unified.md")
    vuln_pdf_path = os.path.join(REPORTS_DIR, f"{plan['scan_id']}_vulnerability_report.pdf")
    comp_pdf_path = os.path.join(REPORTS_DIR, f"{plan['scan_id']}_compliance_report.pdf")
    risk_pdf_path = os.path.join(REPORTS_DIR, f"{plan['scan_id']}_risk_report.pdf")

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    _write_markdown_report(report, md_path)

    # Persist encrypted report & normalized vulnerabilities in SQLite DB
    try:
        db.save_report_and_findings(report)
        log_scan_event(
            plan["scan_id"],
            f"Report and {len(deduped)} findings encrypted and stored in database (AI={ai_meta.get('status')})",
            stage="reporting",
        )
    except Exception as exc:
        log_app_event("ERROR", "reporting", "db_save_failed", f"Failed to persist report {plan['scan_id']} to DB: {exc}")

    # Generate PDF reports (Detailed Vulnerability, Industry Compliance, and Risk Governance)
    try:
        with open(vuln_pdf_path, "wb") as f:
            f.write(generate_vulnerability_pdf(report))
        with open(comp_pdf_path, "wb") as f:
            f.write(generate_compliance_pdf(report, dossier=risk_dossier))
        saved_dossier = db.get_risk_assessment(plan["scan_id"]) or risk_dossier
        with open(risk_pdf_path, "wb") as f:
            f.write(generate_risk_pdf(saved_dossier))
    except Exception as exc:
        log_app_event("WARNING", "reporting", "pdf_generation_warning", f"PDF export warning for {plan['scan_id']}: {exc}")

    # Clean up ephemeral workspace & cloned credentials
    shutil.rmtree(plan["workspace"], ignore_errors=True)

    return {
        "status": "COMPLETED",
        "scan_id": plan["scan_id"],
        "json_report": json_path,
        "markdown_report": md_path,
        "vulnerability_pdf": vuln_pdf_path,
        "compliance_pdf": comp_pdf_path,
        "risk_pdf": risk_pdf_path,
        "summary": summary,
    }
