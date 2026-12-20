from collections import defaultdict
import re

SEVERITY_WEIGHT = {
    "CRITICAL": 18,
    "HIGH": 9,
    "MEDIUM": 4,
    "LOW": 1.5,
    "INFO": 0.25,
    "UNKNOWN": 0.5,
}

SEVERITY_RANK = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
    "UNKNOWN": 5,
}


def _normalize_path(raw_path: str | None) -> str:
    if not raw_path:
        return ""
    p = str(raw_path).strip()
    # Strip line/col suffix if passed from location
    p = re.sub(r":L?\d+(?:-L?\d+)?$", "", p)
    for prefix in ("/src/", "src/", "./", "/"):
        if p.startswith(prefix) and len(p) > len(prefix):
            p = p[len(prefix):]
    return p.strip("/")


def _extract_cwes(standards: list[str]) -> list[str]:
    cwes = []
    for s in standards or []:
        m = re.search(r"CWE-\d+", str(s).upper())
        if m and m.group(0) not in cwes:
            cwes.append(m.group(0))
    return cwes


def _extract_cves(finding: dict) -> list[str]:
    cves = set()
    rule_id = str(finding.get("rule_id") or "").upper()
    if rule_id.startswith("CVE-"):
        cves.add(rule_id)
    for s in finding.get("standards") or []:
        m = re.search(r"CVE-\d{4}-\d+", str(s).upper())
        if m:
            cves.add(m.group(0))
    return sorted(cves)


def _extract_owasp(standards: list[str]) -> list[str]:
    cats = []
    for s in standards or []:
        m = re.search(r"A\d{2}:\d{4}", str(s).upper())
        if m and m.group(0) not in cats:
            cats.append(m.group(0))
    return cats


def _threat_level_from_score(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 55:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    if score >= 10:
        return "LOW"
    return "MINIMAL"


def _finding_threat_score(f: dict) -> int:
    sev = str(f.get("severity") or "INFO").upper()
    base = {
        "CRITICAL": 85,
        "HIGH": 65,
        "MEDIUM": 40,
        "LOW": 18,
        "INFO": 5,
        "UNKNOWN": 10,
    }.get(sev, 15)
    cvss_score = (f.get("cvss") or {}).get("score")
    if cvss_score is not None:
        try:
            base = max(base, int(round(float(cvss_score) * 10)))
        except (TypeError, ValueError):
            pass
    if "Secret" in str(f.get("scanner", "")):
        base = max(base, 90)
    return min(100, base)


def build_security_graph_and_threat_score(report: dict) -> dict:
    """
    Correlates SAST, SCA, IaC, Container, and DAST findings into a unified
    security graph and computes a multi-factor Threat Score (0-100).
    """
    app_tag = report.get("app_tag", "application")
    findings = report.get("findings") or []
    scanners_executed = report.get("scanners_executed") or sorted(
        {f.get("domain") for f in findings if f.get("domain")}
    )
    targets = report.get("targets") or {}

    # Index findings for cross-domain correlation
    by_domain: dict[str, list[dict]] = defaultdict(list)
    by_cwe: dict[str, list[dict]] = defaultdict(list)
    by_cve: dict[str, list[dict]] = defaultdict(list)
    by_owasp: dict[str, list[dict]] = defaultdict(list)
    by_package: dict[str, list[dict]] = defaultdict(list)
    by_file: dict[str, list[dict]] = defaultdict(list)

    for idx, f in enumerate(findings):
        f_id = f.get("id") or f"FND-{idx + 1:04d}"
        f["_graph_fid"] = f_id
        dom = str(f.get("domain") or "UNKNOWN").upper()
        by_domain[dom].append(f)

        for cwe in _extract_cwes(f.get("standards") or []):
            by_cwe[cwe].append(f)
        for cve in _extract_cves(f):
            by_cve[cve].append(f)
        for owasp in _extract_owasp(f.get("standards") or []):
            by_owasp[owasp].append(f)

        pkg = f.get("package") or {}
        if pkg.get("name"):
            by_package[str(pkg["name"]).lower()].append(f)

        code_loc = f.get("code_location") or {}
        raw_file = code_loc.get("file") or (pkg.get("target") if pkg else None)
        if not raw_file and dom in ("SAST", "IAC", "SCA"):
            raw_file = f.get("location")
        norm_file = _normalize_path(raw_file)
        if norm_file and dom in ("SAST", "IAC", "SCA"):
            by_file[norm_file].append(f)

    # 1. Compute Cross-Domain Attack Chains & Correlation Links
    attack_chains = []
    correlated_finding_ids = set()
    correlation_edges = []

    # A. Supply Chain Overlap: SCA <-> CONTAINER (same package or same CVE)
    for pkg_name, pkg_findings in by_package.items():
        domains_hit = {f.get("domain") for f in pkg_findings}
        if "SCA" in domains_hit and "CONTAINER" in domains_hit:
            f_ids = [f["_graph_fid"] for f in pkg_findings]
            correlated_finding_ids.update(f_ids)
            top_sev = min(
                (f.get("severity", "INFO") for f in pkg_findings),
                key=lambda s: SEVERITY_RANK.get(s, 5),
            )
            attack_chains.append({
                "id": f"CHAIN-PKG-{pkg_name}",
                "type": "SUPPLY_CHAIN_OVERLAP",
                "title": f"Shared Vulnerable Dependency `{pkg_name}` (SCA ↔ Container)",
                "severity": top_sev,
                "domains": ["SCA", "CONTAINER"],
                "threat_contribution": 8,
                "description": (
                    f"Package `{pkg_name}` has vulnerabilities detected in both source dependencies (SCA) "
                    f"and the built container image (CONTAINER), confirming the vulnerable library ships into runtime."
                ),
                "linked_node_ids": [f"pkg:{pkg_name}", "domain:SCA", "domain:CONTAINER"],
                "linked_finding_ids": f_ids,
            })
            correlation_edges.append({
                "source": "domain:SCA",
                "target": f"pkg:{pkg_name}",
                "type": "cross_domain_link",
                "label": "SCA dependency",
            })
            correlation_edges.append({
                "source": "domain:CONTAINER",
                "target": f"pkg:{pkg_name}",
                "type": "cross_domain_link",
                "label": "Container image ship",
            })

    for cve, cve_findings in by_cve.items():
        domains_hit = sorted({f.get("domain") for f in cve_findings if f.get("domain")})
        if len(domains_hit) >= 2:
            f_ids = [f["_graph_fid"] for f in cve_findings]
            correlated_finding_ids.update(f_ids)
            top_sev = min(
                (f.get("severity", "INFO") for f in cve_findings),
                key=lambda s: SEVERITY_RANK.get(s, 5),
            )
            attack_chains.append({
                "id": f"CHAIN-CVE-{cve}",
                "type": "CROSS_DOMAIN_CVE",
                "title": f"Propagated {cve} across {' & '.join(domains_hit)}",
                "severity": top_sev,
                "domains": domains_hit,
                "threat_contribution": 7,
                "description": f"{cve} appears across multiple layers ({', '.join(domains_hit)}), increasing blast radius.",
                "linked_node_ids": [f"cve:{cve}"] + [f"domain:{d}" for d in domains_hit],
                "linked_finding_ids": f_ids,
            })

    # B. Container Hardening & Runtime Exposure: IAC <-> CONTAINER
    iac_findings = by_domain.get("IAC", [])
    container_findings = by_domain.get("CONTAINER", [])
    if iac_findings and container_findings:
        iac_ids = [f["_graph_fid"] for f in iac_findings[:10]]
        cnt_ids = [f["_graph_fid"] for f in container_findings[:10]]
        correlated_finding_ids.update(iac_ids + cnt_ids)
        docker_iac = [
            f for f in iac_findings
            if "docker" in str(f.get("location", "")).lower()
            or (f.get("iac_details") or {}).get("check_type") == "dockerfile"
        ]
        target_label = "Dockerfile / Container IaC" if docker_iac else "Infrastructure as Code"
        img_name = (targets.get("docker") or {}).get("image") or "container-image"
        attack_chains.append({
            "id": "CHAIN-IAC-CONTAINER",
            "type": "CONTAINER_BLAST_RADIUS",
            "title": f"{target_label} Misconfiguration + Container CVEs (IaC ↔ Container)",
            "severity": min(
                (f.get("severity", "MEDIUM") for f in iac_findings + container_findings),
                key=lambda s: SEVERITY_RANK.get(s, 5),
            ),
            "domains": ["IAC", "CONTAINER"],
            "threat_contribution": 8,
            "description": (
                f"{len(iac_findings)} IaC hardening gap(s) paired with {len(container_findings)} container vulnerability(ies) "
                f"in `{img_name}` weaken runtime isolation and amplify privilege escalation risk."
            ),
            "linked_node_ids": ["domain:IAC", "domain:CONTAINER", f"image:{img_name}"],
            "linked_finding_ids": iac_ids + cnt_ids,
        })
        correlation_edges.append({
            "source": "domain:IAC",
            "target": f"image:{img_name}",
            "type": "cross_domain_link",
            "label": "weakens runtime posture",
        })

    # C. Shared File / Artifact across SAST, SCA (Secrets), IAC
    for norm_file, file_findings in by_file.items():
        domains_hit = sorted({f.get("domain") for f in file_findings if f.get("domain")})
        if len(domains_hit) >= 2:
            f_ids = [f["_graph_fid"] for f in file_findings]
            correlated_finding_ids.update(f_ids)
            top_sev = min(
                (f.get("severity", "INFO") for f in file_findings),
                key=lambda s: SEVERITY_RANK.get(s, 5),
            )
            attack_chains.append({
                "id": f"CHAIN-FILE-{norm_file}",
                "type": "SHARED_ASSET_HOTSPOT",
                "title": f"Multi-Domain Hotspot `{norm_file}` ({' ↔ '.join(domains_hit)})",
                "severity": top_sev,
                "domains": domains_hit,
                "threat_contribution": 6,
                "description": f"File `{norm_file}` is flagged concurrently by {', '.join(domains_hit)}, creating a concentrated risk hotspot.",
                "linked_node_ids": [f"file:{norm_file}"] + [f"domain:{d}" for d in domains_hit],
                "linked_finding_ids": f_ids,
            })

    # D. Shared CWE / OWASP across Domains (e.g., SAST <-> SCA or SAST <-> DAST or IAC <-> SAST)
    for cwe, cwe_findings in by_cwe.items():
        domains_hit = sorted({f.get("domain") for f in cwe_findings if f.get("domain")})
        if len(domains_hit) >= 2:
            f_ids = [f["_graph_fid"] for f in cwe_findings]
            correlated_finding_ids.update(f_ids)
            top_sev = min(
                (f.get("severity", "INFO") for f in cwe_findings),
                key=lambda s: SEVERITY_RANK.get(s, 5),
            )
            attack_chains.append({
                "id": f"CHAIN-CWE-{cwe}",
                "type": "SHARED_WEAKNESS",
                "title": f"Shared Weakness {cwe} ({' ↔ '.join(domains_hit)})",
                "severity": top_sev,
                "domains": domains_hit,
                "threat_contribution": 5,
                "description": f"{cwe} was independently identified across {', '.join(domains_hit)}.",
                "linked_node_ids": [f"cwe:{cwe}"] + [f"domain:{d}" for d in domains_hit],
                "linked_finding_ids": f_ids,
            })

    # E. Code / Config / Dependency to Runtime Web Exposure (SAST/SCA/IAC -> DAST)
    dast_findings = by_domain.get("DAST", [])
    static_domains = [d for d in ("SAST", "SCA", "IAC") if by_domain.get(d)]
    if dast_findings and static_domains:
        dast_ids = [f["_graph_fid"] for f in dast_findings[:8]]
        static_ids = [f["_graph_fid"] for d in static_domains for f in by_domain[d][:5]]
        correlated_finding_ids.update(dast_ids + static_ids)
        attack_chains.append({
            "id": "CHAIN-STATIC-TO-DAST",
            "type": "CODE_TO_RUNTIME_EXPOSURE",
            "title": f"Static Risk ({', '.join(static_domains)}) + Live Web Exposure (DAST)",
            "severity": min(
                (f.get("severity", "MEDIUM") for f in dast_findings),
                key=lambda s: SEVERITY_RANK.get(s, 5),
            ),
            "domains": static_domains + ["DAST"],
            "threat_contribution": 7,
            "description": (
                f"Static issues in {', '.join(static_domains)} coexist with {len(dast_findings)} live HTTP/runtime alerts in DAST, "
                "exposing weaknesses to external requests."
            ),
            "linked_node_ids": [f"domain:{d}" for d in static_domains] + ["domain:DAST"],
            "linked_finding_ids": dast_ids + static_ids,
        })

    # F. Code + Secret / Dependency Compounding inside Repo (SAST <-> SCA)
    if by_domain.get("SAST") and by_domain.get("SCA") and not any(
        c["type"] in ("SUPPLY_CHAIN_OVERLAP", "SHARED_ASSET_HOTSPOT", "SHARED_WEAKNESS")
        and set(c["domains"]) >= {"SAST", "SCA"}
        for c in attack_chains
    ):
        sast_ids = [f["_graph_fid"] for f in by_domain["SAST"][:5]]
        sca_ids = [f["_graph_fid"] for f in by_domain["SCA"][:5]]
        correlated_finding_ids.update(sast_ids + sca_ids)
        secrets_cnt = sum(1 for f in by_domain["SCA"] if "Secret" in str(f.get("scanner", "")))
        attack_chains.append({
            "id": "CHAIN-SAST-SCA",
            "type": "CODE_AND_DEPENDENCY_RISK",
            "title": "Application Code Risks + Vulnerable Dependencies/Secrets (SAST ↔ SCA)",
            "severity": min(
                (f.get("severity", "MEDIUM") for f in by_domain["SAST"] + by_domain["SCA"]),
                key=lambda s: SEVERITY_RANK.get(s, 5),
            ),
            "domains": ["SAST", "SCA"],
            "threat_contribution": 6 if secrets_cnt else 4,
            "description": (
                f"{len(by_domain['SAST'])} SAST code issue(s) paired with {len(by_domain['SCA'])} SCA finding(s)"
                + (f" (including {secrets_cnt} exposed secret(s))" if secrets_cnt else "")
                + " within the same repository."
            ),
            "linked_node_ids": ["domain:SAST", "domain:SCA"],
            "linked_finding_ids": sast_ids + sca_ids,
        })

    # 2. Multi-Factor Threat Score (0 - 100)
    raw_sev_pts = sum(SEVERITY_WEIGHT.get(str(f.get("severity", "INFO")).upper(), 0.5) for f in findings)
    max_cvss = 0.0
    unpatched_high = 0
    secrets_count = 0
    for f in findings:
        cvss_score = (f.get("cvss") or {}).get("score")
        if cvss_score is not None:
            try:
                max_cvss = max(max_cvss, float(cvss_score))
            except (TypeError, ValueError):
                pass
        pkg = f.get("package") or {}
        if pkg.get("name") and not pkg.get("fixed_version") and f.get("severity") in ("CRITICAL", "HIGH"):
            unpatched_high += 1
        if "Secret" in str(f.get("scanner", "")):
            secrets_count += 1

    severity_exposure = min(45, round(raw_sev_pts * 0.75 + (max_cvss * 1.1 if max_cvss > 0 else 0)))

    exploitability_pts = 0
    if secrets_count:
        exploitability_pts += min(12, secrets_count * 6)
    if dast_findings:
        exploitability_pts += min(6, len(dast_findings) * 2)
    high_conf_sast = sum(
        1 for f in by_domain.get("SAST", [])
        if str(f.get("confidence", "")).upper() == "HIGH" or f.get("severity") in ("CRITICAL", "HIGH")
    )
    if high_conf_sast:
        exploitability_pts += min(6, high_conf_sast * 2)
    exploitability_and_secrets = min(20, exploitability_pts)

    domains_with_findings = [d for d, lst in by_domain.items() if lst]
    chain_pts = sum(c["threat_contribution"] for c in attack_chains)
    multi_domain_bonus = max(0, (len(domains_with_findings) - 1) * 3)
    cross_domain_correlation = min(25, chain_pts + multi_domain_bonus) if findings else 0

    friction_pts = min(6, unpatched_high * 3) + (4 if len(findings) >= 15 else (2 if len(findings) >= 5 else 0))
    remediation_friction = min(10, friction_pts) if findings else 0

    threat_score = min(
        100,
        severity_exposure + exploitability_and_secrets + cross_domain_correlation + remediation_friction,
    )
    threat_level = _threat_level_from_score(threat_score)

    domain_threat_scores = {}
    for dom in sorted(set(scanners_executed) | set(by_domain.keys())):
        dom_findings = by_domain.get(dom, [])
        if not dom_findings:
            domain_threat_scores[dom] = 0
        else:
            dom_pts = sum(SEVERITY_WEIGHT.get(str(f.get("severity", "INFO")).upper(), 0.5) for f in dom_findings)
            domain_threat_scores[dom] = min(100, round(dom_pts * 2.2))

    # 3. Build Graph Nodes & Edges (capped cleanly for interactive visualization)
    nodes_map: dict[str, dict] = {}
    edges_map: dict[tuple[str, str, str], dict] = {}

    def add_node(node_id: str, label: str, ntype: str, threat: int = 0, severity: str = "INFO", meta: dict | None = None):
        if node_id not in nodes_map:
            nodes_map[node_id] = {
                "id": node_id,
                "label": label,
                "type": ntype,
                "threat_score": threat,
                "severity": severity,
                "metadata": meta or {},
            }
        else:
            nodes_map[node_id]["threat_score"] = max(nodes_map[node_id]["threat_score"], threat)
            if SEVERITY_RANK.get(severity, 5) < SEVERITY_RANK.get(nodes_map[node_id]["severity"], 5):
                nodes_map[node_id]["severity"] = severity

    def add_edge(source: str, target: str, etype: str, label: str = ""):
        if source == target:
            return
        key = (source, target, etype)
        if key not in edges_map:
            edges_map[key] = {
                "source": source,
                "target": target,
                "type": etype,
                "label": label,
            }

    root_id = f"project:{app_tag}"
    add_node(
        root_id,
        app_tag,
        "project",
        threat=threat_score,
        severity=threat_level if threat_level != "MINIMAL" else "LOW",
        meta={"scanners": scanners_executed, "total_findings": len(findings)},
    )

    for dom in sorted(set(scanners_executed) | set(by_domain.keys())):
        dom_id = f"domain:{dom}"
        dom_f = by_domain.get(dom, [])
        dom_sev = (
            min((f.get("severity", "INFO") for f in dom_f), key=lambda s: SEVERITY_RANK.get(s, 5))
            if dom_f
            else "INFO"
        )
        add_node(
            dom_id,
            dom,
            "domain",
            threat=domain_threat_scores.get(dom, 0),
            severity=dom_sev,
            meta={"findings_count": len(dom_f)},
        )
        add_edge(root_id, dom_id, "scans", f"{len(dom_f)} findings")

    # Prioritize correlated findings + highest severity findings for clean graph layout
    prioritized_findings = sorted(
        findings,
        key=lambda f: (
            0 if f["_graph_fid"] in correlated_finding_ids else 1,
            SEVERITY_RANK.get(f.get("severity", "INFO"), 5),
        ),
    )[:55]

    for f in prioritized_findings:
        f_id = f["_graph_fid"]
        dom = str(f.get("domain") or "UNKNOWN").upper()
        dom_id = f"domain:{dom}"
        f_sev = str(f.get("severity") or "INFO").upper()
        f_threat = _finding_threat_score(f)

        # Determine primary asset node
        pkg = f.get("package") or {}
        code_loc = f.get("code_location") or {}
        iac_det = f.get("iac_details") or {}
        dast_det = f.get("dast_details") or {}

        if pkg.get("name"):
            pkg_key = str(pkg["name"]).lower()
            asset_id = f"pkg:{pkg_key}"
            asset_label = f"{pkg['name']}"
            asset_kind = "package"
        elif dom == "CONTAINER":
            img_name = (targets.get("docker") or {}).get("image") or "container-image"
            asset_id = f"image:{img_name}"
            asset_label = img_name
            asset_kind = "container_image"
        elif code_loc.get("file"):
            nf = _normalize_path(code_loc["file"]) or str(code_loc["file"])
            asset_id = f"file:{nf}"
            asset_label = nf
            asset_kind = "file"
        elif iac_det.get("resource"):
            res_name = str(iac_det["resource"])
            asset_id = f"iac:{res_name}"
            asset_label = res_name
            asset_kind = "iac_resource"
        elif dast_det.get("site"):
            site_name = str(dast_det["site"])
            asset_id = f"web:{site_name}"
            asset_label = site_name
            asset_kind = "web_endpoint"
        else:
            norm_loc = _normalize_path(f.get("location")) or str(f.get("location", "target"))
            asset_id = f"asset:{norm_loc[:60]}"
            asset_label = norm_loc[:45]
            asset_kind = "asset"

        add_node(
            asset_id,
            asset_label,
            "asset",
            threat=f_threat,
            severity=f_sev,
            meta={"asset_kind": asset_kind, "location": f.get("location")},
        )
        add_edge(dom_id, asset_id, "affects_asset", asset_kind)

        finding_node_id = f"finding:{f_id}"
        add_node(
            finding_node_id,
            f"{f_id}: {str(f.get('title', f.get('rule_id', '')))[:48]}",
            "finding",
            threat=f_threat,
            severity=f_sev,
            meta={
                "finding_id": f_id,
                "domain": dom,
                "scanner": f.get("scanner"),
                "rule_id": f.get("rule_id"),
                "location": f.get("location"),
                "description": f.get("description"),
                "remediation": f.get("remediation"),
            },
        )
        add_edge(asset_id, finding_node_id, "has_finding", f_sev)

        # Link to container image node if container package finding
        if dom == "CONTAINER" and pkg.get("name"):
            img_name = (targets.get("docker") or {}).get("image") or "container-image"
            img_node_id = f"image:{img_name}"
            add_node(img_node_id, img_name, "asset", threat=f_threat, severity=f_sev, meta={"asset_kind": "container_image"})
            add_edge(dom_id, img_node_id, "affects_asset", "image")
            add_edge(img_node_id, asset_id, "contains_package", pkg.get("installed_version") or "")

        # Link CWE / CVE hubs (when shared or high/critical)
        for cwe in _extract_cwes(f.get("standards") or []):
            if len(by_cwe[cwe]) >= 2 or f_sev in ("CRITICAL", "HIGH"):
                cwe_id = f"cwe:{cwe}"
                add_node(cwe_id, cwe, "weakness", threat=f_threat, severity=f_sev, meta={"weakness_type": "CWE", "count": len(by_cwe[cwe])})
                add_edge(finding_node_id, cwe_id, "mapped_weakness", "CWE")

        for cve in _extract_cves(f):
            if len(by_cve[cve]) >= 2 or f_sev in ("CRITICAL", "HIGH"):
                cve_id = f"cve:{cve}"
                add_node(cve_id, cve, "weakness", threat=f_threat, severity=f_sev, meta={"weakness_type": "CVE", "count": len(by_cve[cve])})
                add_edge(finding_node_id, cve_id, "mapped_weakness", "CVE")

    # Add explicit correlation edges
    for ce in correlation_edges:
        if ce["source"] in nodes_map and ce["target"] in nodes_map:
            add_edge(ce["source"], ce["target"], ce["type"], ce["label"])

    for chain in attack_chains:
        l_nodes = [nid for nid in chain.get("linked_node_ids", []) if nid in nodes_map]
        for i in range(len(l_nodes) - 1):
            add_edge(l_nodes[i], l_nodes[i + 1], "cross_domain_link", chain["type"])

    # Clean up temporary internal key on findings
    for f in findings:
        f.pop("_graph_fid", None)

    return {
        "threat_score": threat_score,
        "threat_level": threat_level,
        "score_breakdown": {
            "severity_exposure": severity_exposure,
            "exploitability_and_secrets": exploitability_and_secrets,
            "cross_domain_correlation": cross_domain_correlation,
            "remediation_friction": remediation_friction,
        },
        "domain_threat_scores": domain_threat_scores,
        "attack_chains": attack_chains,
        "graph": {
            "nodes": list(nodes_map.values()),
            "edges": list(edges_map.values()),
            "stats": {
                "total_nodes": len(nodes_map),
                "total_edges": len(edges_map),
                "cross_domain_chains": len(attack_chains),
                "correlated_findings": len(correlated_finding_ids),
            },
        },
    }
