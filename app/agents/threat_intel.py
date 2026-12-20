import csv
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import io
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

from app.agents.security_graph import SEVERITY_RANK, _extract_cwes, _extract_cves

CISA_KEV_URL = os.getenv(
    "CISA_KEV_URL",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
)
NVD_CVE_API_URL = os.getenv(
    "NVD_CVE_API_URL",
    "https://services.nvd.nist.gov/rest/json/cves/2.0",
)
OSV_QUERYBATCH_URL = os.getenv(
    "OSV_QUERYBATCH_URL",
    "https://api.osv.dev/v1/querybatch",
)
OSV_VULN_URL = os.getenv(
    "OSV_VULN_URL",
    "https://api.osv.dev/v1/vulns",
)
FIRST_EPSS_URL = os.getenv(
    "FIRST_EPSS_URL",
    "https://api.first.org/data/v1/epss",
)

OSV_ECOSYSTEM_MAP = {
    "pip": "PyPI",
    "pypi": "PyPI",
    "poetry": "PyPI",
    "npm": "npm",
    "yarn": "npm",
    "pnpm": "npm",
    "gomod": "Go",
    "go": "Go",
    "cargo": "crates.io",
    "maven": "Maven",
    "gradle": "Maven",
    "nuget": "NuGet",
    "composer": "Packagist",
    "bundler": "RubyGems",
    "alpine": "Alpine",
    "debian": "Debian",
    "ubuntu": "Ubuntu",
}

ZERO_DAY_KEYWORDS = (
    "zero-day",
    "zero day",
    "0-day",
    "actively exploited",
    "in the wild",
    "exploitation in the wild",
    "unpatched",
    "under active exploitation",
)


def _http_get_json(url: str, timeout: float = 12.0, headers: dict | None = None) -> dict | list:
    req_headers = {
        "User-Agent": "EdamaSecurity-ThreatIntel/3.0",
        "Accept": "application/json",
    }
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _http_post_json(url: str, payload: dict, timeout: float = 12.0) -> dict:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "User-Agent": "EdamaSecurity-ThreatIntel/3.0",
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _severity_from_cvss(score: float | None, is_kev: bool = False) -> str:
    if score is not None:
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        return "LOW"
    return "HIGH" if is_kev else "MEDIUM"


def _is_recent_iso(iso_str: str | None, days: int = 14) -> bool:
    if not iso_str:
        return False
    try:
        dt = datetime.fromisoformat(str(iso_str).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt) <= timedelta(days=days)
    except Exception:
        return False


def _parse_cisa_kev_entry(item: dict) -> dict:
    cve_id = str(item.get("cveID") or "").strip().upper()
    desc = str(item.get("shortDescription") or "").strip()
    notes = str(item.get("notes") or "").strip()
    vendor = str(item.get("vendorProject") or "").strip()
    product = str(item.get("product") or "").strip()
    cwes = [str(c).upper() for c in (item.get("cwes") or []) if c]
    ransomware = str(item.get("knownRansomwareCampaignUse") or "Unknown")

    refs = []
    if notes:
        refs.extend(re.findall(r"https?://[^\s;,]+", notes))
    if cve_id:
        refs.append(f"https://nvd.nist.gov/vuln/detail/{cve_id}")

    return {
        "intel_id": cve_id or f"KEV-{item.get('vulnerabilityName', 'unknown')[:32]}",
        "cve_id": cve_id or None,
        "source": "CISA-KEV",
        "sources": ["CISA-KEV"],
        "title": item.get("vulnerabilityName") or f"{vendor} {product} Active Vulnerability",
        "description": desc,
        "vendor": vendor,
        "product": product,
        "affected_packages": [product.lower()] if product else [],
        "severity": "CRITICAL" if ransomware.lower() == "known" else "HIGH",
        "cvss_score": None,
        "epss_score": None,
        "is_kev": True,
        "is_zero_day": True,
        "zero_day_reason": "CISA Known Exploited Vulnerability (Active exploitation in the wild)",
        "ransomware_use": ransomware,
        "published_at": item.get("dateAdded"),
        "due_date": item.get("dueDate"),
        "required_action": item.get("requiredAction") or "Apply vendor patches immediately per CISA BOD 22-01.",
        "cwes": cwes,
        "references": list(dict.fromkeys(refs))[:8],
    }


def _parse_nvd_cve_item(wrapper: dict) -> dict | None:
    cve = wrapper.get("cve") or {}
    cve_id = str(cve.get("id") or "").strip().upper()
    if not cve_id:
        return None

    descs = cve.get("descriptions") or []
    desc_en = next((d.get("value") for d in descs if d.get("lang") == "en"), "") or (
        descs[0].get("value", "") if descs else ""
    )

    cvss_score = None
    cvss_vector = None
    metrics = cve.get("metrics") or {}
    for mkey in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        mlist = metrics.get(mkey) or []
        if mlist and isinstance(mlist, list):
            cdata = mlist[0].get("cvssData") or {}
            if cdata.get("baseScore") is not None:
                cvss_score = float(cdata["baseScore"])
                cvss_vector = cdata.get("vectorString")
                break

    cwes = []
    for w in cve.get("weaknesses") or []:
        for wd in w.get("description") or []:
            val = str(wd.get("value") or "").upper()
            if val.startswith("CWE-") and val not in cwes:
                cwes.append(val)

    vendors = set()
    products = set()
    for cfg in cve.get("configurations") or []:
        for node in cfg.get("nodes") or []:
            for cm in node.get("cpeMatch") or []:
                crit = str(cm.get("criteria") or "")
                parts = crit.split(":")
                if len(parts) >= 5:
                    if parts[3] and parts[3] != "*":
                        vendors.add(parts[3].replace("_", " "))
                    if parts[4] and parts[4] != "*":
                        products.add(parts[4].lower())

    refs = [str(r.get("url")) for r in (cve.get("references") or []) if r.get("url")][:8]
    if f"https://nvd.nist.gov/vuln/detail/{cve_id}" not in refs:
        refs.insert(0, f"https://nvd.nist.gov/vuln/detail/{cve_id}")

    pub = cve.get("published")
    desc_lower = desc_en.lower()
    has_zd_kw = any(kw in desc_lower for kw in ZERO_DAY_KEYWORDS)
    recent_high = _is_recent_iso(pub, days=14) and (cvss_score is not None and cvss_score >= 7.0)
    is_zero_day = has_zd_kw or recent_high
    zd_reason = (
        "Mentions active exploitation / zero-day indicators"
        if has_zd_kw
        else ("Newly disclosed high-severity CVE (last 14 days)" if recent_high else "")
    )

    vendor_str = ", ".join(sorted(vendors)[:3]) or "NVD Advisory"
    prod_list = sorted(products)[:8]
    title_prod = ", ".join(prod_list[:3]) if prod_list else cve_id

    return {
        "intel_id": cve_id,
        "cve_id": cve_id,
        "source": "NVD-RECENT",
        "sources": ["NVD-RECENT"],
        "title": f"{cve_id}: {title_prod}" if prod_list else f"{cve_id}: {desc_en[:90]}",
        "description": desc_en,
        "vendor": vendor_str,
        "product": ", ".join(prod_list[:4]),
        "affected_packages": prod_list,
        "severity": _severity_from_cvss(cvss_score),
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "epss_score": None,
        "is_kev": False,
        "is_zero_day": is_zero_day,
        "zero_day_reason": zd_reason,
        "published_at": pub,
        "required_action": "Review vendor advisory, upgrade affected software, or apply compensating WAF/runtime controls.",
        "cwes": cwes,
        "references": refs,
    }


def fetch_cisa_kev(limit: int = 120, scan_cves: set[str] | None = None, timeout: float = 12.0) -> tuple[list[dict], str | None]:
    try:
        data = _http_get_json(CISA_KEV_URL, timeout=timeout)
        vulns = data.get("vulnerabilities") or []
        vulns_sorted = sorted(vulns, key=lambda x: str(x.get("dateAdded") or ""), reverse=True)
        selected = []
        seen = set()
        for item in vulns_sorted[:limit]:
            parsed = _parse_cisa_kev_entry(item)
            selected.append(parsed)
            seen.add(parsed["intel_id"])
        if scan_cves:
            for item in vulns_sorted:
                cid = str(item.get("cveID") or "").strip().upper()
                if cid in scan_cves and cid not in seen:
                    selected.append(_parse_cisa_kev_entry(item))
                    seen.add(cid)
        return selected, None
    except Exception as exc:
        return [], f"CISA KEV sync warning: {exc}"


def fetch_nvd_recent(days_back: int = 14, keyword: str | None = None, cve_id: str | None = None, timeout: float = 12.0) -> tuple[list[dict], str | None]:
    try:
        params: dict[str, str] = {"resultsPerPage": "80"}
        if cve_id:
            params["cveId"] = cve_id.strip().upper()
        elif keyword:
            params["keywordSearch"] = keyword.strip()
        else:
            now = datetime.now(timezone.utc)
            start = now - timedelta(days=max(1, min(days_back, 60)))
            params["pubStartDate"] = start.strftime("%Y-%m-%dT%H:%M:%SZ")
            params["pubEndDate"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")

        url = f"{NVD_CVE_API_URL}?{urllib.parse.urlencode(params)}"
        nvd_key = os.getenv("NVD_API_KEY", "").strip()
        headers = {"apiKey": nvd_key} if nvd_key else None
        data = _http_get_json(url, timeout=timeout, headers=headers)
        items = []
        for w in data.get("vulnerabilities") or []:
            parsed = _parse_nvd_cve_item(w)
            if parsed:
                items.append(parsed)
        items.sort(key=lambda x: str(x.get("published_at") or ""), reverse=True)
        return items, None
    except Exception as exc:
        return [], f"NVD CVE API warning: {exc}"


def fetch_osv_for_packages(packages: list[dict], timeout: float = 12.0) -> tuple[list[dict], str | None]:
    """Queries OSV.dev in batch for packages discovered across scan findings."""
    if not packages:
        return [], None
    queries = []
    pkg_meta = []
    seen = set()
    for p in packages[:80]:
        name = str(p.get("name") or "").strip()
        ver = str(p.get("installed_version") or "").strip()
        eco_raw = str(p.get("ecosystem") or "").strip().lower()
        eco = OSV_ECOSYSTEM_MAP.get(eco_raw)
        if not name:
            continue
        key = (name.lower(), ver, eco or "")
        if key in seen:
            continue
        seen.add(key)
        pkg_obj: dict = {"name": name}
        if eco:
            pkg_obj["ecosystem"] = eco
        q: dict = {"package": pkg_obj}
        if ver and ver != "unknown":
            q["version"] = ver
        queries.append(q)
        pkg_meta.append({"name": name, "version": ver, "ecosystem": eco or eco_raw or "generic"})

    if not queries:
        return [], None

    try:
        resp = _http_post_json(OSV_QUERYBATCH_URL, {"queries": queries}, timeout=timeout)
        results = resp.get("results") or []
        vuln_ids_to_pkg: dict[str, list[dict]] = defaultdict(list)
        for idx, res in enumerate(results):
            for v in (res.get("vulns") or [])[:5]:
                vid = v.get("id")
                if vid and idx < len(pkg_meta):
                    vuln_ids_to_pkg[vid].append(pkg_meta[idx])

        entries = []
        for vid in list(vuln_ids_to_pkg.keys())[:25]:
            try:
                vdata = _http_get_json(f"{OSV_VULN_URL}/{urllib.parse.quote(vid)}", timeout=6.0)
            except Exception:
                continue
            aliases = [str(a).upper() for a in (vdata.get("aliases") or [])]
            cve_id = next((a for a in aliases if a.startswith("CVE-")), vid if vid.startswith("CVE-") else None)
            intel_id = cve_id or vid
            summary_txt = vdata.get("summary") or f"OSV Advisory {vid}"
            details_txt = vdata.get("details") or summary_txt
            affected_pkgs = sorted({pm["name"].lower() for pm in vuln_ids_to_pkg[vid]})

            has_fix = False
            for aff in vdata.get("affected") or []:
                for rng in aff.get("ranges") or []:
                    if any(ev.get("fixed") for ev in (rng.get("events") or [])):
                        has_fix = True
                        break

            cwes = []
            for c in ((vdata.get("database_specific") or {}).get("cwe_ids") or []):
                cwes.append(str(c).upper())

            refs = [str(r.get("url")) for r in (vdata.get("references") or []) if r.get("url")][:6]
            pub = vdata.get("published")
            is_zd = (not has_fix) or _is_recent_iso(pub, days=21)

            entries.append({
                "intel_id": intel_id,
                "cve_id": cve_id,
                "source": "OSV-LIVE",
                "sources": ["OSV-LIVE"],
                "title": f"{intel_id}: {summary_txt[:120]}",
                "description": details_txt[:1200],
                "vendor": vuln_ids_to_pkg[vid][0]["ecosystem"],
                "product": ", ".join(affected_pkgs),
                "affected_packages": affected_pkgs,
                "severity": "HIGH" if not has_fix else "MEDIUM",
                "cvss_score": None,
                "epss_score": None,
                "is_kev": False,
                "is_zero_day": is_zd,
                "zero_day_reason": "No upstream fix published on OSV.dev" if not has_fix else "Newly published OSV dependency advisory",
                "published_at": pub,
                "required_action": (
                    f"Upgrade package(s) {', '.join(affected_pkgs)} to a patched release."
                    if has_fix
                    else f"No patched version yet for {', '.join(affected_pkgs)}; apply mitigation or pin/replace dependency."
                ),
                "cwes": cwes,
                "references": refs,
            })
        return entries, None
    except Exception as exc:
        return [], f"OSV.dev live query warning: {exc}"


def enrich_with_epss(entries: list[dict], timeout: float = 8.0) -> None:
    cve_ids = [e["cve_id"] for e in entries if e.get("cve_id") and str(e["cve_id"]).startswith("CVE-")][:40]
    if not cve_ids:
        return
    try:
        url = f"{FIRST_EPSS_URL}?cve={urllib.parse.quote(','.join(cve_ids))}"
        data = _http_get_json(url, timeout=timeout)
        epss_map = {}
        for row in data.get("data") or []:
            cid = str(row.get("cve") or "").upper()
            if cid and row.get("epss") is not None:
                epss_map[cid] = {
                    "epss": round(float(row["epss"]), 4),
                    "percentile": round(float(row.get("percentile") or 0), 4),
                }
        for e in entries:
            cid = e.get("cve_id")
            if cid and cid in epss_map:
                e["epss_score"] = epss_map[cid]["epss"]
                e["epss_percentile"] = epss_map[cid]["percentile"]
                if epss_map[cid]["epss"] >= 0.25 and not e.get("is_zero_day"):
                    e["is_zero_day"] = True
                    e["zero_day_reason"] = f"High live EPSS exploit probability ({round(epss_map[cid]['epss'] * 100, 1)}%)"
    except Exception:
        pass


def merge_intel_entries(existing: list[dict], incoming: list[dict]) -> list[dict]:
    by_id: dict[str, dict] = {}
    for item in existing + incoming:
        iid = item.get("intel_id")
        if not iid:
            continue
        if iid not in by_id:
            by_id[iid] = {**item, "sources": list(dict.fromkeys(item.get("sources") or [item.get("source") or "UNKNOWN"]))}
        else:
            cur = by_id[iid]
            merged_sources = list(dict.fromkeys((cur.get("sources") or []) + (item.get("sources") or [item.get("source") or "UNKNOWN"])))
            cur["sources"] = merged_sources
            if item.get("is_kev"):
                cur["is_kev"] = True
                cur["source"] = "CISA-KEV"
            if item.get("is_zero_day"):
                cur["is_zero_day"] = True
                cur["zero_day_reason"] = item.get("zero_day_reason") or cur.get("zero_day_reason")
            if item.get("cvss_score") is not None and (cur.get("cvss_score") is None or item["cvss_score"] > cur["cvss_score"]):
                cur["cvss_score"] = item["cvss_score"]
                cur["severity"] = item.get("severity") or cur.get("severity")
            if item.get("epss_score") is not None:
                cur["epss_score"] = item["epss_score"]
            if item.get("cwes"):
                cur["cwes"] = list(dict.fromkeys((cur.get("cwes") or []) + item["cwes"]))
            if item.get("affected_packages"):
                cur["affected_packages"] = list(dict.fromkeys((cur.get("affected_packages") or []) + item["affected_packages"]))
            if item.get("references"):
                cur["references"] = list(dict.fromkeys((cur.get("references") or []) + item["references"]))[:10]
            if item.get("required_action") and len(str(item["required_action"])) > len(str(cur.get("required_action") or "")):
                cur["required_action"] = item["required_action"]
            if SEVERITY_RANK.get(item.get("severity", "INFO"), 5) < SEVERITY_RANK.get(cur.get("severity", "INFO"), 5):
                cur["severity"] = item["severity"]
    return list(by_id.values())


def extract_scan_inventory(vulns: list[dict], projects: list[dict] | None = None, reports: list[dict] | None = None) -> dict:
    """Builds fast lookup indexes over all application scan results for threat intel correlation."""
    cves: dict[str, list[dict]] = defaultdict(list)
    cwes: dict[str, list[dict]] = defaultdict(list)
    packages: dict[str, list[dict]] = defaultdict(list)
    unique_pkg_specs: list[dict] = []
    tech_tokens: dict[str, list[dict]] = defaultdict(list)

    for v in vulns:
        for c in _extract_cves(v):
            cves[c].append(v)
        for w in _extract_cwes(v.get("standards") or []):
            cwes[w].append(v)
        pkg = v.get("package") or {}
        if pkg.get("name"):
            pname = str(pkg["name"]).strip().lower()
            packages[pname].append(v)
            unique_pkg_specs.append({
                "name": pkg["name"],
                "installed_version": pkg.get("installed_version"),
                "ecosystem": pkg.get("ecosystem"),
            })
        # Extract stack tokens from location / title / domain / target
        loc_text = " ".join(str(x or "") for x in (v.get("location"), v.get("title"), (pkg.get("ecosystem") or ""))).lower()
        for tok in re.findall(r"[a-z][a-z0-9_-]{3,24}", loc_text):
            if tok not in ("http", "https", "main", "json", "yaml", "file", "line", "high", "medium", "critical", "error", "warning"):
                tech_tokens[tok].append(v)

    for p in projects or []:
        t = p.get("targets") or {}
        img = str(t.get("docker_image") or "").lower()
        if img:
            base_img = img.split("/")[-1].split(":")[0]
            if len(base_img) >= 3:
                tech_tokens[base_img].append({"app_tag": p.get("app_tag"), "project_id": p.get("project_id"), "location": img, "title": f"Container image {img}", "domain": "CONTAINER"})

    return {
        "by_cve": cves,
        "by_cwe": cwes,
        "by_package": packages,
        "unique_packages": unique_pkg_specs,
        "by_tech": tech_tokens,
    }


def correlate_intel_with_scans(
    intel_entries: list[dict],
    vulns: list[dict],
    projects: list[dict] | None = None,
    reports: list[dict] | None = None,
) -> dict:
    """
    Correlates internet zero-day & emerging vulnerabilities against all scanned application findings.
    Returns enriched intel entries with match details + aggregated matched application alerts.
    """
    inv = extract_scan_inventory(vulns, projects=projects, reports=reports)
    correlated_entries = []
    app_matches = []

    for entry in intel_entries:
        cve_id = str(entry.get("cve_id") or entry.get("intel_id") or "").upper()
        matches = []
        seen_match_keys = set()

        # Tier 1: Exact CVE match in scan findings
        if cve_id and cve_id in inv["by_cve"]:
            for v in inv["by_cve"][cve_id]:
                mk = ("EXACT_CVE", v.get("vuln_id") or v.get("finding_id"), v.get("app_tag"))
                if mk in seen_match_keys:
                    continue
                seen_match_keys.add(mk)
                matches.append({
                    "match_type": "EXACT_CVE",
                    "confidence": "HIGH",
                    "app_tag": v.get("app_tag"),
                    "scan_id": v.get("scan_id"),
                    "vuln_id": v.get("vuln_id"),
                    "domain": v.get("domain"),
                    "location": v.get("location"),
                    "finding_title": v.get("title"),
                    "triage_status": v.get("status", "OPEN"),
                    "reason": f"Exact CVE match ({cve_id}) detected in {v.get('domain')} scan.",
                })

        # Tier 2: Affected package / product match against SCA & Container packages
        pkg_candidates = set(str(x).lower() for x in (entry.get("affected_packages") or []) if x)
        if entry.get("product"):
            for part in re.split(r"[,;/\s]+", str(entry["product"]).lower()):
                if len(part) >= 3:
                    pkg_candidates.add(part)

        for pname in pkg_candidates:
            if pname in inv["by_package"]:
                for v in inv["by_package"][pname][:5]:
                    mk = ("PACKAGE_EXPOSURE", v.get("vuln_id") or v.get("finding_id"), v.get("app_tag"))
                    if mk in seen_match_keys:
                        continue
                    seen_match_keys.add(mk)
                    pkg_info = v.get("package") or {}
                    matches.append({
                        "match_type": "LIVE_PACKAGE_ZERO_DAY" if entry.get("source") == "OSV-LIVE" else "PACKAGE_EXPOSURE",
                        "confidence": "HIGH" if entry.get("source") == "OSV-LIVE" else "MEDIUM",
                        "app_tag": v.get("app_tag"),
                        "scan_id": v.get("scan_id"),
                        "vuln_id": v.get("vuln_id"),
                        "domain": v.get("domain"),
                        "location": f"{pkg_info.get('name')}@{pkg_info.get('installed_version')}",
                        "finding_title": v.get("title"),
                        "triage_status": v.get("status", "OPEN"),
                        "reason": f"Application uses package `{pkg_info.get('name')}@{pkg_info.get('installed_version')}` referenced by {entry.get('intel_id')}.",
                    })

        # Tier 3: CWE weakness correlation (only if no direct CVE/package hit, or to show systemic exposure)
        for cwe in entry.get("cwes") or []:
            if cwe in inv["by_cwe"]:
                for v in inv["by_cwe"][cwe][:3]:
                    mk = ("CWE_MATCH", v.get("app_tag"), cwe)
                    if mk in seen_match_keys:
                        continue
                    seen_match_keys.add(mk)
                    matches.append({
                        "match_type": "CWE_WEAKNESS_MATCH",
                        "confidence": "MEDIUM",
                        "app_tag": v.get("app_tag"),
                        "scan_id": v.get("scan_id"),
                        "vuln_id": v.get("vuln_id"),
                        "domain": v.get("domain"),
                        "location": v.get("location"),
                        "finding_title": v.get("title"),
                        "triage_status": v.get("status", "OPEN"),
                        "reason": f"Shares weakness class {cwe} with open finding in `{v.get('app_tag')}`.",
                    })

        # Tier 4: Tech stack / container image keyword match (if not already matched for same app)
        for pname in pkg_candidates:
            if len(pname) >= 4 and pname in inv["by_tech"]:
                for v in inv["by_tech"][pname][:2]:
                    app_t = v.get("app_tag")
                    if any(m["app_tag"] == app_t for m in matches):
                        continue
                    mk = ("STACK_MATCH", app_t, pname)
                    if mk in seen_match_keys:
                        continue
                    seen_match_keys.add(mk)
                    matches.append({
                        "match_type": "TECH_STACK_MATCH",
                        "confidence": "LOW",
                        "app_tag": app_t,
                        "scan_id": v.get("scan_id"),
                        "vuln_id": v.get("vuln_id"),
                        "domain": v.get("domain"),
                        "location": v.get("location"),
                        "finding_title": v.get("title"),
                        "triage_status": v.get("status", "OPEN"),
                        "reason": f"Stack component `{pname}` appears in scanned target `{v.get('location')}`.",
                    })

        impacted_apps = sorted({m["app_tag"] for m in matches if m.get("app_tag")})
        highest_conf = (
            "HIGH" if any(m["confidence"] == "HIGH" for m in matches)
            else ("MEDIUM" if any(m["confidence"] == "MEDIUM" for m in matches) else ("LOW" if matches else "NONE"))
        )

        enriched = {
            **entry,
            "matched": bool(matches),
            "match_count": len(matches),
            "match_confidence": highest_conf,
            "impacted_apps": impacted_apps,
            "matches": matches[:15],
        }
        correlated_entries.append(enriched)

        if matches:
            app_matches.append({
                "intel_id": entry["intel_id"],
                "title": entry.get("title"),
                "severity": entry.get("severity", "HIGH"),
                "cvss_score": entry.get("cvss_score"),
                "epss_score": entry.get("epss_score"),
                "is_kev": bool(entry.get("is_kev")),
                "is_zero_day": bool(entry.get("is_zero_day")),
                "source": entry.get("source"),
                "published_at": entry.get("published_at"),
                "required_action": entry.get("required_action"),
                "impacted_apps": impacted_apps,
                "match_confidence": highest_conf,
                "matches": matches[:10],
            })

    # Sort correlated entries: Matched HIGH confidence & KEV/Zero-Day first, then severity, then recency
    conf_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "NONE": 3}
    correlated_entries.sort(
        key=lambda e: (
            0 if e["matched"] else 1,
            conf_rank.get(e["match_confidence"], 3),
            0 if e.get("is_kev") else (1 if e.get("is_zero_day") else 2),
            SEVERITY_RANK.get(str(e.get("severity", "MEDIUM")).upper(), 4),
            -(e.get("cvss_score") or 0),
        )
    )
    app_matches.sort(
        key=lambda a: (
            conf_rank.get(a["match_confidence"], 3),
            0 if a.get("is_kev") else (1 if a.get("is_zero_day") else 2),
            SEVERITY_RANK.get(str(a.get("severity", "MEDIUM")).upper(), 4),
        )
    )

    return {
        "entries": correlated_entries,
        "app_matches": app_matches,
        "stats": {
            "total_advisories": len(correlated_entries),
            "kev_count": sum(1 for e in correlated_entries if e.get("is_kev")),
            "zero_day_count": sum(1 for e in correlated_entries if e.get("is_zero_day")),
            "matched_advisories": len(app_matches),
            "high_confidence_matches": sum(1 for a in app_matches if a["match_confidence"] == "HIGH"),
            "impacted_apps": sorted({app for a in app_matches for app in a.get("impacted_apps", [])}),
        },
    }


def sync_live_threat_intel(
    vulns: list[dict],
    projects: list[dict] | None = None,
    reports: list[dict] | None = None,
    existing_entries: list[dict] | None = None,
    days_back: int = 14,
    include_kev: bool = True,
    include_nvd: bool = True,
    include_osv: bool = True,
    keyword: str | None = None,
) -> dict:
    """
    Fetches live internet vulnerability feeds (CISA KEV, NVD Recent CVEs, OSV.dev for scanned packages, FIRST EPSS),
    merges with existing stored entries, and correlates against all scan results.
    """
    inv = extract_scan_inventory(vulns, projects=projects, reports=reports)
    scan_cves = set(inv["by_cve"].keys())

    incoming: list[dict] = []
    warnings: list[str] = []
    feed_status: dict[str, dict] = {}

    if include_kev:
        kev_items, err = fetch_cisa_kev(limit=100, scan_cves=scan_cves)
        incoming.extend(kev_items)
        if err:
            warnings.append(err)
        feed_status["CISA-KEV"] = {"fetched": len(kev_items), "error": err}

    if include_nvd:
        is_cve_q = bool(keyword and re.match(r"^CVE-\d{4}-\d+$", keyword.strip(), re.IGNORECASE))
        nvd_items, err = fetch_nvd_recent(
            days_back=days_back,
            keyword=None if is_cve_q else keyword,
            cve_id=keyword if is_cve_q else None,
        )
        incoming.extend(nvd_items)
        if err:
            warnings.append(err)
        feed_status["NVD-RECENT"] = {"fetched": len(nvd_items), "error": err}

    if include_osv and inv["unique_packages"]:
        osv_items, err = fetch_osv_for_packages(inv["unique_packages"])
        incoming.extend(osv_items)
        if err:
            warnings.append(err)
        feed_status["OSV-LIVE"] = {"fetched": len(osv_items), "error": err}

    enrich_with_epss(incoming)
    merged = merge_intel_entries(existing_entries or [], incoming)
    correlation = correlate_intel_with_scans(merged, vulns, projects=projects, reports=reports)

    return {
        "synced_at": datetime.now(timezone.utc).isoformat(),
        "feed_status": feed_status,
        "warnings": warnings,
        "incoming_count": len(incoming),
        "merged_entries": merged,
        "correlation": correlation,
    }


def live_query_internet_and_scans(
    query: str,
    vulns: list[dict],
    projects: list[dict] | None = None,
    reports: list[dict] | None = None,
    stored_entries: list[dict] | None = None,
) -> dict:
    """
    Live search across stored internet advisories + live NVD/OSV internet APIs + user's scan results.
    """
    q = (query or "").strip()
    q_lower = q.lower()
    live_items: list[dict] = []
    warnings: list[str] = []

    if q:
        is_cve = bool(re.match(r"^CVE-\d{4}-\d+$", q, re.IGNORECASE))
        nvd_hits, err = fetch_nvd_recent(
            cve_id=q.upper() if is_cve else None,
            keyword=None if is_cve else q,
            timeout=10.0,
        )
        live_items.extend(nvd_hits)
        if err:
            warnings.append(err)

        if not is_cve and len(q) >= 2:
            # Also query OSV across common ecosystems for a package keyword
            osv_probes = [
                {"name": q, "ecosystem": eco}
                for eco in ("PyPI", "npm", "Go", "Maven", "Debian", "Alpine")
            ]
            osv_hits, osv_err = fetch_osv_for_packages(osv_probes, timeout=8.0)
            live_items.extend(osv_hits)
            if osv_err:
                warnings.append(osv_err)

        enrich_with_epss(live_items)

    merged = merge_intel_entries(stored_entries or [], live_items)
    if q_lower:
        filtered_intel = [
            e for e in merged
            if q_lower in " ".join(
                str(x or "")
                for x in (
                    e.get("intel_id"),
                    e.get("cve_id"),
                    e.get("title"),
                    e.get("description"),
                    e.get("vendor"),
                    e.get("product"),
                    " ".join(e.get("affected_packages") or []),
                    " ".join(e.get("cwes") or []),
                )
            ).lower()
        ]
    else:
        filtered_intel = merged

    correlation = correlate_intel_with_scans(filtered_intel, vulns, projects=projects, reports=reports)

    # Also find direct scan findings matching the query string directly
    direct_scan_hits = []
    if q_lower:
        for v in vulns:
            hay = " ".join(
                str(x or "")
                for x in (
                    v.get("rule_id"),
                    v.get("title"),
                    v.get("location"),
                    v.get("description"),
                    " ".join(v.get("standards") or []),
                    (v.get("package") or {}).get("name"),
                )
            ).lower()
            if q_lower in hay:
                direct_scan_hits.append(v)

    return {
        "query": q,
        "queried_at": datetime.now(timezone.utc).isoformat(),
        "live_fetched_count": len(live_items),
        "warnings": warnings,
        "merged_entries": merged,
        "correlation": correlation,
        "direct_scan_hits": direct_scan_hits[:100],
    }


def render_application_intel_csv(correlation: dict) -> str:
    """Exports all internet zero-day / emerging vulnerabilities matched to the team's applications."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Intel ID", "CVE / Title", "Severity", "CVSS Score", "EPSS (%)",
        "CISA KEV", "Zero-Day Candidate", "Source", "Published",
        "Match Confidence", "Impacted Apps", "Scan ID", "Match Type",
        "Affected Location / Package", "Triage Status", "Correlation Reason",
        "Required Action",
    ])
    for m in correlation.get("app_matches") or []:
        epss_pct = round(m["epss_score"] * 100, 2) if m.get("epss_score") is not None else ""
        for hit in m.get("matches") or [{}]:
            writer.writerow([
                m.get("intel_id", ""),
                m.get("title", ""),
                m.get("severity", ""),
                m.get("cvss_score") if m.get("cvss_score") is not None else "",
                epss_pct,
                "YES" if m.get("is_kev") else "NO",
                "YES" if m.get("is_zero_day") else "NO",
                m.get("source", ""),
                m.get("published_at", ""),
                m.get("match_confidence", ""),
                hit.get("app_tag") or ", ".join(m.get("impacted_apps") or []),
                hit.get("scan_id", ""),
                hit.get("match_type", ""),
                hit.get("location", ""),
                hit.get("triage_status", ""),
                hit.get("reason", ""),
                m.get("required_action", ""),
            ])
    return buf.getvalue()


def render_internet_threats_csv(correlation: dict) -> str:
    """Exports all internet zero-day and emerging threat advisories along with scan correlation status."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Intel ID", "CVE ID", "Title", "Sources", "CISA KEV", "Zero-Day Candidate",
        "Zero-Day Reason", "Severity", "CVSS Score", "EPSS (%)",
        "Vendor", "Product", "Affected Packages", "CWEs", "Published Date",
        "Matched In Scans", "Match Confidence", "Impacted Apps",
        "Required Action", "References",
    ])
    for e in correlation.get("entries") or []:
        epss_pct = round(e["epss_score"] * 100, 2) if e.get("epss_score") is not None else ""
        writer.writerow([
            e.get("intel_id", ""),
            e.get("cve_id") or "",
            e.get("title", ""),
            "; ".join(e.get("sources") or [e.get("source") or ""]),
            "YES" if e.get("is_kev") else "NO",
            "YES" if e.get("is_zero_day") else "NO",
            e.get("zero_day_reason", ""),
            e.get("severity", ""),
            e.get("cvss_score") if e.get("cvss_score") is not None else "",
            epss_pct,
            e.get("vendor", ""),
            e.get("product", ""),
            "; ".join(e.get("affected_packages") or []),
            "; ".join(e.get("cwes") or []),
            e.get("published_at", ""),
            "YES" if e.get("matched") else "NO",
            e.get("match_confidence", "NONE"),
            "; ".join(e.get("impacted_apps") or []),
            e.get("required_action", ""),
            "; ".join(e.get("references") or []),
        ])
    return buf.getvalue()
