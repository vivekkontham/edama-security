import json
import os
import sqlite3
import sys
import tempfile
import types
import unittest

if "fastapi" not in sys.modules:
    fastapi_mod = types.ModuleType("fastapi")
    fastapi_mod.Depends = lambda fn=None: fn
    fastapi_mod.HTTPException = type(
        "HTTPException",
        (Exception,),
        {"__init__": lambda self, status_code=400, detail="": setattr(self, "detail", detail)},
    )
    fastapi_mod.Request = object
    fastapi_mod.status = types.SimpleNamespace(HTTP_401_UNAUTHORIZED=401, HTTP_403_FORBIDDEN=403)
    sys.modules["fastapi"] = fastapi_mod

from app import auth, crypto, db
from app.agents import pdf_reports, risk_assessment, threat_intel


class TestRiskAssessmentAndThreatIntel(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.orig_env = {
            k: os.environ.get(k)
            for k in ("DATA_DIR", "DATABASE_PATH", "LOGS_DIR", "DB_ENCRYPTION_KEY", "AUTH_SECRET_KEY")
        }
        os.environ["DATA_DIR"] = os.path.join(self.tmpdir.name, "data")
        os.environ["DATABASE_PATH"] = os.path.join(self.tmpdir.name, "data", "test.db")
        os.environ["LOGS_DIR"] = os.path.join(self.tmpdir.name, "logs")
        os.environ["DB_ENCRYPTION_KEY"] = "test-risk-intel-key-2026"
        os.environ["AUTH_SECRET_KEY"] = "test-jwt-secret-2026"
        crypto.reset_encryption_cache()
        db.reset_db_cache()
        auth.reset_auth_secret_cache()
        db.ensure_initialized()

    def tearDown(self):
        for k, v in self.orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        crypto.reset_encryption_cache()
        db.reset_db_cache()
        auth.reset_auth_secret_cache()
        self.tmpdir.cleanup()

    def _sample_report(self) -> dict:
        return {
            "report_version": "2.0",
            "scan_id": "checkout-app-scan-01",
            "project_id": "proj-checkout",
            "app_tag": "checkout-app",
            "timestamp": "2026-12-18T12:00:00+00:00",
            "scanners_executed": ["SAST", "SCA", "IAC", "CONTAINER", "DAST"],
            "targets": {
                "git": {"url": "https://github.com/org/checkout.git", "branch": "main"},
                "docker": {"image": "ghcr.io/org/checkout:1.0"},
                "web_url": "https://checkout.example.com",
            },
            "summary": {
                "total": 4,
                "critical": 1,
                "high": 2,
                "medium": 1,
                "low": 0,
                "info": 0,
                "threat_score": 82,
                "threat_level": "CRITICAL",
            },
            "security_graph": {
                "threat_score": 82,
                "threat_level": "CRITICAL",
                "attack_chains": [
                    {
                        "id": "CHAIN-CWE-89",
                        "type": "SHARED_WEAKNESS",
                        "title": "Shared SQLi Weakness CWE-89",
                        "severity": "HIGH",
                        "domains": ["SAST", "DAST"],
                        "linked_finding_ids": ["FND-0001", "FND-0004"],
                    }
                ],
            },
            "findings": [
                {
                    "id": "FND-0001",
                    "scanner": "Semgrep",
                    "domain": "SAST",
                    "rule_id": "python.sqli",
                    "title": "SQL Injection in auth handler",
                    "severity": "HIGH",
                    "confidence": "HIGH",
                    "location": "app/auth.py:24",
                    "code_location": {"file": "app/auth.py", "start_line": 24, "end_line": 24},
                    "standards": ["OWASP A03:2021", "CWE-89"],
                    "remediation": "Use parameterized SQL queries.",
                },
                {
                    "id": "FND-0002",
                    "scanner": "Trivy",
                    "domain": "SCA",
                    "rule_id": "CVE-2024-55555",
                    "title": "Critical RCE in openssl",
                    "severity": "CRITICAL",
                    "location": "requirements.txt (openssl@1.1.1)",
                    "package": {
                        "name": "openssl",
                        "installed_version": "1.1.1",
                        "fixed_version": "3.0.15",
                        "ecosystem": "pip",
                        "target": "requirements.txt",
                    },
                    "cvss": {"source": "nvd", "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                    "standards": ["CVE:CVE-2024-55555", "CWE-78"],
                    "remediation": "Upgrade openssl to 3.0.15.",
                },
                {
                    "id": "FND-0003",
                    "scanner": "Checkov",
                    "domain": "IAC",
                    "rule_id": "CKV_DOCKER_3",
                    "title": "Container runs as root",
                    "severity": "MEDIUM",
                    "location": "/Dockerfile:L1-L10",
                    "code_location": {"file": "/Dockerfile", "start_line": 1, "end_line": 10},
                    "iac_details": {"resource": "Dockerfile", "check_type": "dockerfile"},
                    "standards": ["CIS Benchmark"],
                    "remediation": "Add non-root USER instruction.",
                },
                {
                    "id": "FND-0004",
                    "scanner": "OWASP ZAP",
                    "domain": "DAST",
                    "rule_id": "ZAP-40018",
                    "title": "SQL Injection on Login & Checkout",
                    "severity": "HIGH",
                    "location": "https://checkout.example.com/login",
                    "dast_details": {
                        "site": "https://checkout.example.com",
                        "instances": [
                            {"uri": "https://checkout.example.com/login", "method": "POST", "param": "username"},
                            {"uri": "https://checkout.example.com/api/pay", "method": "POST", "param": "card"},
                        ],
                    },
                    "standards": ["OWASP A03:2021", "CWE-89"],
                    "remediation": "Sanitize and parameterize login and payment queries.",
                },
            ],
        }

    def test_auto_risk_dossier_per_page_standards_triage_and_exports(self):
        report = self._sample_report()
        db.save_report_and_findings(report, triggered_by="seceng")

        # Verify encrypted risk_assessments row was automatically generated on scan save
        conn = sqlite3.connect(db.get_db_path())
        raw_dossier = conn.execute("SELECT encrypted_dossier FROM risk_assessments WHERE scan_id = ?", (report["scan_id"],)).fetchone()[0]
        conn.close()
        self.assertTrue(crypto.is_encrypted(raw_dossier))
        self.assertNotIn("checkout.example.com", raw_dossier)

        dossier = db.get_risk_assessment(report["scan_id"])
        self.assertIsNotNone(dossier)
        self.assertEqual(dossier["summary"]["inherent_risk_score"], dossier["summary"]["residual_risk_score"])
        self.assertGreaterEqual(dossier["summary"]["inherent_risk_score"], 70)

        # Verify per-page discovery split DAST instances (/login and /api/pay) + SAST + SCA + IAC
        page_names = {pr["page_name"] for pr in dossier["page_risks"]}
        self.assertIn("/login", page_names)
        self.assertIn("/api/pay", page_names)
        self.assertIn("app/auth.py", page_names)
        self.assertIn("requirements.txt", page_names)
        self.assertIn("Dockerfile", page_names)

        # Verify global standards & STRIDE/MITRE mapping on DAST /login page
        login_risk = next(pr for pr in dossier["page_risks"] if pr["page_name"] == "/login")
        self.assertIn("Tampering", login_risk["threats"]["stride"])
        self.assertTrue(any("T1190" in m for m in login_risk["threats"]["mitre_attack"]))
        self.assertTrue(any("ISO/IEC 27001" in c for c in login_risk["global_standards"]["iso_27001_2022"]))
        self.assertTrue(any("NIST" in c for c in login_risk["global_standards"]["nist_sp_800_30_csf"]))
        self.assertGreaterEqual(login_risk["matrix_score"], 12)

        # Verify Risk Team sign-off persists across subsequent scan/triage updates
        reviewed = db.update_risk_review(
            report["scan_id"],
            review_status="MITIGATION_REQUIRED",
            reviewer="risk_lead",
            reviewer_notes="Fix CVE-2024-55555 and /login SQLi before prod go-live",
            business_owner="Payments VP",
        )
        self.assertEqual(reviewed["review"]["review_status"], "MITIGATION_REQUIRED")
        self.assertEqual(reviewed["review"]["reviewer"], "risk_lead")

        # Triage FND-0002 (openssl CRITICAL) as MITIGATED -> residual risk should drop while inherent stays same!
        prev_residual = reviewed["summary"]["residual_risk_score"]
        db.update_vulnerability_triage(f"{report['scan_id']}:FND-0002", status="MITIGATED", assignee="alice")
        after_triage = db.get_risk_assessment(report["scan_id"])
        self.assertEqual(after_triage["summary"]["inherent_risk_score"], reviewed["summary"]["inherent_risk_score"])
        self.assertLess(after_triage["summary"]["residual_risk_score"], prev_residual)
        self.assertEqual(after_triage["review"]["review_status"], "MITIGATION_REQUIRED")

        # Verify exports for Risk Team
        html_doc = risk_assessment.render_risk_dossier_html(after_triage)
        md_doc = risk_assessment.render_risk_dossier_markdown(after_triage)
        csv_doc = risk_assessment.render_risk_register_csv(after_triage)
        self.assertIn("Enterprise Risk Assessment &amp; Governance Dossier", html_doc)
        self.assertIn("MITIGATION_REQUIRED", html_doc)
        self.assertIn("Per-Page / Per-Asset Risk Register", md_doc)
        self.assertIn("/login", csv_doc)
        self.assertIn("ISO/IEC 27001", csv_doc)

    def test_zero_day_threat_intel_sync_live_query_and_scan_correlation(self):
        report = self._sample_report()
        db.save_report_and_findings(report, triggered_by="seceng")
        vulns = db.list_vulnerabilities(limit=100)["items"]

        # Mock live internet endpoints (CISA KEV, NVD, OSV, FIRST EPSS)
        orig_get = threat_intel._http_get_json
        orig_post = threat_intel._http_post_json

        def fake_get(url, timeout=12.0, headers=None):
            if "known_exploited_vulnerabilities" in url:
                return {
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2024-55555",
                            "vendorProject": "OpenSSL",
                            "product": "openssl",
                            "vulnerabilityName": "OpenSSL Remote Code Execution Zero-Day",
                            "dateAdded": "2026-12-17",
                            "shortDescription": "Actively exploited zero-day in OpenSSL",
                            "requiredAction": "Upgrade to OpenSSL 3.0.15 immediately.",
                            "dueDate": "2026-12-24",
                            "knownRansomwareCampaignUse": "Known",
                            "cwes": ["CWE-78"],
                        }
                    ]
                }
            if "services.nvd.nist.gov" in url:
                return {
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2026-90001",
                                "published": "2026-12-18T05:00:00.000",
                                "descriptions": [
                                    {"lang": "en", "value": "Zero-day SQL injection flaw in modern web framework."}
                                ],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {"cvssData": {"baseScore": 9.1, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}}
                                    ]
                                },
                                "weaknesses": [{"description": [{"value": "CWE-89"}]}],
                                "configurations": [
                                    {"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:vendor:webframe:1.0:*:*:*:*:*:*:*"}]}]}
                                ],
                                "references": [{"url": "https://example.com/advisory/CVE-2026-90001"}],
                            }
                        }
                    ]
                }
            if "api.osv.dev/v1/vulns" in url:
                return {
                    "id": "GHSA-9999-zero",
                    "aliases": ["CVE-2026-77777"],
                    "summary": "Unpatched zero-day in openssl pip wrapper",
                    "details": "Newly disclosed vulnerability affecting openssl.",
                    "published": "2026-12-18T01:00:00Z",
                    "affected": [{"ranges": [{"events": [{"introduced": "0"}]}]}],
                    "database_specific": {"cwe_ids": ["CWE-78"]},
                    "references": [{"url": "https://osv.dev/vulnerability/GHSA-9999-zero"}],
                }
            if "api.first.org" in url:
                return {
                    "data": [
                        {"cve": "CVE-2024-55555", "epss": "0.9412", "percentile": "0.999"},
                        {"cve": "CVE-2026-90001", "epss": "0.4200", "percentile": "0.975"},
                    ]
                }
            return {}

        def fake_post(url, payload, timeout=12.0):
            return {"results": [{"vulns": [{"id": "GHSA-9999-zero"}]} for _ in payload.get("queries", [])]}

        threat_intel._http_get_json = fake_get
        threat_intel._http_post_json = fake_post
        try:
            sync_res = threat_intel.sync_live_threat_intel(vulns=vulns)
            db.upsert_threat_intel_entries(sync_res["merged_entries"])

            corr = sync_res["correlation"]
            self.assertEqual(corr["stats"]["kev_count"], 1)
            self.assertGreaterEqual(corr["stats"]["zero_day_count"], 3)
            self.assertGreaterEqual(corr["stats"]["matched_advisories"], 3)
            self.assertIn("checkout-app", corr["stats"]["impacted_apps"])

            entries_by_id = {e["intel_id"]: e for e in corr["entries"]}
            # Exact CVE + KEV match
            self.assertTrue(entries_by_id["CVE-2024-55555"]["matched"])
            self.assertTrue(entries_by_id["CVE-2024-55555"]["is_kev"])
            self.assertEqual(entries_by_id["CVE-2024-55555"]["epss_score"], 0.9412)
            # Live OSV zero-day package match
            self.assertTrue(entries_by_id["CVE-2026-77777"]["matched"])
            self.assertEqual(entries_by_id["CVE-2026-77777"]["matches"][0]["match_type"], "LIVE_PACKAGE_ZERO_DAY")
            # CWE-89 correlation from NVD emerging CVE
            self.assertTrue(entries_by_id["CVE-2026-90001"]["matched"])
            self.assertEqual(entries_by_id["CVE-2026-90001"]["matches"][0]["match_type"], "CWE_WEAKNESS_MATCH")

            # Encrypted DB persistence check
            conn = sqlite3.connect(db.get_db_path())
            raw_ti = conn.execute("SELECT encrypted_payload FROM threat_intel_entries WHERE intel_id = 'CVE-2024-55555'").fetchone()[0]
            conn.close()
            self.assertTrue(crypto.is_encrypted(raw_ti))
            self.assertNotIn("OpenSSL Remote Code Execution Zero-Day", raw_ti)

            # Ad-hoc live query against internet + scan results
            q_res = threat_intel.live_query_internet_and_scans(
                "openssl",
                vulns=vulns,
                stored_entries=db.list_threat_intel_entries(),
            )
            self.assertGreaterEqual(len(q_res["direct_scan_hits"]), 1)
            self.assertGreaterEqual(len(q_res["correlation"]["app_matches"]), 1)

            # Threat intel CSV & PDF exports (both App-Matched and All Internet Threats)
            app_csv = threat_intel.render_application_intel_csv(corr)
            all_csv = threat_intel.render_internet_threats_csv(corr)
            self.assertIn("CVE-2024-55555", app_csv)
            self.assertIn("checkout-app", app_csv)
            self.assertIn("CVE-2026-90001", all_csv)
            ti_pdf = pdf_reports.generate_threat_intel_pdf(
                "Internet Threat Intel", "Test export", corr["entries"], corr["app_matches"]
            )
            self.assertTrue(ti_pdf.startswith(b"%PDF-"))
        finally:
            threat_intel._http_get_json = orig_get
            threat_intel._http_post_json = orig_post

    def test_industry_compliance_pdfs_and_branch_metadata(self):
        report = self._sample_report()
        db.save_report_and_findings(report, triggered_by="seceng")

        summaries = db.list_report_summaries()
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["branch"], "main")

        comp = pdf_reports.build_industry_compliance_report(report)
        fw_ids = {fw["id"] for fw in comp["frameworks"]}
        self.assertIn("OWASP_TOP_10", fw_ids)
        self.assertIn("ISO_27001", fw_ids)
        self.assertIn("NIST_CSF_800_53", fw_ids)
        self.assertIn("PCI_DSS_4", fw_ids)
        self.assertIn("SOC2_TYPE_II", fw_ids)
        self.assertIn("HIPAA", fw_ids)
        self.assertIn("GDPR_ART32", fw_ids)
        self.assertIn("CIS_V8", fw_ids)

        dossier = db.get_risk_assessment(report["scan_id"])
        vulns = db.list_vulnerabilities(scan_id=report["scan_id"])["items"]

        vuln_pdf = pdf_reports.generate_vulnerability_pdf(report, vulns=vulns)
        comp_pdf = pdf_reports.generate_compliance_pdf(report, dossier=dossier)
        risk_pdf = pdf_reports.generate_risk_pdf(dossier)

        for blob in (vuln_pdf, comp_pdf, risk_pdf):
            self.assertTrue(blob.startswith(b"%PDF-"))
            self.assertGreater(len(blob), 500)

    def test_new_rbac_permissions(self):
        viewer = auth.create_user_record("v1", "v1@example.com", "Viewer One", "Pass12345!", role="viewer")
        sec = auth.create_user_record("s1", "s1@example.com", "Sec Eng", "Pass12345!", role="security_engineer")
        self.assertTrue(auth.has_permission(viewer, "risk:read"))
        self.assertFalse(auth.has_permission(viewer, "risk:review"))
        self.assertTrue(auth.has_permission(viewer, "threat_intel:read"))
        self.assertFalse(auth.has_permission(viewer, "threat_intel:sync"))
        self.assertTrue(auth.has_permission(sec, "risk:review"))
        self.assertTrue(auth.has_permission(sec, "threat_intel:sync"))


if __name__ == "__main__":
    unittest.main()
