import json
import os
import sys
import tempfile
import types
import unittest

# Allow unit testing in environments without optional runtime dependencies (celery/openai)
if "celery" not in sys.modules:
    celery_mod = types.ModuleType("celery")

    class _DummyCelery:
        def __init__(self, *args, **kwargs):
            self.conf = types.SimpleNamespace(update=lambda **kw: None)

        def task(self, *args, **kwargs):
            def decorator(fn):
                return fn
            return decorator

    celery_mod.Celery = _DummyCelery
    sys.modules["celery"] = celery_mod

if "openai" not in sys.modules:
    openai_mod = types.ModuleType("openai")

    class _DummyOpenAI:
        def __init__(self, *args, **kwargs):
            pass

    openai_mod.OpenAI = _DummyOpenAI
    sys.modules["openai"] = openai_mod

from app import crypto, db
from app.agents import reporting_agent


class TestDetailedReportingAgent(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.orig_reports_dir = reporting_agent.REPORTS_DIR
        self.orig_data_dir = os.environ.get("DATA_DIR")
        self.orig_db_path = os.environ.get("DATABASE_PATH")
        self.orig_logs_dir = os.environ.get("LOGS_DIR")
        reporting_agent.REPORTS_DIR = os.path.join(self.tmpdir.name, "reports")
        os.environ["DATA_DIR"] = os.path.join(self.tmpdir.name, "data")
        os.environ["DATABASE_PATH"] = os.path.join(self.tmpdir.name, "data", "test.db")
        os.environ["LOGS_DIR"] = os.path.join(self.tmpdir.name, "logs")
        crypto.reset_encryption_cache()
        db.reset_db_cache()
        db.ensure_initialized()

    def tearDown(self):
        reporting_agent.REPORTS_DIR = self.orig_reports_dir
        for k, v in (("DATA_DIR", self.orig_data_dir), ("DATABASE_PATH", self.orig_db_path), ("LOGS_DIR", self.orig_logs_dir)):
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        crypto.reset_encryption_cache()
        db.reset_db_cache()
        self.tmpdir.cleanup()

    def _write_json(self, filename: str, payload) -> str:
        path = os.path.join(self.tmpdir.name, filename)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        return path

    def test_generate_detailed_unified_report_all_domains(self):
        workspace = os.path.join(self.tmpdir.name, "ws")
        os.makedirs(workspace, exist_ok=True)

        long_desc = "A" * 500 + " detailed vulnerability explanation without truncation."

        sast_file = self._write_json("sast.json", {
            "version": "1.95.0",
            "paths": {"scanned": ["app/main.py", "app/auth.py"], "skipped": []},
            "errors": [],
            "results": [{
                "check_id": "python.lang.security.audit.exec-detected",
                "path": "app/main.py",
                "start": {"line": 42, "col": 5},
                "end": {"line": 44, "col": 20},
                "extra": {
                    "severity": "ERROR",
                    "message": long_desc,
                    "lines": "exec(user_input)",
                    "metadata": {
                        "owasp": ["A03:2021 - Injection"],
                        "cwe": ["CWE-95"],
                        "confidence": "HIGH",
                        "impact": "CRITICAL",
                        "likelihood": "MEDIUM",
                        "references": ["https://semgrep.dev/r/python.exec"],
                        "fix": "Use an allowlisted command dispatch table instead of exec().",
                    },
                },
            }],
        })

        sca_file = self._write_json("sca.json", {
            "SchemaVersion": 2,
            "ArtifactName": "/src",
            "ArtifactType": "filesystem",
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Class": "lang-pkgs",
                    "Type": "pip",
                    "Vulnerabilities": [{
                        "VulnerabilityID": "CVE-2024-99999",
                        "PkgName": "requests",
                        "PkgID": "requests@2.25.0",
                        "InstalledVersion": "2.25.0",
                        "FixedVersion": "2.32.3",
                        "Status": "fixed",
                        "Severity": "HIGH",
                        "SeveritySource": "nvd",
                        "Title": "Proxy credential leak in requests",
                        "Description": long_desc,
                        "CweIDs": ["CWE-522"],
                        "CVSS": {"nvd": {"V3Score": 8.2, "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"}},
                        "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-99999",
                        "References": ["https://nvd.nist.gov/vuln/detail/CVE-2024-99999"],
                    }],
                },
                {
                    "Target": ".env.prod",
                    "Class": "secret",
                    "Secrets": [{
                        "RuleID": "aws-access-key-id",
                        "Category": "AWS",
                        "Severity": "CRITICAL",
                        "Title": "AWS Access Key ID",
                        "StartLine": 3,
                        "EndLine": 3,
                        "Match": "AKIAIOSFODNN7EXAMPLE",
                        "Code": {"Lines": [{"Number": 3, "Content": "AWS_KEY=AKIAIOSFODNN7EXAMPLE", "IsCause": True}]},
                    }],
                },
            ],
        })

        iac_file = self._write_json("iac.json", [{
            "check_type": "dockerfile",
            "summary": {"passed": 14, "failed": 1, "skipped": 0, "parsing_errors": 0, "resource_count": 5, "checkov_version": "3.2.10"},
            "results": {
                "failed_checks": [{
                    "check_id": "CKV_DOCKER_2",
                    "bc_check_id": "BC_DKR_2",
                    "check_name": "Ensure that HEALTHCHECK instructions have been added to container images",
                    "severity": "LOW",
                    "file_path": "/Dockerfile",
                    "repo_file_path": "/Dockerfile",
                    "file_line_range": [1, 17],
                    "resource": "Dockerfile",
                    "code_block": [[1, "FROM python:3.12-slim"], [17, "EXPOSE 8000"]],
                    "guideline": "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/docker-policies/docker-policy-index/ensure-that-healthcheck-instructions-have-been-added-to-container-images",
                }]
            },
        }])

        dast_file = self._write_json("dast.json", {
            "@version": "2.15.0",
            "site": [{
                "@name": "https://app.example.com",
                "@host": "app.example.com",
                "@port": "443",
                "@ssl": "true",
                "alerts": [{
                    "pluginid": "10038",
                    "alertRef": "10038-1",
                    "name": "Content Security Policy (CSP) Header Not Set",
                    "riskcode": "2",
                    "confidence": "3",
                    "riskdesc": "Medium (High)",
                    "cweid": "693",
                    "wascid": "15",
                    "count": "2",
                    "desc": "<p>" + long_desc + "</p>",
                    "solution": "<p>Configure a strict Content-Security-Policy response header.</p>",
                    "reference": "<p>https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP</p>",
                    "instances": [
                        {"uri": "https://app.example.com/login", "method": "GET", "param": "", "evidence": "HTTP/1.1 200 OK"},
                        {"uri": "https://app.example.com/dashboard", "method": "GET", "param": "tab", "evidence": "missing header"},
                    ],
                }],
            }],
        })

        # Simulate one failed scanner (CONTAINER)
        container_file = self._write_json("container.json", {
            "error": "No such image: private/missing:latest",
            "exit_code": -1,
        })

        plan = {
            "scan_id": "demo-app-12345678",
            "app_tag": "demo-app",
            "started_at": "2026-12-17T10:00:00+00:00",
            "workspace": workspace,
            "scanners_to_run": ["SAST", "SCA", "IAC", "CONTAINER", "DAST"],
            "targets": {
                "repo_dir": os.path.join(workspace, "repo"),
                "docker": {"image": "private/missing:latest", "username": "u", "password": "secret-password"},
                "web_url": "https://app.example.com",
            },
            "target_summary": {
                "git": {"url": "https://github.com/org/demo.git", "branch": "main", "commit_short": "abc1234"},
                "docker": {"image": "private/missing:latest", "auth_configured": True},
                "web_url": "https://app.example.com",
            },
        }

        scan_results = [
            {"domain": "SAST", "tool": "semgrep", "output_file": sast_file, "exit_code": 0, "duration_seconds": 4.2},
            {"domain": "SCA", "tool": "trivy-fs", "output_file": sca_file, "exit_code": 0, "duration_seconds": 2.1},
            {"domain": "IAC", "tool": "checkov", "output_file": iac_file, "exit_code": 2, "duration_seconds": 3.5},
            {"domain": "CONTAINER", "tool": "trivy-image", "output_file": container_file, "exit_code": -1, "duration_seconds": 0.4},
            {"domain": "DAST", "tool": "owasp-zap", "output_file": dast_file, "exit_code": 2, "duration_seconds": 12.8},
        ]

        res = reporting_agent.generate_unified_report(scan_results, plan)
        self.assertEqual(res["status"], "COMPLETED")
        self.assertTrue(os.path.exists(res["json_report"]))
        self.assertTrue(os.path.exists(res["markdown_report"]))
        self.assertFalse(os.path.exists(workspace))

        with open(res["json_report"], "r", encoding="utf-8") as f:
            report = json.load(f)

        # Ensure secrets are never leaked into the report
        raw_report_text = json.dumps(report)
        self.assertNotIn("secret-password", raw_report_text)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", raw_report_text)

        # Verify rich summary and telemetry
        self.assertEqual(report["report_version"], "2.0")
        self.assertEqual(report["summary"]["total"], 5)
        self.assertEqual(report["summary"]["critical"], 2)  # SAST elevated to CRITICAL via impact=CRITICAL + Trivy Secret
        self.assertEqual(report["summary"]["high"], 1)
        self.assertEqual(report["summary"]["medium"], 1)
        self.assertEqual(report["summary"]["low"], 1)
        self.assertEqual(report["summary"]["risk_rating"], "CRITICAL")
        self.assertIn("CVE-2024-99999", report["summary"]["unique_cves"])
        self.assertEqual(len(report["summary"]["package_upgrade_targets"]), 1)

        # Verify scanner telemetry captured the failed CONTAINER scanner
        container_tel = [s for s in report["scanner_details"] if s["domain"] == "CONTAINER"][0]
        self.assertEqual(container_tel["status"], "FAILED")
        self.assertTrue(container_tel["errors"])

        # Verify untruncated descriptions & rich per-domain details
        findings_by_rule = {f["rule_id"]: f for f in report["findings"]}
        self.assertIn(long_desc, findings_by_rule["python.lang.security.audit.exec-detected"]["description"])
        self.assertEqual(findings_by_rule["python.lang.security.audit.exec-detected"]["code_location"]["snippet"], "exec(user_input)")
        self.assertEqual(findings_by_rule["CVE-2024-99999"]["cvss"]["score"], 8.2)
        self.assertEqual(findings_by_rule["CVE-2024-99999"]["package"]["fixed_version"], "2.32.3")
        self.assertEqual(len(findings_by_rule["ZAP-10038"]["dast_details"]["instances"]), 2)
        self.assertIn("FROM python:3.12-slim", findings_by_rule["CKV_DOCKER_2"]["code_location"]["snippet"])

        # Verify Markdown & HTML rendering include all findings and sections
        with open(res["markdown_report"], "r", encoding="utf-8") as f:
            md_content = f.read()
        self.assertIn("Scanner Execution & Health Telemetry", md_content)
        self.assertIn("Package Upgrade Targets", md_content)
        self.assertIn("FND-0001", md_content)
        self.assertIn("https://app.example.com/login", md_content)

        html_content = reporting_agent.render_html_report(report)
        self.assertIn("Unified DevSecOps Security Report: demo-app", html_content)
        self.assertIn("CVE-2024-99999", html_content)

    def test_render_html_report_legacy_v1_compatible(self):
        legacy_report = {
            "scan_id": "legacy-app-1234abcd",
            "app_tag": "legacy-app",
            "timestamp": "2026-12-17T10:57:25.065302+00:00",
            "scanners_executed": ["SAST", "SCA", "IAC"],
            "scanner_statuses": [
                {"domain": "SAST", "tool": "semgrep", "exit_code": 0},
            ],
            "summary": {"total": 1, "critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0},
            "ai_compliance_analysis": "AI enrichment skipped.",
            "findings": [{
                "scanner": "Semgrep",
                "domain": "SAST",
                "rule_id": "python.fastapi.security.wildcard-cors.wildcard-cors",
                "title": "CORS policy allows any origin",
                "severity": "MEDIUM",
                "location": "/src/backend/main.py:10",
                "description": "CORS policy allows any origin.",
                "standards": ["CWE-942"],
                "remediation": "Restrict allow_origins.",
            }],
        }
        html_content = reporting_agent.render_html_report(legacy_report)
        self.assertIn("legacy-app-1234abcd", html_content)
        self.assertIn("wildcard-cors", html_content)
        self.assertIn("Threat Score", html_content)

    def test_ollama_llm_config_and_regenerate_ai_analysis(self):
        orig_env = {k: os.environ.get(k) for k in ("LLM_API_KEY", "LLM_BASE_URL", "LLM_MODEL", "LLM_TIMEOUT", "LLM_MAX_TOKENS")}
        captured = {}

        class _FakeClient:
            def __init__(self, api_key=None, base_url=None, timeout=None):
                captured["api_key"] = api_key
                captured["base_url"] = base_url
                captured["timeout"] = timeout
                self.chat = types.SimpleNamespace(completions=self)

            def create(self, model=None, messages=None, temperature=None, max_tokens=None, extra_body=None, **kwargs):
                captured["model"] = model
                captured["messages"] = messages
                captured["max_tokens"] = max_tokens
                captured["extra_body"] = extra_body
                return types.SimpleNamespace(
                    choices=[types.SimpleNamespace(
                        message=types.SimpleNamespace(
                            content="<think>internal reasoning</think>\n## Executive Risk\nHigh priority SQLi & secret exposure."
                        )
                    )]
                )

        orig_openai = reporting_agent.OpenAI
        reporting_agent.OpenAI = _FakeClient
        try:
            os.environ["LLM_API_KEY"] = "ollama"
            os.environ["LLM_BASE_URL"] = "http://127.0.0.1:11434/v1"
            os.environ["LLM_MODEL"] = "qwen3.5:4b"
            os.environ["LLM_TIMEOUT"] = "180"
            os.environ["LLM_MAX_TOKENS"] = "2500"

            cfg = reporting_agent.get_llm_config()
            self.assertTrue(cfg["enabled"])
            self.assertEqual(cfg["provider"], "ollama")
            self.assertEqual(cfg["model"], "qwen3.5:4b")
            self.assertEqual(cfg["base_url"], "http://127.0.0.1:11434/v1")

            sample_report = {
                "scan_id": "test-ollama-1",
                "app_tag": "test-app",
                "scanners_executed": ["SAST"],
                "summary": {"total": 1, "critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
                "findings": [{
                    "id": "FND-0001",
                    "scanner": "Semgrep",
                    "domain": "SAST",
                    "rule_id": "python.sqli",
                    "title": "SQL Injection",
                    "severity": "HIGH",
                    "location": "app/db.py:12",
                    "description": "Unsanitized SQL query.",
                    "standards": ["CWE-89"],
                    "remediation": "Use parameterized queries.",
                }],
            }
            updated = reporting_agent.regenerate_ai_analysis(sample_report)
            self.assertEqual(captured["api_key"], "ollama")
            self.assertEqual(captured["base_url"], "http://127.0.0.1:11434/v1")
            self.assertEqual(captured["model"], "qwen3.5:4b")
            self.assertEqual(captured["timeout"], 180.0)
            self.assertEqual(captured["max_tokens"], 2500)
            self.assertNotIn("<think>", updated["ai_compliance_analysis"])
            self.assertIn("High priority SQLi", updated["ai_compliance_analysis"])
            self.assertEqual(updated["ai_metadata"]["provider"], "ollama")
            self.assertEqual(updated["ai_metadata"]["status"], "completed")
        finally:
            reporting_agent.OpenAI = orig_openai
            for k, v in orig_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
