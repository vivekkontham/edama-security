import unittest

from app.agents.security_graph import build_security_graph_and_threat_score


class TestSecurityGraphAndThreatScore(unittest.TestCase):
    def test_cross_domain_linking_and_threat_score(self):
        report = {
            "scan_id": "payments-api-11223344",
            "app_tag": "payments-api",
            "scanners_executed": ["SAST", "SCA", "IAC", "CONTAINER", "DAST"],
            "targets": {
                "docker": {"image": "ghcr.io/org/payments-api:1.0"},
                "web_url": "https://payments.example.com",
            },
            "findings": [
                {
                    "id": "FND-0001",
                    "scanner": "Semgrep",
                    "domain": "SAST",
                    "rule_id": "python.security.sql-injection",
                    "title": "SQL Injection in checkout handler",
                    "severity": "HIGH",
                    "confidence": "HIGH",
                    "location": "/src/app/db.py:18",
                    "code_location": {"file": "/src/app/db.py", "start_line": 18, "end_line": 18},
                    "standards": ["OWASP A03:2021", "CWE-89"],
                },
                {
                    "id": "FND-0002",
                    "scanner": "Trivy-Secret",
                    "domain": "SCA",
                    "rule_id": "stripe-live-key",
                    "title": "Hardcoded Stripe Secret",
                    "severity": "CRITICAL",
                    "location": "app/db.py:4",
                    "code_location": {"file": "app/db.py", "start_line": 4, "end_line": 4},
                    "standards": ["OWASP A02:2021", "CWE-798"],
                },
                {
                    "id": "FND-0003",
                    "scanner": "Trivy",
                    "domain": "SCA",
                    "rule_id": "CVE-2024-11111",
                    "title": "Vulnerable openssl package",
                    "severity": "HIGH",
                    "location": "requirements.txt (openssl@1.1.1)",
                    "package": {"name": "openssl", "installed_version": "1.1.1", "fixed_version": "3.0.14"},
                    "cvss": {"source": "nvd", "score": 8.6},
                    "standards": ["CVE:CVE-2024-11111", "CWE-327"],
                },
                {
                    "id": "FND-0004",
                    "scanner": "Trivy",
                    "domain": "CONTAINER",
                    "rule_id": "CVE-2024-11111",
                    "title": "Vulnerable openssl in container image",
                    "severity": "HIGH",
                    "location": "alpine:3.18 (openssl@1.1.1)",
                    "package": {"name": "openssl", "installed_version": "1.1.1", "fixed_version": "3.0.14"},
                    "cvss": {"source": "nvd", "score": 8.6},
                    "standards": ["CVE:CVE-2024-11111", "CWE-327"],
                },
                {
                    "id": "FND-0005",
                    "scanner": "Checkov",
                    "domain": "IAC",
                    "rule_id": "CKV_DOCKER_3",
                    "title": "Ensure a user for the container has been created",
                    "severity": "MEDIUM",
                    "location": "/Dockerfile:L1-L10",
                    "code_location": {"file": "/Dockerfile", "start_line": 1, "end_line": 10},
                    "iac_details": {"resource": "Dockerfile", "check_type": "dockerfile"},
                    "standards": ["CIS Benchmark"],
                },
                {
                    "id": "FND-0006",
                    "scanner": "OWASP ZAP",
                    "domain": "DAST",
                    "rule_id": "ZAP-40018",
                    "title": "SQL Injection Probe Alert",
                    "severity": "HIGH",
                    "location": "https://payments.example.com/checkout",
                    "dast_details": {"site": "https://payments.example.com", "instances": [{"uri": "https://payments.example.com/checkout", "method": "POST"}]},
                    "standards": ["OWASP Top 10", "CWE-89"],
                },
            ],
        }

        sg = build_security_graph_and_threat_score(report)
        self.assertGreaterEqual(sg["threat_score"], 55)
        self.assertLessEqual(sg["threat_score"], 100)
        self.assertIn(sg["threat_level"], ("HIGH", "CRITICAL"))

        chain_types = {c["type"] for c in sg["attack_chains"]}
        self.assertIn("SUPPLY_CHAIN_OVERLAP", chain_types)
        self.assertIn("CROSS_DOMAIN_CVE", chain_types)
        self.assertIn("CONTAINER_BLAST_RADIUS", chain_types)
        self.assertIn("SHARED_ASSET_HOTSPOT", chain_types)  # app/db.py flagged by SAST + SCA Secret
        self.assertIn("SHARED_WEAKNESS", chain_types)       # CWE-89 across SAST + DAST
        self.assertIn("CODE_TO_RUNTIME_EXPOSURE", chain_types)

        graph = sg["graph"]
        node_ids = {n["id"] for n in graph["nodes"]}
        self.assertIn("project:payments-api", node_ids)
        self.assertIn("domain:SAST", node_ids)
        self.assertIn("domain:SCA", node_ids)
        self.assertIn("domain:IAC", node_ids)
        self.assertIn("domain:CONTAINER", node_ids)
        self.assertIn("pkg:openssl", node_ids)
        self.assertIn("file:app/db.py", node_ids)
        self.assertIn("cwe:CWE-89", node_ids)

        edge_types = {e["type"] for e in graph["edges"]}
        self.assertIn("cross_domain_link", edge_types)
        self.assertIn("mapped_weakness", edge_types)

    def test_empty_findings_returns_minimal_threat(self):
        sg = build_security_graph_and_threat_score({
            "app_tag": "clean-app",
            "scanners_executed": ["SAST", "SCA", "IAC"],
            "findings": [],
        })
        self.assertEqual(sg["threat_score"], 0)
        self.assertEqual(sg["threat_level"], "MINIMAL")
        self.assertEqual(sg["attack_chains"], [])


if __name__ == "__main__":
    unittest.main()
