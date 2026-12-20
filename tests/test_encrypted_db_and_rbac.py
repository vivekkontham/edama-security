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
    fastapi_mod.HTTPException = type("HTTPException", (Exception,), {"__init__": lambda self, status_code=400, detail="": setattr(self, "detail", detail)})
    fastapi_mod.Request = object
    fastapi_mod.status = types.SimpleNamespace(HTTP_401_UNAUTHORIZED=401, HTTP_403_FORBIDDEN=403)
    sys.modules["fastapi"] = fastapi_mod

from app import auth, crypto, db, logging_service


class TestEncryptedDBAndRBAC(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.orig_env = {
            k: os.environ.get(k)
            for k in ("DATA_DIR", "DATABASE_PATH", "LOGS_DIR", "DB_ENCRYPTION_KEY", "AUTH_SECRET_KEY")
        }
        os.environ["DATA_DIR"] = os.path.join(self.tmpdir.name, "data")
        os.environ["DATABASE_PATH"] = os.path.join(self.tmpdir.name, "data", "test.db")
        os.environ["LOGS_DIR"] = os.path.join(self.tmpdir.name, "logs")
        os.environ["DB_ENCRYPTION_KEY"] = "test-master-encryption-key-2026"
        os.environ["AUTH_SECRET_KEY"] = "test-jwt-hmac-secret-2026"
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

    def test_projects_reports_vulnerabilities_and_logs_stored_encrypted(self):
        project = {
            "project_id": "proj-sec-01",
            "name": "Secret Vault Service",
            "app_tag": "secret-vault",
            "description": "SUPER_SENSITIVE_PROJECT_DESC",
            "owner": "SecOps",
            "created_by": "admin",
            "targets": {
                "git_url": "https://github.com/org/private-secret-repo.git",
                "git_branch": "main",
                "docker_image": "ghcr.io/org/vault:1.2",
            },
            "created_at": "2026-12-18T00:00:00+00:00",
            "updated_at": "2026-12-18T00:00:00+00:00",
        }
        db.save_project(project)

        report = {
            "report_version": "2.0",
            "scan_id": "secret-vault-1122",
            "project_id": "proj-sec-01",
            "app_tag": "secret-vault",
            "started_at": "2026-12-18T00:01:00+00:00",
            "timestamp": "2026-12-18T00:02:00+00:00",
            "duration_seconds": 60.0,
            "targets": {"git": {"url": "https://github.com/org/private-secret-repo.git"}},
            "scanners_executed": ["SAST", "SCA"],
            "summary": {
                "total": 1,
                "critical": 1,
                "high": 0,
                "medium": 0,
                "low": 0,
                "info": 0,
                "risk_score": 25,
                "risk_rating": "CRITICAL",
                "threat_score": 88,
                "threat_level": "CRITICAL",
            },
            "security_graph": {"threat_score": 88, "threat_level": "CRITICAL", "attack_chains": []},
            "findings": [
                {
                    "id": "FND-0001",
                    "scanner": "Semgrep",
                    "domain": "SAST",
                    "rule_id": "python.sqli",
                    "title": "CONFIDENTIAL_SQLI_TITLE",
                    "severity": "CRITICAL",
                    "location": "app/secret_handler.py:42",
                    "description": "CONFIDENTIAL_VULN_DESCRIPTION",
                    "remediation": "Use parameterized queries.",
                    "standards": ["CWE-89"],
                }
            ],
        }
        db.save_report_and_findings(report, triggered_by="alice")
        logging_service.log_scan_event(
            "secret-vault-1122",
            "Scanner completed",
            domain="SCA",
            tool="trivy-fs",
            raw_output="RAW_SCANNER_SECRET_OUTPUT",
        )
        logging_service.log_app_event(
            "INFO",
            "auth",
            "login_success",
            "User signed in",
            username="alice",
            details={"secret_meta": "CONFIDENTIAL_AUDIT_DETAIL"},
        )

        # Verify raw SQLite columns are AES-256-GCM encrypted and do NOT contain plaintext
        conn = sqlite3.connect(db.get_db_path())
        proj_cipher = conn.execute("SELECT encrypted_payload FROM projects").fetchone()[0]
        scan_cipher = conn.execute("SELECT encrypted_report FROM scans").fetchone()[0]
        vuln_cipher = conn.execute("SELECT encrypted_data FROM vulnerabilities").fetchone()[0]
        slog_cipher = conn.execute("SELECT encrypted_raw_output FROM scan_logs").fetchone()[0]
        alog_cipher = conn.execute("SELECT encrypted_details FROM application_logs").fetchone()[0]
        conn.close()

        for ct in (proj_cipher, scan_cipher, vuln_cipher, slog_cipher, alog_cipher):
            self.assertTrue(crypto.is_encrypted(ct))

        self.assertNotIn("SUPER_SENSITIVE_PROJECT_DESC", proj_cipher)
        self.assertNotIn("CONFIDENTIAL_SQLI_TITLE", scan_cipher)
        self.assertNotIn("CONFIDENTIAL_VULN_DESCRIPTION", vuln_cipher)
        self.assertNotIn("RAW_SCANNER_SECRET_OUTPUT", slog_cipher)
        self.assertNotIn("CONFIDENTIAL_AUDIT_DETAIL", alog_cipher)

        # Verify clean decryption & vulnerability triage workflow
        loaded_proj = db.get_project("proj-sec-01")
        self.assertEqual(loaded_proj["description"], "SUPER_SENSITIVE_PROJECT_DESC")

        loaded_rep = db.get_report("secret-vault-1122")
        self.assertEqual(loaded_rep["findings"][0]["title"], "CONFIDENTIAL_SQLI_TITLE")

        vulns = db.list_vulnerabilities(app_tag="secret-vault")
        self.assertEqual(vulns["total"], 1)
        vid = vulns["items"][0]["vuln_id"]
        triaged = db.update_vulnerability_triage(vid, status="MITIGATED", assignee="bob", triage_note="Patched in PR #12")
        self.assertEqual(triaged["status"], "MITIGATED")
        self.assertEqual(triaged["assignee"], "bob")
        self.assertEqual(triaged["triage_note"], "Patched in PR #12")

        slogs = logging_service.clean_console_output(db.query_scan_logs("secret-vault-1122")[0]["raw_output"])
        self.assertEqual(slogs, "RAW_SCANNER_SECRET_OUTPUT")

    def test_user_onboarding_invites_and_rbac_permissions(self):
        self.assertEqual(db.count_users(), 0)
        admin = auth.create_user_record(
            username="rootadmin",
            email="admin@example.com",
            full_name="Root Admin",
            password="StrongPassword123",
            role="admin",
        )
        self.assertTrue(auth.verify_password("StrongPassword123", admin["password_hash"]))
        self.assertFalse(auth.verify_password("WrongPassword", admin["password_hash"]))

        tok = auth.create_access_token(admin)
        decoded = auth.decode_access_token(tok)
        self.assertIsNotNone(decoded)
        self.assertEqual(decoded["sub"], admin["user_id"])
        self.assertEqual(decoded["role"], "admin")

        # Invite onboarding
        invite, raw_token = auth.create_invite_record(
            email="eng@example.com",
            role="security_engineer",
            created_by=admin["username"],
            assigned_projects=["payments-api"],
        )
        fetched_inv = db.get_invite_by_token_hash(auth.hash_invite_token(raw_token))
        self.assertIsNotNone(fetched_inv)
        self.assertEqual(fetched_inv["role"], "security_engineer")
        self.assertEqual(fetched_inv["assigned_projects"], ["payments-api"])

        eng = auth.create_user_record(
            username="seceng",
            email="eng@example.com",
            full_name="Sec Engineer",
            password="EngPassword123",
            role=fetched_inv["role"],
            assigned_projects=fetched_inv["assigned_projects"],
        )
        db.mark_invite_used(fetched_inv["invite_id"])

        viewer = auth.create_user_record(
            username="auditor",
            email="auditor@example.com",
            full_name="External Auditor",
            password="ViewerPassword123",
            role="viewer",
        )

        # RBAC Permission checks
        self.assertTrue(auth.has_permission(admin, "users:manage"))
        self.assertTrue(auth.has_permission(eng, "projects:write"))
        self.assertTrue(auth.has_permission(eng, "scans:run"))
        self.assertFalse(auth.has_permission(eng, "users:manage"))
        self.assertFalse(auth.has_permission(viewer, "scans:run"))
        self.assertFalse(auth.has_permission(viewer, "vulnerabilities:triage"))
        self.assertTrue(auth.has_permission(viewer, "reports:read"))

        # Project scoping check
        self.assertTrue(auth.has_project_access(eng, app_tag="payments-api"))
        self.assertFalse(auth.has_project_access(eng, app_tag="other-app"))
        self.assertTrue(auth.has_project_access(admin, app_tag="other-app"))


if __name__ == "__main__":
    unittest.main()
