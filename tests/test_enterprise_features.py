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

from app import crypto, db, legal
from app.security_middleware import LoginBruteForceGuard, SlidingWindowRateLimiter, rate_limit_bucket_for_path


class TestEnterpriseHardeningAndGovernance(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.orig_env = {
            k: os.environ.get(k)
            for k in ("DATA_DIR", "DATABASE_PATH", "LOGS_DIR", "DB_ENCRYPTION_KEY", "AUTH_SECRET_KEY")
        }
        os.environ["DATA_DIR"] = os.path.join(self.tmpdir.name, "data")
        os.environ["DATABASE_PATH"] = os.path.join(self.tmpdir.name, "data", "test.db")
        os.environ["LOGS_DIR"] = os.path.join(self.tmpdir.name, "logs")
        os.environ["DB_ENCRYPTION_KEY"] = "test-enterprise-key-2026"
        os.environ["AUTH_SECRET_KEY"] = "test-enterprise-jwt-2026"
        crypto.reset_encryption_cache()
        db.reset_db_cache()
        db.ensure_initialized()

    def tearDown(self):
        for k, v in self.orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        crypto.reset_encryption_cache()
        db.reset_db_cache()
        self.tmpdir.cleanup()

    def test_database_migrations_and_atomic_transaction_rollback(self):
        migrations = db.get_migration_status()
        versions = [m["version"] for m in migrations]
        self.assertEqual(versions, ["001", "002", "003"])

        # Re-running ensure_initialized should remain idempotent
        db.reset_db_cache()
        db.ensure_initialized()
        self.assertEqual([m["version"] for m in db.get_migration_status()], ["001", "002", "003"])

        # Atomic transaction rollback test
        with self.assertRaises(RuntimeError):
            with db.transaction() as conn:
                conn.execute(
                    "INSERT INTO projects (project_id, app_tag, name, owner, created_by, encrypted_payload, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    ("proj-tx", "tx-tag", "TX Test", "owner", "admin", "enc", "2026-12-20T00:00:00Z", "2026-12-20T00:00:00Z"),
                )
                raise RuntimeError("Simulated mid-transaction failure")

        self.assertIsNone(db.get_project("proj-tx"))

    def test_rate_limiter_and_login_brute_force_guard(self):
        rl = SlidingWindowRateLimiter()
        for i in range(5):
            allowed, rem, retry = rl.check("auth", "10.0.0.1", limit=5, window_seconds=60)
            self.assertTrue(allowed)
            self.assertEqual(rem, 4 - i)
            self.assertEqual(retry, 0)

        allowed, rem, retry = rl.check("auth", "10.0.0.1", limit=5, window_seconds=60)
        self.assertFalse(allowed)
        self.assertEqual(rem, 0)
        self.assertGreaterEqual(retry, 1)

        # Different IP stays unaffected
        allowed_other, _, _ = rl.check("auth", "10.0.0.2", limit=5, window_seconds=60)
        self.assertTrue(allowed_other)

        self.assertIsNone(rate_limit_bucket_for_path("/health", "GET"))
        self.assertEqual(rate_limit_bucket_for_path("/auth/login", "POST")[0], "auth")
        self.assertEqual(rate_limit_bucket_for_path("/scans/trigger", "POST")[0], "scan_trigger")

        guard = LoginBruteForceGuard(max_attempts=3, lockout_seconds=120)
        self.assertFalse(guard.is_locked("alice", "1.2.3.4")[0])
        guard.record_failure("alice", "1.2.3.4")
        guard.record_failure("alice", "1.2.3.4")
        locked, secs = guard.record_failure("alice", "1.2.3.4")
        self.assertTrue(locked)
        self.assertGreater(secs, 0)
        self.assertTrue(guard.is_locked("alice", "1.2.3.4")[0])
        guard.record_success("alice", "1.2.3.4")
        self.assertFalse(guard.is_locked("alice", "1.2.3.4")[0])

    def test_legal_documents_consent_and_opt_in_analytics(self):
        docs = legal.list_legal_summaries()
        doc_ids = {d["id"] for d in docs}
        self.assertEqual(doc_ids, {"privacy", "terms", "cookies", "refund", "third_party", "legal_risks"})
        for did in doc_ids:
            doc = legal.get_legal_document(did)
            self.assertIsNotNone(doc)
            self.assertTrue(doc["sections"])

        c = db.record_user_consent(
            consent_id="cns-test-1",
            subject_id="usr-test-1",
            policy_version=legal.POLICY_VERSION,
            terms_accepted=True,
            privacy_accepted=True,
            necessary_cookies=True,
            analytics_cookies=True,
            ip_hash="abc123",
        )
        self.assertTrue(c["analytics_cookies"])
        fetched = db.get_latest_consent("usr-test-1")
        self.assertIsNotNone(fetched)
        self.assertTrue(fetched["terms_accepted"])
        self.assertTrue(fetched["analytics_cookies"])

        db.record_analytics_event("view_opened", view_name="projects", role="admin")
        summary = db.get_analytics_summary()
        self.assertEqual(summary["total_events"], 1)
        self.assertEqual(summary["by_view"][0]["view_name"], "projects")

    def test_kubernetes_manifests_present(self):
        k8s_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "deploy", "k8s")
        expected_files = (
            "namespace.yaml",
            "configmap.yaml",
            "secret.yaml",
            "pvc.yaml",
            "redis.yaml",
            "api.yaml",
            "worker.yaml",
            "kustomization.yaml",
            "README.md",
        )
        for fname in expected_files:
            fpath = os.path.join(k8s_dir, fname)
            self.assertTrue(os.path.exists(fpath), f"Missing Kubernetes manifest: {fpath}")
            with open(fpath, "r", encoding="utf-8") as f:
                self.assertTrue(f.read().strip(), f"Empty Kubernetes manifest: {fpath}")


if __name__ == "__main__":
    unittest.main()
