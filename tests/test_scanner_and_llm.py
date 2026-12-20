import json
import os
import sys
import tempfile
import types
import unittest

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

if "docker" not in sys.modules:
    docker_mod = types.ModuleType("docker")
    errors_mod = types.ModuleType("docker.errors")
    errors_mod.ContainerError = type("ContainerError", (Exception,), {})
    errors_mod.ImageNotFound = type("ImageNotFound", (Exception,), {})
    errors_mod.APIError = type("APIError", (Exception,), {})
    docker_mod.errors = errors_mod
    docker_mod.from_env = lambda: None
    sys.modules["docker"] = docker_mod
    sys.modules["docker.errors"] = errors_mod

if "openai" not in sys.modules:
    openai_mod = types.ModuleType("openai")
    openai_mod.OpenAI = object
    sys.modules["openai"] = openai_mod

from app.agents import reporting_agent, scanner_agent
from app import crypto, db


class TestScannerFixesAndOllamaLLM(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.orig_env = {
            k: os.environ.get(k)
            for k in ("DATA_DIR", "DATABASE_PATH", "LOGS_DIR", "LLM_API_KEY", "LLM_BASE_URL", "LLM_MODEL")
        }
        os.environ["DATA_DIR"] = os.path.join(self.tmpdir.name, "data")
        os.environ["DATABASE_PATH"] = os.path.join(self.tmpdir.name, "data", "test.db")
        os.environ["LOGS_DIR"] = os.path.join(self.tmpdir.name, "logs")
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

    def test_sca_uses_offline_scan_persistent_cache_and_fallback(self):
        ws = os.path.join(self.tmpdir.name, "ws", "scan-sca-1")
        repo = os.path.join(ws, "repo")
        os.makedirs(repo, exist_ok=True)
        calls = []

        orig_run = scanner_agent._run_container

        def fake_run(image, command, volumes, env=None):
            calls.append({"image": image, "command": command, "volumes": volumes, "env": env})
            if len(calls) == 1:
                # Simulate cache DB already populated from earlier scan, first attempt failed on Java DB update
                cache_bind = [k for k, v in volumes.items() if v.get("bind") == "/root/.cache/trivy"][0]
                os.makedirs(os.path.join(cache_bind, "db"), exist_ok=True)
                with open(os.path.join(cache_bind, "db", "trivy.db"), "w", encoding="utf-8") as f:
                    f.write("cached")
                return 1, "simulated java db 429"
            # Second attempt writes valid sca.json
            with open(os.path.join(ws, "sca.json"), "w", encoding="utf-8") as f:
                json.dump({"SchemaVersion": 2, "Results": []}, f)
            return 0, "ok"

        scanner_agent._run_container = fake_run
        try:
            res = scanner_agent.run_sca({"scan_id": "scan-sca-1", "workspace": ws, "targets": {"repo_dir": repo}})
        finally:
            scanner_agent._run_container = orig_run

        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(len(calls), 2)
        self.assertIn("--offline-scan", calls[0]["command"])
        self.assertIn("--quiet", calls[0]["command"])
        self.assertIn("--skip-db-update", calls[1]["command"])
        self.assertIn("--skip-java-db-update", calls[1]["command"])
        self.assertTrue(any(v.get("bind") == "/root/.cache/trivy" for v in calls[0]["volumes"].values()))

    def test_iac_checkov_does_not_pass_removed_no_guide_flag(self):
        ws = os.path.join(self.tmpdir.name, "ws", "scan-iac-1")
        repo = os.path.join(ws, "repo")
        os.makedirs(repo, exist_ok=True)
        captured_cmds = []

        orig_run = scanner_agent._run_container

        def fake_run(image, command, volumes, env=None):
            captured_cmds.append(command)
            with open(os.path.join(ws, "results_json.json"), "w", encoding="utf-8") as f:
                json.dump([], f)
            return 0, ""

        scanner_agent._run_container = fake_run
        try:
            res = scanner_agent.run_iac({"scan_id": "scan-iac-1", "workspace": ws, "targets": {"repo_dir": repo}})
        finally:
            scanner_agent._run_container = orig_run

        self.assertEqual(res["exit_code"], 0)
        self.assertNotIn("--no-guide", captured_cmds[0])
        self.assertTrue(os.path.exists(os.path.join(ws, "iac.json")))

    def test_ollama_probe_and_compact_telemetry_prompt(self):
        os.environ["LLM_API_KEY"] = "ollama"
        os.environ["LLM_BASE_URL"] = "http://127.0.0.1:11434/v1"
        os.environ["LLM_MODEL"] = "qwen3.5:4b"

        # Verify noisy progress bar errors are compacted for LLM prompt
        noisy_details = [
            {
                "domain": "SCA",
                "tool": "trivy-fs",
                "status": "FAILED",
                "findings_count": 0,
                "duration_seconds": 120.0,
                "errors": ["1.2 MiB / 148.81 MiB [---] 10% ETA 10s" * 50 + "\nActual error: 429"],
            }
        ]
        compacted = reporting_agent._compact_scanner_details_for_llm(noisy_details)
        self.assertLess(len(json.dumps(compacted)), 400)

        # Verify Docker URL candidate priority
        orig_in_docker = reporting_agent._is_in_docker
        reporting_agent._is_in_docker = lambda: True
        try:
            urls = reporting_agent._candidate_base_urls("http://127.0.0.1:11434/v1")
            self.assertEqual(urls[0], "http://host.docker.internal:11434/v1")
            self.assertIn("http://127.0.0.1:11434/v1", urls)
        finally:
            reporting_agent._is_in_docker = orig_in_docker


if __name__ == "__main__":
    unittest.main()
