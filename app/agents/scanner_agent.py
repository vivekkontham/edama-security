import json
import os
import time
import docker
from docker.errors import ContainerError, ImageNotFound, APIError
from app.celery_app import celery_app
from app.logging_service import clean_console_output, log_scan_event

_client = None


def _get_docker_client():
    global _client
    if _client is None:
        _client = docker.from_env()
    return _client


def _ensure_trivy_cache_dir(workspace: str, subdir: str) -> str:
    root = os.path.dirname(os.path.abspath(workspace))
    cache_dir = os.path.join(root, "_trivy_cache", subdir)
    os.makedirs(cache_dir, exist_ok=True)
    try:
        os.chmod(os.path.join(root, "_trivy_cache"), 0o777)
        os.chmod(cache_dir, 0o777)
    except OSError:
        pass
    return cache_dir


def _run_container(image: str, command: list, volumes: dict, env: dict | None = None) -> tuple[int, str]:
    """Runs an ephemeral scanner container and returns (exit_code, cleaned_logs)."""
    try:
        output = _get_docker_client().containers.run(
            image=image,
            command=command,
            volumes=volumes,
            environment=env or {},
            remove=True,
            detach=False,
            stdout=True,
            stderr=True,
        )
        raw = output.decode("utf-8", errors="ignore") if isinstance(output, bytes) else str(output)
        return 0, clean_console_output(raw)
    except ContainerError as ce:
        # Many security scanners return non-zero exit codes when vulnerabilities are found
        stderr_text = ce.stderr.decode("utf-8", errors="ignore") if isinstance(ce.stderr, bytes) else str(ce.stderr or "")
        return ce.exit_status, clean_console_output(stderr_text)
    except (ImageNotFound, APIError, Exception) as err:
        return -1, clean_console_output(str(err))


@celery_app.task(name="scanner.sast")
def run_sast(plan: dict) -> dict:
    start = time.monotonic()
    scan_id = plan["scan_id"]
    repo_dir = plan["targets"]["repo_dir"]
    out_file = os.path.join(plan["workspace"], "sast.json")
    log_scan_event(scan_id, "Starting Semgrep SAST container", domain="SAST", tool="semgrep", stage="start")
    code, logs = _run_container(
        image="semgrep/semgrep:latest",
        command=["semgrep", "scan", "--config=auto", "--json", "-o", "/out/sast.json", "/src"],
        volumes={
            repo_dir: {"bind": "/src", "mode": "ro"},
            plan["workspace"]: {"bind": "/out", "mode": "rw"},
        },
        env={"SEMGREP_SEND_METRICS": "off"},
    )
    if not os.path.exists(out_file):
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump({"error": logs, "exit_code": code}, f)
    duration = round(time.monotonic() - start, 2)
    level = "ERROR" if (code == -1 or not os.path.exists(out_file)) else "INFO"
    log_scan_event(
        scan_id,
        f"Semgrep finished with exit_code={code} in {duration}s",
        domain="SAST",
        tool="semgrep",
        stage="complete",
        level=level,
        raw_output=logs,
        exit_code=code,
        duration_seconds=duration,
    )
    return {
        "domain": "SAST",
        "tool": "semgrep",
        "output_file": out_file,
        "exit_code": code,
        "duration_seconds": duration,
    }


@celery_app.task(name="scanner.sca")
def run_sca(plan: dict) -> dict:
    start = time.monotonic()
    scan_id = plan["scan_id"]
    repo_dir = plan["targets"]["repo_dir"]
    out_file = os.path.join(plan["workspace"], "sca.json")
    cache_dir = _ensure_trivy_cache_dir(plan["workspace"], "fs")

    log_scan_event(
        scan_id,
        "Starting Trivy FS SCA & Secrets scan (--offline-scan enabled with persistent DB cache)",
        domain="SCA",
        tool="trivy-fs",
        stage="start",
    )

    volumes = {
        repo_dir: {"bind": "/src", "mode": "ro"},
        plan["workspace"]: {"bind": "/out", "mode": "rw"},
        cache_dir: {"bind": "/root/.cache/trivy", "mode": "rw"},
    }
    env = {"TRIVY_NO_PROGRESS": "true", "TRIVY_SKIP_VERSION_CHECK": "true"}

    # --offline-scan prevents remote Maven/PyPI/NPM API lookups that cause 429 Too Many Requests failures
    cmd = [
        "fs",
        "--scanners",
        "vuln,secret",
        "--offline-scan",
        "--quiet",
        "--skip-version-check",
        "--format",
        "json",
        "-o",
        "/out/sca.json",
        "/src",
    ]
    code, logs = _run_container(
        image="aquasec/trivy:latest",
        command=cmd,
        volumes=volumes,
        env=env,
    )

    # Fallback: if Trivy failed (e.g., DB mirror / Java DB rate-limit) and output wasn't produced, retry skipping DB updates if cached DB exists
    if not os.path.exists(out_file) or (code != 0 and not os.path.getsize(out_file) if os.path.exists(out_file) else False):
        has_cached_db = os.path.exists(os.path.join(cache_dir, "db", "trivy.db"))
        fallback_cmd = [
            "fs",
            "--scanners",
            "vuln,secret",
            "--offline-scan",
            "--quiet",
            "--skip-version-check",
            "--skip-java-db-update",
        ]
        if has_cached_db:
            fallback_cmd.append("--skip-db-update")
        fallback_cmd.extend(["--format", "json", "-o", "/out/sca.json", "/src"])
        log_scan_event(
            scan_id,
            f"Retrying Trivy FS SCA scan with fallback flags (previous exit_code={code})",
            domain="SCA",
            tool="trivy-fs",
            stage="retry",
            level="WARNING",
            raw_output=logs,
        )
        code, retry_logs = _run_container(
            image="aquasec/trivy:latest",
            command=fallback_cmd,
            volumes=volumes,
            env=env,
        )
        logs = "\n".join(part for part in (logs, retry_logs) if part)

    if not os.path.exists(out_file):
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump({"error": logs, "exit_code": code}, f)

    duration = round(time.monotonic() - start, 2)
    level = "ERROR" if code != 0 else "INFO"
    log_scan_event(
        scan_id,
        f"Trivy FS SCA finished with exit_code={code} in {duration}s",
        domain="SCA",
        tool="trivy-fs",
        stage="complete",
        level=level,
        raw_output=logs,
        exit_code=code,
        duration_seconds=duration,
    )
    return {
        "domain": "SCA",
        "tool": "trivy-fs",
        "output_file": out_file,
        "exit_code": code,
        "duration_seconds": duration,
    }


@celery_app.task(name="scanner.iac")
def run_iac(plan: dict) -> dict:
    start = time.monotonic()
    scan_id = plan["scan_id"]
    repo_dir = plan["targets"]["repo_dir"]
    out_file = os.path.join(plan["workspace"], "iac.json")

    log_scan_event(scan_id, "Starting Checkov IaC scan", domain="IAC", tool="checkov", stage="start")
    code, logs = _run_container(
        image="bridgecrew/checkov:latest",
        command=["-d", "/src", "-o", "json", "--output-file-path", "/out", "--soft-fail", "--quiet"],
        volumes={
            repo_dir: {"bind": "/src", "mode": "ro"},
            plan["workspace"]: {"bind": "/out", "mode": "rw"},
        },
    )
    generated = os.path.join(plan["workspace"], "results_json.json")
    if os.path.exists(generated):
        os.rename(generated, out_file)
    elif not os.path.exists(out_file):
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump({"error": logs, "exit_code": code}, f)

    duration = round(time.monotonic() - start, 2)
    level = "ERROR" if code == -1 else "INFO"
    log_scan_event(
        scan_id,
        f"Checkov IaC finished with exit_code={code} in {duration}s",
        domain="IAC",
        tool="checkov",
        stage="complete",
        level=level,
        raw_output=logs,
        exit_code=code,
        duration_seconds=duration,
    )
    return {
        "domain": "IAC",
        "tool": "checkov",
        "output_file": out_file,
        "exit_code": code,
        "duration_seconds": duration,
    }


@celery_app.task(name="scanner.container")
def run_container_scan(plan: dict) -> dict:
    start = time.monotonic()
    scan_id = plan["scan_id"]
    docker_cfg = plan["targets"]["docker"]
    out_file = os.path.join(plan["workspace"], "container.json")
    cache_dir = _ensure_trivy_cache_dir(plan["workspace"], "image")

    env = {"TRIVY_NO_PROGRESS": "true", "TRIVY_SKIP_VERSION_CHECK": "true"}
    if docker_cfg.get("username") and docker_cfg.get("password"):
        env["TRIVY_USERNAME"] = docker_cfg["username"]
        env["TRIVY_PASSWORD"] = docker_cfg["password"]
    if docker_cfg.get("registry_url"):
        env["TRIVY_REGISTRY_URL"] = docker_cfg["registry_url"]

    log_scan_event(
        scan_id,
        f"Starting Trivy Image scan for {docker_cfg['image']}",
        domain="CONTAINER",
        tool="trivy-image",
        stage="start",
    )
    volumes = {
        plan["workspace"]: {"bind": "/out", "mode": "rw"},
        cache_dir: {"bind": "/root/.cache/trivy", "mode": "rw"},
    }
    code, logs = _run_container(
        image="aquasec/trivy:latest",
        command=["image", "--quiet", "--skip-version-check", "--format", "json", "-o", "/out/container.json", docker_cfg["image"]],
        volumes=volumes,
        env=env,
    )
    if not os.path.exists(out_file) and os.path.exists(os.path.join(cache_dir, "db", "trivy.db")):
        log_scan_event(
            scan_id,
            f"Retrying Trivy Image scan offline using cached DB (previous exit_code={code})",
            domain="CONTAINER",
            tool="trivy-image",
            stage="retry",
            level="WARNING",
            raw_output=logs,
        )
        code, retry_logs = _run_container(
            image="aquasec/trivy:latest",
            command=[
                "image",
                "--offline-scan",
                "--skip-db-update",
                "--skip-java-db-update",
                "--quiet",
                "--skip-version-check",
                "--format",
                "json",
                "-o",
                "/out/container.json",
                docker_cfg["image"],
            ],
            volumes=volumes,
            env=env,
        )
        logs = "\n".join(part for part in (logs, retry_logs) if part)

    if not os.path.exists(out_file):
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump({"error": logs, "exit_code": code}, f)

    duration = round(time.monotonic() - start, 2)
    level = "ERROR" if code != 0 else "INFO"
    log_scan_event(
        scan_id,
        f"Trivy Image finished with exit_code={code} in {duration}s",
        domain="CONTAINER",
        tool="trivy-image",
        stage="complete",
        level=level,
        raw_output=logs,
        exit_code=code,
        duration_seconds=duration,
    )
    return {
        "domain": "CONTAINER",
        "tool": "trivy-image",
        "output_file": out_file,
        "exit_code": code,
        "duration_seconds": duration,
    }


@celery_app.task(name="scanner.dast")
def run_dast(plan: dict) -> dict:
    start = time.monotonic()
    scan_id = plan["scan_id"]
    web_url = plan["targets"]["web_url"]
    out_file = os.path.join(plan["workspace"], "dast.json")

    log_scan_event(scan_id, f"Starting OWASP ZAP baseline scan for {web_url}", domain="DAST", tool="owasp-zap", stage="start")
    code, logs = _run_container(
        image="ghcr.io/zaproxy/zaproxy:stable",
        command=["zap-baseline.py", "-t", web_url, "-J", "dast.json", "-I"],
        volumes={plan["workspace"]: {"bind": "/zap/wrk", "mode": "rw"}},
    )
    if not os.path.exists(out_file):
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump({"error": logs, "exit_code": code}, f)

    duration = round(time.monotonic() - start, 2)
    level = "ERROR" if code == -1 else "INFO"
    log_scan_event(
        scan_id,
        f"OWASP ZAP finished with exit_code={code} in {duration}s",
        domain="DAST",
        tool="owasp-zap",
        stage="complete",
        level=level,
        raw_output=logs,
        exit_code=code,
        duration_seconds=duration,
    )
    return {
        "domain": "DAST",
        "tool": "owasp-zap",
        "output_file": out_file,
        "exit_code": code,
        "duration_seconds": duration,
    }
