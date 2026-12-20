from datetime import datetime, timezone
import os
import shutil
import subprocess
import uuid
from urllib.parse import urlparse, urlunparse
from app.logging_service import log_scan_event
from app.models import ScanRequest

WORKSPACE_ROOT = os.getenv("WORKSPACE_ROOT", "/tmp/devsecops_workspaces")


class InputAgent:
    """
    Agent 1: Validates incoming scan targets, securely clones Git repositories
    into isolated per-scan workspaces, and builds the dynamic execution plan.
    """

    def prepare_scan(self, request: ScanRequest) -> dict:
        scan_id = f"{request.app_tag}-{uuid.uuid4().hex[:8]}"
        workspace = os.path.join(WORKSPACE_ROOT, scan_id)
        os.makedirs(workspace, exist_ok=True)
        # Ensure sibling containers (e.g., ZAP non-root user) can write outputs
        os.chmod(workspace, 0o777)

        plan = {
            "scan_id": scan_id,
            "project_id": request.project_id,
            "app_tag": request.app_tag,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "workspace": workspace,
            "scanners_to_run": [],
            "targets": {},
            "target_summary": {},
        }

        try:
            log_scan_event(scan_id, f"Initializing scan workspace at {workspace}", stage="input", level="INFO")
            # 1. Git Repository Input -> Enables SAST, SCA, IaC
            if request.git:
                repo_dir = os.path.join(workspace, "repo")
                log_scan_event(
                    scan_id,
                    f"Cloning Git repository {request.git.url} (branch: {request.git.branch})",
                    stage="input",
                    level="INFO",
                )
                clone_url = self._inject_git_auth(
                    str(request.git.url), request.git.username, request.git.token
                )
                result = subprocess.run(
                    [
                        "git",
                        "clone",
                        "--depth",
                        "1",
                        "-b",
                        request.git.branch,
                        clone_url,
                        repo_dir,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                if result.returncode != 0:
                    # Mask token in error output
                    err_msg = result.stderr
                    if request.git.token:
                        err_msg = err_msg.replace(request.git.token, "***")
                    log_scan_event(scan_id, f"Git clone failed: {err_msg.strip()}", stage="input", level="ERROR")
                    raise RuntimeError(f"Git clone failed: {err_msg.strip()}")

                commit_info = self._read_git_commit_info(repo_dir)
                plan["scanners_to_run"].extend(["SAST", "SCA", "IAC"])
                plan["targets"]["repo_dir"] = repo_dir
                plan["target_summary"]["git"] = {
                    "url": str(request.git.url),
                    "branch": request.git.branch,
                    "auth_configured": bool(request.git.token),
                    **commit_info,
                }
                log_scan_event(
                    scan_id,
                    f"Git repository cloned cleanly (commit: {commit_info.get('commit_short') or 'N/A'})",
                    stage="input",
                    level="INFO",
                )

            # 2. Docker Image Input -> Enables Container Security
            if request.docker:
                plan["scanners_to_run"].append("CONTAINER")
                plan["targets"]["docker"] = request.docker.model_dump()
                plan["target_summary"]["docker"] = {
                    "image": request.docker.image,
                    "registry_url": request.docker.registry_url,
                    "auth_configured": bool(request.docker.username and request.docker.password),
                }
                log_scan_event(scan_id, f"Scheduled Container scan for image {request.docker.image}", stage="input")

            # 3. Web Application URL Input -> Enables DAST
            if request.web_url:
                plan["scanners_to_run"].append("DAST")
                plan["targets"]["web_url"] = str(request.web_url)
                plan["target_summary"]["web_url"] = str(request.web_url)
                log_scan_event(scan_id, f"Scheduled DAST scan for {request.web_url}", stage="input")

            if not plan["scanners_to_run"]:
                raise ValueError(
                    "At least one scan target (git, docker, or web_url) must be provided."
                )

            log_scan_event(
                scan_id,
                f"Execution plan ready. Dispatching {len(plan['scanners_to_run'])} scanners: {', '.join(plan['scanners_to_run'])}",
                stage="input",
            )
            return plan
        except Exception:
            shutil.rmtree(workspace, ignore_errors=True)
            raise

    @staticmethod
    def _read_git_commit_info(repo_dir: str) -> dict:
        """Captures lightweight commit metadata from the cloned repo without failing the scan."""
        try:
            res = subprocess.run(
                ["git", "-C", repo_dir, "log", "-1", "--format=%H%n%h%n%s%n%cI"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if res.returncode == 0 and res.stdout.strip():
                lines = res.stdout.strip().splitlines()
                return {
                    "commit_sha": lines[0] if len(lines) > 0 else None,
                    "commit_short": lines[1] if len(lines) > 1 else None,
                    "commit_message": lines[2] if len(lines) > 2 else None,
                    "commit_date": lines[3] if len(lines) > 3 else None,
                }
        except Exception:
            pass
        return {}

    @staticmethod
    def _inject_git_auth(url: str, username: str | None, token: str | None) -> str:
        if not token:
            return url
        parsed = urlparse(url)
        user = username or "oauth2"
        netloc = f"{user}:{token}@{parsed.netloc}"
        return urlunparse(parsed._replace(netloc=netloc))
