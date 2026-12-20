from datetime import datetime, timezone
import logging
from logging.handlers import RotatingFileHandler
import os
import re
from threading import Lock

from app import db

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_TRIVY_PROGRESS_RE = re.compile(
    r"(?:\d+(?:\.\d+)?\s*(?:B|KiB|MiB|GiB)\s*/\s*\d+(?:\.\d+)?\s*(?:B|KiB|MiB|GiB)\s*\[[^\]]*\]\s*\d+(?:\.\d+)?%\s*[^\n]*?ETA\s*\S+)+",
    flags=re.IGNORECASE,
)

_LOGGER_LOCK = Lock()
_CONFIGURED = False


def get_logs_dir() -> str:
    explicit = os.getenv("LOGS_DIR", "").strip()
    if explicit:
        return explicit
    if os.path.exists("/.dockerenv") or os.path.isdir("/app"):
        return "/app/logs"
    reports_dir = os.getenv("REPORTS_DIR", "/app/reports")
    return os.path.join(os.path.dirname(os.path.abspath(reports_dir)), "logs")


def get_logger(name: str = "sentinelmesh") -> logging.Logger:
    global _CONFIGURED
    with _LOGGER_LOCK:
        root_logger = logging.getLogger("sentinelmesh")
        if not _CONFIGURED:
            root_logger.setLevel(logging.INFO)
            fmt = logging.Formatter("%(asctime)s [%(levelname)s] [%(name)s] %(message)s")

            sh = logging.StreamHandler()
            sh.setFormatter(fmt)
            root_logger.addHandler(sh)

            try:
                logs_dir = get_logs_dir()
                os.makedirs(logs_dir, exist_ok=True)
                fh = RotatingFileHandler(
                    os.path.join(logs_dir, "application.log"),
                    maxBytes=5 * 1024 * 1024,
                    backupCount=5,
                    encoding="utf-8",
                )
                fh.setFormatter(fmt)
                root_logger.addHandler(fh)
            except Exception:
                pass
            _CONFIGURED = True
    return logging.getLogger(name)


def clean_console_output(raw: str | None, max_chars: int = 80000) -> str:
    """Strips ANSI escape sequences and noisy progress bar spam from scanner output."""
    if not raw:
        return ""
    text = _ANSI_RE.sub("", str(raw))
    lines = []
    for line in text.splitlines():
        if "\r" in line:
            parts = [p for p in line.split("\r") if p.strip()]
            line = parts[-1] if parts else ""
        line = _TRIVY_PROGRESS_RE.sub("[progress bar output omitted]", line)
        if line.strip():
            lines.append(line)
    cleaned = "\n".join(lines).strip()
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + "\n... [output truncated]"
    return cleaned


def log_app_event(
    level: str,
    service: str,
    event: str,
    message: str,
    user_id: str | None = None,
    username: str | None = None,
    ip_address: str | None = None,
    details: dict | None = None,
) -> None:
    logger = get_logger(f"sentinelmesh.{service}")
    lvl_num = getattr(logging, level.upper(), logging.INFO)
    actor = f" user={username}" if username else ""
    logger.log(lvl_num, f"[{event}]{actor} {message}")
    try:
        db.insert_application_log(
            level=level,
            service=service,
            event=event,
            message=message,
            user_id=user_id,
            username=username,
            ip_address=ip_address,
            details=details,
        )
    except Exception as exc:
        logger.warning(f"Failed to persist application log to DB: {exc}")


def log_scan_event(
    scan_id: str,
    message: str,
    domain: str | None = None,
    tool: str | None = None,
    stage: str = "pipeline",
    level: str = "INFO",
    raw_output: str | None = None,
    exit_code: int | None = None,
    duration_seconds: float | None = None,
) -> None:
    logger = get_logger("sentinelmesh.scanner")
    lvl_num = getattr(logging, level.upper(), logging.INFO)
    prefix = f"[{scan_id}]" + (f"[{domain}]" if domain else "")
    logger.log(lvl_num, f"{prefix} ({stage}) {message}")

    cleaned_raw = clean_console_output(raw_output) if raw_output else None
    ts = datetime.now(timezone.utc).isoformat()

    try:
        scan_logs_dir = os.path.join(get_logs_dir(), "scans")
        os.makedirs(scan_logs_dir, exist_ok=True)
        with open(os.path.join(scan_logs_dir, f"{scan_id}.log"), "a", encoding="utf-8") as f:
            f.write(f"{ts} [{level.upper()}] {prefix} ({stage}) {message}\n")
            if cleaned_raw:
                f.write(f"{cleaned_raw}\n")
    except Exception:
        pass

    try:
        db.insert_scan_log(
            scan_id=scan_id,
            message=message,
            domain=domain,
            tool=tool,
            stage=stage,
            level=level,
            raw_output=cleaned_raw,
            exit_code=exit_code,
            duration_seconds=duration_seconds,
            created_at=ts,
        )
    except Exception as exc:
        logger.warning(f"Failed to persist scan log to DB: {exc}")
