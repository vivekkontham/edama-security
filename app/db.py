import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from threading import Lock
from typing import Any

from app.crypto import decrypt_json, decrypt_str, encrypt_json, encrypt_str, get_encryption_status

_SCHEMA_LOCK = Lock()
_INITIALIZED_PATH: str | None = None


def get_db_path() -> str:
    explicit = os.getenv("DATABASE_PATH", "").strip()
    if explicit:
        return explicit
    data_dir = os.getenv("DATA_DIR", "").strip()
    if not data_dir:
        if os.path.exists("/.dockerenv") or os.path.isdir("/app"):
            data_dir = "/app/data"
        else:
            reports_dir = os.getenv("REPORTS_DIR", "/app/reports")
            data_dir = os.path.join(os.path.dirname(os.path.abspath(reports_dir)), "data")
    return os.path.join(data_dir, "sentinelmesh.db")


def using_postgres():
    return bool(os.getenv("EDAMA_POSTGRES_DSN"))


@contextmanager
def get_conn():
    if using_postgres():
        from app.postgres import connection
        ensure_initialized()
        with connection() as conn:
            yield conn
        return
    db_path = get_db_path()
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    ensure_initialized()
    conn = sqlite3.connect(db_path, timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=10000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@contextmanager
def transaction():
    """Explicit atomic SQLite write transaction (BEGIN IMMEDIATE ... COMMIT / ROLLBACK)."""
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise


def _column_exists(conn: sqlite3.Connection, table: str, column: str) -> bool:
    if hasattr(conn, "raw"):
        return bool(conn.execute("SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=? AND column_name=?", (table,column)).fetchone())
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return any(r[1] == column for r in rows)


def workspace():
    return os.environ.get("EDAMA_WORKSPACE", "local")


def _apply_migrations(conn: sqlite3.Connection) -> None:
    import re
    if not re.fullmatch(r"[a-z0-9-]{1,48}", workspace()):
        raise ValueError("Invalid workspace name")
    conn.execute("INSERT INTO workspace_identity(slot,workspace) VALUES(1,?) ON CONFLICT(slot) DO NOTHING", (workspace(),))
    if conn.execute("SELECT workspace FROM workspace_identity WHERE slot=1").fetchone()[0] != workspace():
        raise RuntimeError("Database belongs to another workspace")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );
        """
    )
    applied = {r[0] for r in conn.execute("SELECT version FROM schema_migrations").fetchall()}
    now_iso = datetime.now(timezone.utc).isoformat()

    migrations = [
        (
            "001",
            "initial_core_indexes",
            lambda c: c.executescript(
                """
                CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
                CREATE INDEX IF NOT EXISTS idx_projects_app_tag ON projects(app_tag);
                """
            ),
        ),
        (
            "002",
            "risk_and_threat_intel_indexes",
            lambda c: c.executescript(
                """
                CREATE INDEX IF NOT EXISTS idx_risk_scan_id ON risk_assessments(scan_id);
                CREATE INDEX IF NOT EXISTS idx_ti_source ON threat_intel_entries(source);
                """
            ),
        ),
        (
            "003",
            "consent_analytics_and_compliance_audit",
            lambda c: _migration_003(c),
        ),
    ]

    for ver, name, fn in migrations:
        if ver not in applied:
            fn(conn)
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                (ver, name, now_iso),
            )


def _migration_003(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS user_consents (
            consent_id TEXT PRIMARY KEY,
            subject_id TEXT NOT NULL,
            policy_version TEXT NOT NULL,
            terms_accepted INTEGER NOT NULL DEFAULT 1,
            privacy_accepted INTEGER NOT NULL DEFAULT 1,
            necessary_cookies INTEGER NOT NULL DEFAULT 1,
            analytics_cookies INTEGER NOT NULL DEFAULT 0,
            ip_hash TEXT,
            recorded_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_consents_subject ON user_consents(subject_id, recorded_at DESC);

        CREATE TABLE IF NOT EXISTS analytics_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_name TEXT NOT NULL,
            view_name TEXT,
            role TEXT,
            recorded_at TEXT NOT NULL,
            encrypted_metadata TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_analytics_ts ON analytics_events(id DESC);
        """
    )
    if not _column_exists(conn, "users", "consent_version"):
        conn.execute("ALTER TABLE users ADD COLUMN consent_version TEXT")
    if not _column_exists(conn, "users", "consent_accepted_at"):
        conn.execute("ALTER TABLE users ADD COLUMN consent_accepted_at TEXT")


SCHEMA = """
    CREATE TABLE IF NOT EXISTS users (
        user_id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE COLLATE NOCASE,
        email TEXT NOT NULL UNIQUE COLLATE NOCASE,
        full_name TEXT NOT NULL,
        role TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1,
        assigned_projects_json TEXT NOT NULL DEFAULT '[]',
        onboarding_completed INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        last_login_at TEXT
    );

    CREATE TABLE IF NOT EXISTS factors (
        uid TEXT PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
        seed TEXT NOT NULL, revision TEXT NOT NULL, counter INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS account_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        recorded TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        subject TEXT NOT NULL, action TEXT NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON account_audit
        BEGIN SELECT RAISE(ABORT,'append only'); END;
    CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON account_audit
        BEGIN SELECT RAISE(ABORT,'append only'); END;
    CREATE TRIGGER IF NOT EXISTS audit_create AFTER INSERT ON users BEGIN
        INSERT INTO account_audit(subject,action) VALUES(NEW.user_id,'created');
    END;
    CREATE TRIGGER IF NOT EXISTS audit_login AFTER UPDATE OF last_login_at ON users
    WHEN NEW.last_login_at IS NOT OLD.last_login_at BEGIN
        INSERT INTO account_audit(subject,action) VALUES(NEW.user_id,'signed_in');
    END;
    CREATE TRIGGER IF NOT EXISTS audit_change AFTER UPDATE ON users
    WHEN NEW.role != OLD.role OR NEW.is_active != OLD.is_active
        OR NEW.password_hash != OLD.password_hash OR NEW.assigned_projects_json != OLD.assigned_projects_json
        OR NEW.full_name != OLD.full_name OR NEW.email != OLD.email OR NEW.username != OLD.username BEGIN
        INSERT INTO account_audit(subject,action) VALUES(NEW.user_id,'account_changed');
    END;
    CREATE TRIGGER IF NOT EXISTS audit_delete AFTER DELETE ON users BEGIN
        INSERT INTO account_audit(subject,action) VALUES(OLD.user_id,'deleted');
    END;
    CREATE TRIGGER IF NOT EXISTS audit_factor AFTER INSERT ON factors BEGIN
        INSERT INTO account_audit(subject,action) VALUES(NEW.uid,'mfa_enrolled');
    END;
    CREATE TABLE IF NOT EXISTS invites (
        invite_id TEXT PRIMARY KEY,
        token_hash TEXT NOT NULL UNIQUE,
        email TEXT NOT NULL,
        role TEXT NOT NULL,
        assigned_projects_json TEXT NOT NULL DEFAULT '[]',
        created_by TEXT,
        expires_at TEXT NOT NULL,
        used_at TEXT,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS projects (
        project_id TEXT PRIMARY KEY,
        app_tag TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        owner TEXT,
        created_by TEXT,
        encrypted_payload TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS scans (
        scan_id TEXT PRIMARY KEY,
        task_id TEXT,
        project_id TEXT,
        app_tag TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'PENDING',
        triggered_by TEXT,
        scanners_to_run_json TEXT NOT NULL DEFAULT '[]',
        threat_score INTEGER DEFAULT 0,
        threat_level TEXT DEFAULT 'MINIMAL',
        risk_score INTEGER DEFAULT 0,
        risk_rating TEXT DEFAULT 'PASS',
        total_findings INTEGER DEFAULT 0,
        critical_count INTEGER DEFAULT 0,
        high_count INTEGER DEFAULT 0,
        medium_count INTEGER DEFAULT 0,
        low_count INTEGER DEFAULT 0,
        info_count INTEGER DEFAULT 0,
        cross_domain_chains INTEGER DEFAULT 0,
        duration_seconds REAL,
        submitted_at TEXT NOT NULL,
        completed_at TEXT,
        cron_schedule TEXT,
        encrypted_targets TEXT,
        encrypted_report TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_scans_app_tag ON scans(app_tag);
    CREATE INDEX IF NOT EXISTS idx_scans_project_id ON scans(project_id);
    CREATE INDEX IF NOT EXISTS idx_scans_submitted_at ON scans(submitted_at DESC);

    CREATE TABLE IF NOT EXISTS vulnerabilities (
        vuln_id TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL,
        project_id TEXT,
        app_tag TEXT NOT NULL,
        finding_id TEXT NOT NULL,
        domain TEXT NOT NULL,
        scanner TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        severity TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'OPEN',
        assignee TEXT,
        cvss_score REAL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        encrypted_data TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_vuln_scan_id ON vulnerabilities(scan_id);
    CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vulnerabilities(severity);
    CREATE INDEX IF NOT EXISTS idx_vuln_domain ON vulnerabilities(domain);
    CREATE INDEX IF NOT EXISTS idx_vuln_status ON vulnerabilities(status);
    CREATE INDEX IF NOT EXISTS idx_vuln_app_tag ON vulnerabilities(app_tag);

    CREATE TABLE IF NOT EXISTS scan_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT NOT NULL,
        domain TEXT,
        tool TEXT,
        stage TEXT NOT NULL DEFAULT 'pipeline',
        level TEXT NOT NULL DEFAULT 'INFO',
        message TEXT NOT NULL,
        exit_code INTEGER,
        duration_seconds REAL,
        created_at TEXT NOT NULL,
        encrypted_raw_output TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_scan_logs_scan_id ON scan_logs(scan_id, id);

    CREATE TABLE IF NOT EXISTS application_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        level TEXT NOT NULL,
        service TEXT NOT NULL,
        event TEXT NOT NULL,
        user_id TEXT,
        username TEXT,
        ip_address TEXT,
        message TEXT NOT NULL,
        encrypted_details TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_app_logs_ts ON application_logs(id DESC);
    CREATE INDEX IF NOT EXISTS idx_app_logs_level ON application_logs(level);

    CREATE TABLE IF NOT EXISTS schedules (
        job_id TEXT PRIMARY KEY,
        project_id TEXT,
        app_tag TEXT NOT NULL,
        cron_schedule TEXT NOT NULL,
        created_by TEXT,
        encrypted_request TEXT NOT NULL,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS system_settings (
        key TEXT PRIMARY KEY,
        encrypted_value TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        updated_by TEXT
    );

    CREATE TABLE IF NOT EXISTS risk_assessments (
        assessment_id TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL,
        project_id TEXT,
        app_tag TEXT NOT NULL,
        inherent_risk_score INTEGER DEFAULT 0,
        residual_risk_score INTEGER DEFAULT 0,
        threat_score INTEGER DEFAULT 0,
        risk_level TEXT NOT NULL DEFAULT 'MINIMAL',
        pages_count INTEGER DEFAULT 0,
        review_status TEXT NOT NULL DEFAULT 'PENDING_REVIEW',
        reviewer TEXT,
        reviewed_at TEXT,
        updated_at TEXT NOT NULL,
        encrypted_dossier TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_risk_app_tag ON risk_assessments(app_tag);
    CREATE INDEX IF NOT EXISTS idx_risk_updated ON risk_assessments(updated_at DESC);

    CREATE TABLE IF NOT EXISTS threat_intel_entries (
        intel_id TEXT PRIMARY KEY,
        source TEXT NOT NULL,
        severity TEXT NOT NULL DEFAULT 'HIGH',
        cvss_score REAL,
        epss_score REAL,
        is_kev INTEGER NOT NULL DEFAULT 0,
        is_zero_day INTEGER NOT NULL DEFAULT 0,
        published_at TEXT,
        updated_at TEXT NOT NULL,
        encrypted_payload TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_ti_kev_zd ON threat_intel_entries(is_kev DESC, is_zero_day DESC);
    CREATE INDEX IF NOT EXISTS idx_ti_published ON threat_intel_entries(published_at DESC);
    CREATE TABLE IF NOT EXISTS image_receipts (
 approval TEXT PRIMARY KEY, scan_id TEXT NOT NULL, image TEXT NOT NULL, signed_at TEXT NOT NULL,
 signer TEXT NOT NULL, key_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cloud_reviews (
 review_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, owner TEXT NOT NULL, encrypted_summary TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS delivery_cursors (
 channel TEXT PRIMARY KEY, last_id BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS workspace_identity (
 slot INTEGER PRIMARY KEY CHECK(slot=1), workspace TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS enterprise_identities (
 uid TEXT PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
 issuer TEXT NOT NULL, subject TEXT NOT NULL, UNIQUE(issuer,subject)
);
CREATE TABLE IF NOT EXISTS pending_factors (
 uid TEXT PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
 seed TEXT NOT NULL, expires BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS account_recovery (
 uid TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
 digest TEXT NOT NULL, PRIMARY KEY(uid,digest)
);
CREATE TABLE IF NOT EXISTS inbox_read (
 uid TEXT PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
 cursor_id BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS session_versions (
 uid TEXT PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE, stamp TEXT NOT NULL
);
"""


def ensure_initialized() -> None:
    global _INITIALIZED_PATH
    if using_postgres():
        with _SCHEMA_LOCK:
            if _INITIALIZED_PATH != "postgres":
                from app.postgres import initialize
                initialize(SCHEMA, _apply_migrations)
                _INITIALIZED_PATH = "postgres"
        return
    db_path = get_db_path()
    if _INITIALIZED_PATH == db_path:
        return
    with _SCHEMA_LOCK:
        if _INITIALIZED_PATH == db_path:
            return
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        conn = sqlite3.connect(db_path, timeout=15.0, check_same_thread=False)
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=10000;")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.executescript(SCHEMA)
            _apply_migrations(conn)
            conn.commit()
            _INITIALIZED_PATH = db_path
        finally:
            conn.close()


def reset_db_cache() -> None:
    global _INITIALIZED_PATH
    with _SCHEMA_LOCK:
        _INITIALIZED_PATH = None


# -------------------- Projects --------------------

def _row_to_project(row: sqlite3.Row) -> dict:
    payload = decrypt_json(row["encrypted_payload"], {}) or {}
    return {
        "project_id": row["project_id"],
        "name": row["name"],
        "app_tag": row["app_tag"],
        "description": payload.get("description"),
        "owner": row["owner"],
        "created_by": row["created_by"],
        "targets": payload.get("targets") or {},
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "encrypted": True,
    }


def list_projects() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM projects ORDER BY created_at DESC").fetchall()
    return [_row_to_project(r) for r in rows]


def get_project(project_id: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM projects WHERE project_id = ?", (project_id,)).fetchone()
    return _row_to_project(row) if row else None


def get_project_by_tag(app_tag: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM projects WHERE app_tag = ?", (app_tag,)).fetchone()
    return _row_to_project(row) if row else None


def save_project(project: dict) -> dict:
    payload = {
        "description": project.get("description"),
        "targets": project.get("targets") or {},
    }
    enc_payload = encrypt_json(payload)
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO projects (project_id, app_tag, name, owner, created_by, encrypted_payload, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(project_id) DO UPDATE SET
                name = excluded.name,
                owner = excluded.owner,
                encrypted_payload = excluded.encrypted_payload,
                updated_at = excluded.updated_at
            """,
            (
                project["project_id"],
                project["app_tag"],
                project["name"],
                project.get("owner"),
                project.get("created_by"),
                enc_payload,
                project["created_at"],
                project["updated_at"],
            ),
        )
    return get_project(project["project_id"]) or project


def delete_project(project_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM projects WHERE project_id = ?", (project_id,))
    return cur.rowcount > 0


# -------------------- Scans, Reports & Vulnerabilities --------------------

def record_scan_job(job: dict) -> None:
    enc_targets = encrypt_json(job.get("targets") or {})
    scanners_json = json.dumps(job.get("scanners_to_run") or [])
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO scans (
                scan_id, task_id, project_id, app_tag, status, triggered_by,
                scanners_to_run_json, submitted_at, cron_schedule, encrypted_targets
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_id) DO UPDATE SET
                task_id = COALESCE(excluded.task_id, scans.task_id),
                project_id = COALESCE(excluded.project_id, scans.project_id),
                status = excluded.status,
                cron_schedule = COALESCE(excluded.cron_schedule, scans.cron_schedule),
                encrypted_targets = COALESCE(excluded.encrypted_targets, scans.encrypted_targets)
            """,
            (
                job["scan_id"],
                job.get("task_id"),
                job.get("project_id"),
                job["app_tag"],
                job.get("status", "PENDING"),
                job.get("triggered_by"),
                scanners_json,
                job.get("submitted_at") or datetime.now(timezone.utc).isoformat(),
                job.get("cron_schedule"),
                enc_targets,
            ),
        )


def save_report_and_findings(report: dict, triggered_by: str | None = None) -> None:
    scan_id = report["scan_id"]
    summary = report.get("summary") or {}
    sec_graph = report.get("security_graph") or {}
    scanners = report.get("scanners_executed") or []
    targets = report.get("targets") or {}
    completed_at = report.get("timestamp") or datetime.now(timezone.utc).isoformat()
    submitted_at = report.get("started_at") or completed_at

    enc_targets = encrypt_json(targets)
    enc_report = encrypt_json(report)

    with get_conn() as conn:
        existing_row = conn.execute(
            "SELECT task_id, triggered_by, submitted_at, cron_schedule FROM scans WHERE scan_id = ?",
            (scan_id,),
        ).fetchone()

        task_id = existing_row["task_id"] if existing_row else None
        final_triggered_by = triggered_by or (existing_row["triggered_by"] if existing_row else None)
        final_submitted = (existing_row["submitted_at"] if existing_row else None) or submitted_at
        cron_sched = existing_row["cron_schedule"] if existing_row else None

        conn.execute(
            """
            INSERT INTO scans (
                scan_id, task_id, project_id, app_tag, status, triggered_by,
                scanners_to_run_json, threat_score, threat_level, risk_score, risk_rating,
                total_findings, critical_count, high_count, medium_count, low_count, info_count,
                cross_domain_chains, duration_seconds, submitted_at, completed_at,
                cron_schedule, encrypted_targets, encrypted_report
            ) VALUES (?, ?, ?, ?, 'COMPLETED', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_id) DO UPDATE SET
                project_id = COALESCE(excluded.project_id, scans.project_id),
                status = 'COMPLETED',
                scanners_to_run_json = excluded.scanners_to_run_json,
                threat_score = excluded.threat_score,
                threat_level = excluded.threat_level,
                risk_score = excluded.risk_score,
                risk_rating = excluded.risk_rating,
                total_findings = excluded.total_findings,
                critical_count = excluded.critical_count,
                high_count = excluded.high_count,
                medium_count = excluded.medium_count,
                low_count = excluded.low_count,
                info_count = excluded.info_count,
                cross_domain_chains = excluded.cross_domain_chains,
                duration_seconds = excluded.duration_seconds,
                completed_at = excluded.completed_at,
                encrypted_targets = excluded.encrypted_targets,
                encrypted_report = excluded.encrypted_report
            """,
            (
                scan_id,
                task_id,
                report.get("project_id"),
                report.get("app_tag", "unknown"),
                final_triggered_by,
                json.dumps(scanners),
                int(summary.get("threat_score") or sec_graph.get("threat_score") or 0),
                summary.get("threat_level") or sec_graph.get("threat_level") or "MINIMAL",
                int(summary.get("risk_score") or 0),
                summary.get("risk_rating") or "PASS",
                int(summary.get("total") or 0),
                int(summary.get("critical") or 0),
                int(summary.get("high") or 0),
                int(summary.get("medium") or 0),
                int(summary.get("low") or 0),
                int(summary.get("info") or 0),
                len(sec_graph.get("attack_chains") or []),
                report.get("duration_seconds"),
                final_submitted,
                completed_at,
                cron_sched,
                enc_targets,
                enc_report,
            ),
        )

        # Preserve any existing triage metadata if re-saving the report
        existing_triage = {}
        for vrow in conn.execute(
            "SELECT vuln_id, status, assignee, encrypted_data FROM vulnerabilities WHERE scan_id = ?",
            (scan_id,),
        ).fetchall():
            old_data = decrypt_json(vrow["encrypted_data"], {}) or {}
            existing_triage[vrow["vuln_id"]] = {
                "status": vrow["status"],
                "assignee": vrow["assignee"],
                "triage_note": old_data.get("triage_note"),
            }

        conn.execute("DELETE FROM vulnerabilities WHERE scan_id = ?", (scan_id,))
        now_iso = datetime.now(timezone.utc).isoformat()
        for idx, finding in enumerate(report.get("findings") or [], 1):
            fid = finding.get("id") or f"FND-{idx:04d}"
            vuln_id = f"{scan_id}:{fid}"
            prev = existing_triage.get(vuln_id, {})
            cvss_val = None
            if isinstance(finding.get("cvss"), dict) and finding["cvss"].get("score") is not None:
                try:
                    cvss_val = float(finding["cvss"]["score"])
                except (TypeError, ValueError):
                    cvss_val = None

            stored_payload = {
                **finding,
                "id": fid,
                "triage_note": prev.get("triage_note"),
            }
            conn.execute(
                """
                INSERT INTO vulnerabilities (
                    vuln_id, scan_id, project_id, app_tag, finding_id, domain, scanner,
                    rule_id, severity, status, assignee, cvss_score, created_at, updated_at, encrypted_data
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    vuln_id,
                    scan_id,
                    report.get("project_id"),
                    report.get("app_tag", "unknown"),
                    fid,
                    finding.get("domain", "UNKNOWN"),
                    finding.get("scanner", "Unknown"),
                    finding.get("rule_id", "N/A"),
                    finding.get("severity", "INFO"),
                    prev.get("status", "OPEN"),
                    prev.get("assignee"),
                    cvss_val,
                    completed_at,
                    now_iso,
                    encrypt_json(stored_payload),
                ),
            )

    # Automatically build/update global-standards Risk Assessment Dossier after every scan
    try:
        recompute_risk_assessment_for_scan(scan_id, report=report)
    except Exception:
        pass


def list_scan_jobs(limit: int = 100) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT scan_id, task_id, project_id, app_tag, status, triggered_by,
                   scanners_to_run_json, submitted_at, completed_at, cron_schedule,
                   encrypted_targets, encrypted_report
            FROM scans
            ORDER BY submitted_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    jobs = []
    for r in rows:
        targets = decrypt_json(r["encrypted_targets"], {}) or {}
        branch = (targets.get("git") or {}).get("branch") or None
        jobs.append({
            "scan_id": r["scan_id"],
            "task_id": r["task_id"],
            "project_id": r["project_id"],
            "app_tag": r["app_tag"],
            "branch": branch,
            "status": r["status"],
            "triggered_by": r["triggered_by"],
            "scanners_to_run": json.loads(r["scanners_to_run_json"] or "[]"),
            "targets": targets,
            "submitted_at": r["submitted_at"],
            "completed_at": r["completed_at"],
            "cron_schedule": r["cron_schedule"],
            "report_ready": bool(r["encrypted_report"]),
        })
    return jobs


def list_report_summaries() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT scan_id, project_id, app_tag, scanners_to_run_json,
                   threat_score, threat_level, risk_score, risk_rating,
                   total_findings, critical_count, high_count, medium_count, low_count, info_count,
                   cross_domain_chains, duration_seconds, completed_at, encrypted_targets
            FROM scans
            WHERE encrypted_report IS NOT NULL
            ORDER BY completed_at DESC
            """
        ).fetchall()
    summaries = []
    for r in rows:
        targets = decrypt_json(r["encrypted_targets"], {}) or {}
        branch = (targets.get("git") or {}).get("branch") or None
        summaries.append({
            "scan_id": r["scan_id"],
            "project_id": r["project_id"],
            "app_tag": r["app_tag"],
            "branch": branch,
            "timestamp": r["completed_at"] or "",
            "duration_seconds": r["duration_seconds"],
            "report_version": "2.0",
            "scanners_executed": json.loads(r["scanners_to_run_json"] or "[]"),
            "targets": targets,
            "encrypted": True,
            "summary": {
                "total": r["total_findings"],
                "critical": r["critical_count"],
                "high": r["high_count"],
                "medium": r["medium_count"],
                "low": r["low_count"],
                "info": r["info_count"],
                "risk_score": r["risk_score"],
                "risk_rating": r["risk_rating"],
                "threat_score": r["threat_score"],
                "threat_level": r["threat_level"],
                "cross_domain_chains": r["cross_domain_chains"],
            },
        })
    return summaries


def get_report(scan_id: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT encrypted_report FROM scans WHERE scan_id = ? AND encrypted_report IS NOT NULL",
            (scan_id,),
        ).fetchone()
    if not row:
        return None
    return decrypt_json(row["encrypted_report"])


def delete_report(scan_id: str) -> bool:
    with transaction() as conn:
        conn.execute("DELETE FROM vulnerabilities WHERE scan_id = ?", (scan_id,))
        conn.execute("DELETE FROM scan_logs WHERE scan_id = ?", (scan_id,))
        conn.execute("DELETE FROM risk_assessments WHERE scan_id = ?", (scan_id,))
        cur = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
    return cur.rowcount > 0


def list_vulnerabilities(
    severity: str | None = None,
    domain: str | None = None,
    status: str | None = None,
    app_tag: str | None = None,
    project_id: str | None = None,
    scan_id: str | None = None,
    search: str | None = None,
    limit: int = 200,
    offset: int = 0,
    visible=None,
) -> dict:
    clauses = []
    params: list[Any] = []
    if severity and severity != "ALL":
        clauses.append("severity = ?")
        params.append(severity.upper())
    if domain and domain != "ALL":
        clauses.append("domain = ?")
        params.append(domain.upper())
    if status and status != "ALL":
        clauses.append("status = ?")
        params.append(status.upper())
    if app_tag and app_tag != "ALL":
        clauses.append("app_tag = ?")
        params.append(app_tag)
    if project_id:
        clauses.append("project_id = ?")
        params.append(project_id)
    if scan_id:
        clauses.append("scan_id = ?")
        params.append(scan_id)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with get_conn() as conn:
        rows = conn.execute(
            f"""
            SELECT * FROM vulnerabilities
            {where_sql}
            ORDER BY
                CASE severity
                    WHEN 'CRITICAL' THEN 0
                    WHEN 'HIGH' THEN 1
                    WHEN 'MEDIUM' THEN 2
                    WHEN 'LOW' THEN 3
                    WHEN 'INFO' THEN 4
                    ELSE 5
                END,
                created_at DESC
            """,
            params,
        ).fetchall()

    q = (search or "").strip().lower()
    items = []
    for r in rows:
        if visible and not visible(r):
            continue
        data = decrypt_json(r["encrypted_data"], {}) or {}
        item = {
            "vuln_id": r["vuln_id"],
            "scan_id": r["scan_id"],
            "project_id": r["project_id"],
            "app_tag": r["app_tag"],
            "finding_id": r["finding_id"],
            "domain": r["domain"],
            "scanner": r["scanner"],
            "rule_id": r["rule_id"],
            "severity": r["severity"],
            "status": r["status"],
            "assignee": r["assignee"],
            "cvss_score": r["cvss_score"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
            "title": data.get("title", r["rule_id"]),
            "location": data.get("location", ""),
            "description": data.get("description", ""),
            "remediation": data.get("remediation", ""),
            "standards": data.get("standards") or [],
            "cvss": data.get("cvss"),
            "package": data.get("package"),
            "code_location": data.get("code_location"),
            "dast_details": data.get("dast_details"),
            "iac_details": data.get("iac_details"),
            "references": data.get("references") or [],
            "triage_note": data.get("triage_note"),
        }
        if q:
            hay = " ".join(
                str(x)
                for x in (
                    item["vuln_id"],
                    item["app_tag"],
                    item["rule_id"],
                    item["title"],
                    item["location"],
                    item["description"],
                    " ".join(item["standards"]),
                    (item["package"] or {}).get("name", ""),
                )
                if x
            ).lower()
            if q not in hay:
                continue
        items.append(item)

    total = len(items)
    sliced = items[offset : offset + limit]
    counts = {"OPEN": 0, "IN_REVIEW": 0, "MITIGATED": 0, "ACCEPTED_RISK": 0, "FALSE_POSITIVE": 0}
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for it in items:
        counts[it["status"]] = counts.get(it["status"], 0) + 1
        sev_counts[it["severity"]] = sev_counts.get(it["severity"], 0) + 1

    return {
        "total": total,
        "items": sliced,
        "status_counts": counts,
        "severity_counts": sev_counts,
        "open_severity_counts": {
            level: sum(it["status"] == "OPEN" and it["severity"] == level for it in items)
            for level in sev_counts
        },
    }


def update_vulnerability_triage(
    vuln_id: str,
    status: str | None = None,
    assignee: str | None = None,
    triage_note: str | None = None,
    *, visible=None,
) -> dict | None:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM vulnerabilities WHERE vuln_id = ?", (vuln_id,)).fetchone()
        if not row or (visible and not visible(row)):
            return None
        data = decrypt_json(row["encrypted_data"], {}) or {}
        new_status = (status or row["status"]).upper()
        new_assignee = row["assignee"] if assignee is None else (assignee.strip() or None)
        if triage_note is not None:
            data["triage_note"] = triage_note.strip() or None
        now_iso = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            UPDATE vulnerabilities
            SET status = ?, assignee = ?, updated_at = ?, encrypted_data = ?
            WHERE vuln_id = ?
            """,
            (new_status, new_assignee, now_iso, encrypt_json(data), vuln_id),
        )
    res = list_vulnerabilities(scan_id=row["scan_id"], limit=2147483647, visible=visible)
    try:
        recompute_risk_assessment_for_scan(row["scan_id"])
    except Exception:
        pass
    return next((x for x in res["items"] if x["vuln_id"] == vuln_id), None)


# -------------------- Users & Onboarding Invites --------------------

def _row_to_user(row: sqlite3.Row) -> dict:
    return {
        "user_id": row["user_id"],
        "username": row["username"],
        "email": row["email"],
        "full_name": row["full_name"],
        "role": row["role"],
        "password_hash": row["password_hash"],
        "is_active": bool(row["is_active"]),
        "assigned_projects": json.loads(row["assigned_projects_json"] or "[]"),
        "onboarding_completed": bool(row["onboarding_completed"]),
        "created_at": row["created_at"],
        "last_login_at": row["last_login_at"],
    }


def count_users() -> int:
    with get_conn() as conn:
        row = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
    return int(row["c"]) if row else 0


def list_users() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY created_at ASC").fetchall()
    return [_row_to_user(r) for r in rows]


def get_user_by_id(user_id: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
    return _row_to_user(row) if row else None


def get_user_by_username(username: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return _row_to_user(row) if row else None


def get_user_by_email(email: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    return _row_to_user(row) if row else None


def create_user(user: dict) -> dict:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO users (
                user_id, username, email, full_name, role, password_hash,
                is_active, assigned_projects_json, onboarding_completed, created_at, last_login_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user["user_id"],
                user["username"],
                user["email"],
                user["full_name"],
                user["role"],
                user["password_hash"],
                1 if user.get("is_active", True) else 0,
                json.dumps(user.get("assigned_projects") or []),
                1 if user.get("onboarding_completed", False) else 0,
                user["created_at"],
                user.get("last_login_at"),
            ),
        )
    return get_user_by_id(user["user_id"]) or user


def update_user(user_id: str, updates: dict) -> dict | None:
    existing = get_user_by_id(user_id)
    if not existing:
        return None
    fields = []
    params: list[Any] = []
    if "full_name" in updates and updates["full_name"] is not None:
        fields.append("full_name = ?")
        params.append(updates["full_name"])
    if "role" in updates and updates["role"] is not None:
        fields.append("role = ?")
        params.append(updates["role"])
    if "is_active" in updates and updates["is_active"] is not None:
        fields.append("is_active = ?")
        params.append(1 if updates["is_active"] else 0)
    if "assigned_projects" in updates and updates["assigned_projects"] is not None:
        fields.append("assigned_projects_json = ?")
        params.append(json.dumps(updates["assigned_projects"]))
    if "onboarding_completed" in updates and updates["onboarding_completed"] is not None:
        fields.append("onboarding_completed = ?")
        params.append(1 if updates["onboarding_completed"] else 0)
    if "password_hash" in updates and updates["password_hash"] is not None:
        fields.append("password_hash = ?")
        params.append(updates["password_hash"])
    if "last_login_at" in updates and updates["last_login_at"] is not None:
        fields.append("last_login_at = ?")
        params.append(updates["last_login_at"])

    if not fields:
        return existing

    params.append(user_id)
    with get_conn() as conn:
        conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE user_id = ?", params)
    return get_user_by_id(user_id)


def delete_user(user_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM users WHERE user_id = ?", (user_id,))
    return cur.rowcount > 0


def create_invite(invite: dict) -> dict:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO invites (
                invite_id, token_hash, email, role, assigned_projects_json,
                created_by, expires_at, used_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                invite["invite_id"],
                invite["token_hash"],
                invite["email"],
                invite["role"],
                json.dumps(invite.get("assigned_projects") or []),
                invite.get("created_by"),
                invite["expires_at"],
                invite.get("used_at"),
                invite["created_at"],
            ),
        )
    return invite


def list_invites() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM invites ORDER BY created_at DESC").fetchall()
    return [
        {
            "invite_id": r["invite_id"],
            "email": r["email"],
            "role": r["role"],
            "assigned_projects": json.loads(r["assigned_projects_json"] or "[]"),
            "created_by": r["created_by"],
            "expires_at": r["expires_at"],
            "used_at": r["used_at"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def get_invite_by_token_hash(token_hash: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM invites WHERE token_hash = ?", (token_hash,)).fetchone()
    if not row:
        return None
    return {
        "invite_id": row["invite_id"],
        "token_hash": row["token_hash"],
        "email": row["email"],
        "role": row["role"],
        "assigned_projects": json.loads(row["assigned_projects_json"] or "[]"),
        "created_by": row["created_by"],
        "expires_at": row["expires_at"],
        "used_at": row["used_at"],
        "created_at": row["created_at"],
    }


def mark_invite_used(invite_id: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE invites SET used_at = ? WHERE invite_id = ?",
            (datetime.now(timezone.utc).isoformat(), invite_id),
        )


def delete_invite(invite_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM invites WHERE invite_id = ?", (invite_id,))
    return cur.rowcount > 0


# -------------------- Application & Scan Logs --------------------

def insert_application_log(
    level: str,
    service: str,
    event: str,
    message: str,
    user_id: str | None = None,
    username: str | None = None,
    ip_address: str | None = None,
    details: dict | None = None,
    timestamp: str | None = None,
) -> None:
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    enc_details = encrypt_json(details) if details else None
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO application_logs (
                timestamp, level, service, event, user_id, username, ip_address, message, encrypted_details
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, level.upper(), service, event, user_id, username, ip_address, message, enc_details),
        )


def query_application_logs(
    level: str | None = None,
    service: str | None = None,
    search: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> dict:
    clauses = []
    params: list[Any] = []
    if level and level != "ALL":
        clauses.append("level = ?")
        params.append(level.upper())
    if service and service != "ALL":
        clauses.append("service = ?")
        params.append(service)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with get_conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM application_logs {where_sql} ORDER BY id DESC LIMIT 1000",
            params,
        ).fetchall()

    q = (search or "").strip().lower()
    items = []
    for r in rows:
        details = decrypt_json(r["encrypted_details"], None)
        entry = {
            "id": r["id"],
            "timestamp": r["timestamp"],
            "level": r["level"],
            "service": r["service"],
            "event": r["event"],
            "user_id": r["user_id"],
            "username": r["username"],
            "ip_address": r["ip_address"],
            "message": r["message"],
            "details": details,
        }
        if q:
            hay = f"{entry['event']} {entry['message']} {entry['username'] or ''} {entry['service']}".lower()
            if q not in hay:
                continue
        items.append(entry)

    return {
        "total": len(items),
        "items": items[offset : offset + limit],
    }


def insert_scan_log(
    scan_id: str,
    message: str,
    domain: str | None = None,
    tool: str | None = None,
    stage: str = "pipeline",
    level: str = "INFO",
    raw_output: str | None = None,
    exit_code: int | None = None,
    duration_seconds: float | None = None,
    created_at: str | None = None,
) -> None:
    ts = created_at or datetime.now(timezone.utc).isoformat()
    enc_raw = encrypt_str(raw_output) if raw_output else None
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO scan_logs (
                scan_id, domain, tool, stage, level, message,
                exit_code, duration_seconds, created_at, encrypted_raw_output
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                domain,
                tool,
                stage,
                level.upper(),
                message,
                exit_code,
                duration_seconds,
                ts,
                enc_raw,
            ),
        )


def query_scan_logs(scan_id: str, domain: str | None = None, limit: int = 500) -> list[dict]:
    clauses = ["scan_id = ?"]
    params: list[Any] = [scan_id]
    if domain and domain != "ALL":
        clauses.append("domain = ?")
        params.append(domain.upper())
    with get_conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM scan_logs WHERE {' AND '.join(clauses)} ORDER BY id ASC LIMIT ?",
            (*params, limit),
        ).fetchall()
    return [
        {
            "id": r["id"],
            "scan_id": r["scan_id"],
            "domain": r["domain"],
            "tool": r["tool"],
            "stage": r["stage"],
            "level": r["level"],
            "message": r["message"],
            "exit_code": r["exit_code"],
            "duration_seconds": r["duration_seconds"],
            "created_at": r["created_at"],
            "raw_output": decrypt_str(r["encrypted_raw_output"]) if r["encrypted_raw_output"] else None,
        }
        for r in rows
    ]


def list_scan_log_summaries(limit: int = 100) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT sl.scan_id,
                   COALESCE(s.app_tag, sl.scan_id) AS app_tag,
                   COALESCE(s.status, 'RUNNING') AS scan_status,
                   COUNT(*) AS log_entries,
                   SUM(CASE WHEN sl.level IN ('ERROR', 'CRITICAL') THEN 1 ELSE 0 END) AS error_entries,
                   MIN(sl.created_at) AS first_log_at,
                   MAX(sl.created_at) AS last_log_at
            FROM scan_logs sl
            LEFT JOIN scans s ON s.scan_id = sl.scan_id
            GROUP BY sl.scan_id, s.app_tag, s.status
            ORDER BY last_log_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


# -------------------- Schedules & System Settings --------------------

def upsert_schedule(
    job_id: str,
    project_id: str | None,
    app_tag: str,
    cron_schedule: str,
    request_payload: dict,
    created_by: str | None = None,
) -> None:
    enc_req = encrypt_json(request_payload)
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO schedules (job_id, project_id, app_tag, cron_schedule, created_by, encrypted_request, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(job_id) DO UPDATE SET
                project_id = excluded.project_id,
                app_tag = excluded.app_tag,
                cron_schedule = excluded.cron_schedule,
                encrypted_request = excluded.encrypted_request
            """,
            (job_id, project_id, app_tag, cron_schedule, created_by, enc_req, now_iso),
        )


def list_saved_schedules() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM schedules ORDER BY created_at DESC").fetchall()
    return [
        {
            "job_id": r["job_id"],
            "project_id": r["project_id"],
            "app_tag": r["app_tag"],
            "cron_schedule": r["cron_schedule"],
            "created_by": r["created_by"],
            "request_payload": decrypt_json(r["encrypted_request"], {}),
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def delete_saved_schedule(job_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM schedules WHERE job_id = ?", (job_id,))
    return cur.rowcount > 0


def get_setting(key: str, default: Any = None) -> Any:
    with get_conn() as conn:
        row = conn.execute("SELECT encrypted_value FROM system_settings WHERE key = ?", (key,)).fetchone()
    if not row:
        return default
    return decrypt_json(row["encrypted_value"], default)


def set_setting(key: str, value: Any, updated_by: str | None = None) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    enc_val = encrypt_json(value)
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO system_settings (key, encrypted_value, updated_at, updated_by)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                encrypted_value = excluded.encrypted_value,
                updated_at = excluded.updated_at,
                updated_by = excluded.updated_by
            """,
            (key, enc_val, now_iso, updated_by),
        )


def get_db_stats() -> dict:
    db_path = get_db_path()
    size_bytes = os.path.getsize(db_path) if os.path.exists(db_path) else 0
    with get_conn() as conn:
        if using_postgres():
            db_path = "PostgreSQL"
            size_bytes = conn.execute("SELECT pg_database_size(current_database())").fetchone()[0]
        counts = {}
        for tbl in (
            "projects",
            "scans",
            "vulnerabilities",
            "risk_assessments",
            "threat_intel_entries",
            "scan_logs",
            "application_logs",
            "users",
            "schedules",
        ):
            row = conn.execute(f"SELECT COUNT(*) AS c FROM {tbl}").fetchone()
            counts[tbl] = int(row["c"]) if row else 0
    return {
        "database_path": db_path,
        "size_bytes": size_bytes,
        "encryption": get_encryption_status(),
        "records": counts,
    }


# -------------------- Risk Assessments & Threat Intel --------------------

def save_risk_assessment(dossier: dict) -> dict:
    scan_id = dossier["scan_id"]
    summary = dossier.get("summary") or {}
    rev = dossier.get("review") or {}
    now_iso = datetime.now(timezone.utc).isoformat()
    enc_dossier = encrypt_json(dossier)
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO risk_assessments (
                assessment_id, scan_id, project_id, app_tag,
                inherent_risk_score, residual_risk_score, threat_score,
                risk_level, pages_count, review_status, reviewer, reviewed_at,
                updated_at, encrypted_dossier
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(assessment_id) DO UPDATE SET
                project_id = COALESCE(excluded.project_id, risk_assessments.project_id),
                app_tag = excluded.app_tag,
                inherent_risk_score = excluded.inherent_risk_score,
                residual_risk_score = excluded.residual_risk_score,
                threat_score = excluded.threat_score,
                risk_level = excluded.risk_level,
                pages_count = excluded.pages_count,
                review_status = excluded.review_status,
                reviewer = excluded.reviewer,
                reviewed_at = excluded.reviewed_at,
                updated_at = excluded.updated_at,
                encrypted_dossier = excluded.encrypted_dossier
            """,
            (
                dossier.get("assessment_id") or scan_id,
                scan_id,
                dossier.get("project_id"),
                dossier.get("app_tag", "application"),
                int(summary.get("inherent_risk_score") or 0),
                int(summary.get("residual_risk_score") or 0),
                int(summary.get("threat_score") or 0),
                summary.get("residual_risk_level") or "MINIMAL",
                int(summary.get("pages_assessed") or len(dossier.get("page_risks") or [])),
                rev.get("review_status") or "PENDING_REVIEW",
                rev.get("reviewer"),
                rev.get("reviewed_at"),
                now_iso,
                enc_dossier,
            ),
        )
    return dossier


def get_risk_assessment(scan_id: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM risk_assessments WHERE assessment_id = ? OR scan_id = ?",
            (scan_id, scan_id),
        ).fetchone()
    if not row:
        return None
    dossier = decrypt_json(row["encrypted_dossier"])
    if not dossier:
        return None
    dossier.setdefault("review", {})
    dossier["review"]["review_status"] = row["review_status"]
    if row["reviewer"] is not None:
        dossier["review"]["reviewer"] = row["reviewer"]
    if row["reviewed_at"] is not None:
        dossier["review"]["reviewed_at"] = row["reviewed_at"]
    return dossier


def list_risk_assessments(limit: int = 100) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT assessment_id, scan_id, project_id, app_tag,
                   inherent_risk_score, residual_risk_score, threat_score,
                   risk_level, pages_count, review_status, reviewer, reviewed_at, updated_at
            FROM risk_assessments
            ORDER BY updated_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def recompute_risk_assessment_for_scan(scan_id: str, report: dict | None = None) -> dict | None:
    from app.agents.risk_assessment import build_risk_assessment

    rep = report or get_report(scan_id)
    if not rep:
        return None
    existing = get_risk_assessment(scan_id)
    existing_review = existing.get("review") if existing else None
    vulns = list_vulnerabilities(scan_id=scan_id, limit=500).get("items") or []
    dossier = build_risk_assessment(rep, vuln_records=vulns, existing_review=existing_review)
    return save_risk_assessment(dossier)


def update_risk_review(
    scan_id: str,
    review_status: str | None = None,
    reviewer: str | None = None,
    reviewer_notes: str | None = None,
    business_owner: str | None = None,
    treatment_decision: str | None = None,
    target_sla_date: str | None = None,
) -> dict | None:
    dossier = get_risk_assessment(scan_id) or recompute_risk_assessment_for_scan(scan_id)
    if not dossier:
        return None
    rev = dossier.setdefault("review", {})
    if review_status:
        rev["review_status"] = review_status.upper()
    if reviewer is not None:
        rev["reviewer"] = reviewer
    rev["reviewed_at"] = datetime.now(timezone.utc).isoformat()
    if reviewer_notes is not None:
        rev["reviewer_notes"] = reviewer_notes.strip()
    if business_owner is not None:
        rev["business_owner"] = business_owner.strip()
    if treatment_decision is not None:
        rev["treatment_decision"] = treatment_decision.strip()
    if target_sla_date is not None:
        rev["target_sla_date"] = target_sla_date.strip()
    from app.release import bind_review
    bind_review(dossier, review_status)
    return save_risk_assessment(dossier)


def upsert_threat_intel_entries(entries: list[dict]) -> int:
    now_iso = datetime.now(timezone.utc).isoformat()
    count = 0
    with get_conn() as conn:
        for e in entries:
            iid = e.get("intel_id")
            if not iid:
                continue
            conn.execute(
                """
                INSERT INTO threat_intel_entries (
                    intel_id, source, severity, cvss_score, epss_score,
                    is_kev, is_zero_day, published_at, updated_at, encrypted_payload
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(intel_id) DO UPDATE SET
                    source = excluded.source,
                    severity = excluded.severity,
                    cvss_score = COALESCE(excluded.cvss_score, threat_intel_entries.cvss_score),
                    epss_score = COALESCE(excluded.epss_score, threat_intel_entries.epss_score),
                    is_kev = MAX(threat_intel_entries.is_kev, excluded.is_kev),
                    is_zero_day = MAX(threat_intel_entries.is_zero_day, excluded.is_zero_day),
                    published_at = COALESCE(excluded.published_at, threat_intel_entries.published_at),
                    updated_at = excluded.updated_at,
                    encrypted_payload = excluded.encrypted_payload
                """,
                (
                    iid,
                    e.get("source", "NVD-RECENT"),
                    str(e.get("severity") or "HIGH").upper(),
                    float(e["cvss_score"]) if e.get("cvss_score") is not None else None,
                    float(e["epss_score"]) if e.get("epss_score") is not None else None,
                    1 if e.get("is_kev") else 0,
                    1 if e.get("is_zero_day") else 0,
                    e.get("published_at"),
                    now_iso,
                    encrypt_json(e),
                ),
            )
            count += 1
    return count


def get_migration_status() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC"
        ).fetchall()
    return [dict(r) for r in rows]


def record_user_consent(
    consent_id: str,
    subject_id: str,
    policy_version: str,
    terms_accepted: bool = True,
    privacy_accepted: bool = True,
    necessary_cookies: bool = True,
    analytics_cookies: bool = False,
    ip_hash: str | None = None,
) -> dict:
    now_iso = datetime.now(timezone.utc).isoformat()
    with transaction() as conn:
        conn.execute(
            """
            INSERT INTO user_consents (
                consent_id, subject_id, policy_version, terms_accepted, privacy_accepted,
                necessary_cookies, analytics_cookies, ip_hash, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                consent_id,
                subject_id,
                policy_version,
                1 if terms_accepted else 0,
                1 if privacy_accepted else 0,
                1 if necessary_cookies else 0,
                1 if analytics_cookies else 0,
                ip_hash,
                now_iso,
            ),
        )
        if subject_id.startswith("usr-"):
            conn.execute(
                "UPDATE users SET consent_version = ?, consent_accepted_at = ? WHERE user_id = ?",
                (policy_version, now_iso, subject_id),
            )
    return {
        "consent_id": consent_id,
        "subject_id": subject_id,
        "policy_version": policy_version,
        "terms_accepted": terms_accepted,
        "privacy_accepted": privacy_accepted,
        "necessary_cookies": necessary_cookies,
        "analytics_cookies": analytics_cookies,
        "recorded_at": now_iso,
    }


def get_latest_consent(subject_id: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM user_consents WHERE subject_id = ? ORDER BY recorded_at DESC LIMIT 1",
            (subject_id,),
        ).fetchone()
    if not row:
        return None
    return {
        "consent_id": row["consent_id"],
        "subject_id": row["subject_id"],
        "policy_version": row["policy_version"],
        "terms_accepted": bool(row["terms_accepted"]),
        "privacy_accepted": bool(row["privacy_accepted"]),
        "necessary_cookies": bool(row["necessary_cookies"]),
        "analytics_cookies": bool(row["analytics_cookies"]),
        "recorded_at": row["recorded_at"],
    }


def record_analytics_event(
    event_name: str,
    view_name: str | None = None,
    role: str | None = None,
    metadata: dict | None = None,
) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    enc_meta = encrypt_json(metadata) if metadata else None
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO analytics_events (event_name, view_name, role, recorded_at, encrypted_metadata)
            VALUES (?, ?, ?, ?, ?)
            """,
            (event_name[:64], (view_name or "")[:64] or None, (role or "")[:32] or None, now_iso, enc_meta),
        )


def get_analytics_summary(limit: int = 200) -> dict:
    with get_conn() as conn:
        total_row = conn.execute("SELECT COUNT(*) AS c FROM analytics_events").fetchone()
        by_view = conn.execute(
            "SELECT COALESCE(view_name, 'general') AS view_name, COUNT(*) AS cnt FROM analytics_events GROUP BY view_name ORDER BY cnt DESC LIMIT 20"
        ).fetchall()
        by_event = conn.execute(
            "SELECT event_name, COUNT(*) AS cnt FROM analytics_events GROUP BY event_name ORDER BY cnt DESC LIMIT 20"
        ).fetchall()
    return {
        "total_events": int(total_row["c"]) if total_row else 0,
        "by_view": [dict(r) for r in by_view],
        "by_event": [dict(r) for r in by_event],
    }


def list_threat_intel_entries(limit: int = 400) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM threat_intel_entries
            ORDER BY is_kev DESC, is_zero_day DESC, published_at DESC, updated_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    items = []
    for r in rows:
        payload = decrypt_json(r["encrypted_payload"], {}) or {}
        if payload:
            items.append(payload)
    return items


# -------------------- Legacy JSON Migration --------------------

def migrate_legacy_files_to_db(reports_dir: str) -> dict:
    """Idempotently imports existing .projects.json, .scan_jobs.json, and *_unified.json into encrypted SQLite DB."""
    imported = {"projects": 0, "jobs": 0, "reports": 0}
    if not os.path.isdir(reports_dir):
        return imported

    proj_file = os.path.join(reports_dir, ".projects.json")
    if os.path.exists(proj_file):
        try:
            with open(proj_file, "r", encoding="utf-8") as f:
                projs = json.load(f)
            if isinstance(projs, list):
                for p in projs:
                    if isinstance(p, dict) and p.get("project_id") and not get_project(p["project_id"]):
                        save_project(p)
                        imported["projects"] += 1
        except Exception:
            pass

    jobs_file = os.path.join(reports_dir, ".scan_jobs.json")
    if os.path.exists(jobs_file):
        try:
            with open(jobs_file, "r", encoding="utf-8") as f:
                jobs = json.load(f)
            if isinstance(jobs, list):
                with get_conn() as conn:
                    existing_ids = {r["scan_id"] for r in conn.execute("SELECT scan_id FROM scans").fetchall()}
                for j in jobs:
                    if isinstance(j, dict) and j.get("scan_id") and j["scan_id"] not in existing_ids:
                        record_scan_job(j)
                        imported["jobs"] += 1
        except Exception:
            pass

    for fname in sorted(os.listdir(reports_dir)):
        if not fname.endswith("_unified.json"):
            continue
        fpath = os.path.join(reports_dir, fname)
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                report = json.load(f)
            sid = report.get("scan_id") or fname.replace("_unified.json", "")
            report["scan_id"] = sid
            if not get_report(sid):
                save_report_and_findings(report)
                imported["reports"] += 1
        except Exception:
            continue

    return imported
