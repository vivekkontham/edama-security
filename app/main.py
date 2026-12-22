from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
import os
import re
import uuid
from threading import Lock

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from celery import chord
from celery.result import AsyncResult
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from app import auth, db, legal, factors, accounts, directory, release, cloud_reports
from app.security_middleware import (
    LoginBruteForceGuard,
    SlidingWindowRateLimiter,
    hash_ip,
    rate_limit_bucket_for_path,
)
from app.agents.input_agent import InputAgent
from app.agents.pdf_reports import (
    build_industry_compliance_report,
    generate_compliance_pdf,
    generate_risk_pdf,
    generate_threat_intel_pdf,
    generate_vulnerability_pdf,
)
from app.agents.reporting_agent import (
    _write_markdown_report,
    generate_unified_report,
    get_llm_config,
    probe_llm_connection,
    regenerate_ai_analysis,
    render_html_report,
)
from app.agents.risk_assessment import (
    render_risk_dossier_html,
    render_risk_dossier_markdown,
    render_risk_register_csv,
)
from app.agents.scanner_agent import (
    run_container_scan,
    run_dast,
    run_iac,
    run_sast,
    run_sca,
)
from app.agents.security_graph import build_security_graph_and_threat_score
from app.agents.threat_intel import (
    correlate_intel_with_scans,
    live_query_internet_and_scans,
    render_application_intel_csv,
    render_internet_threats_csv,
    sync_live_threat_intel,
)
from app.celery_app import celery_app
from app.logging_service import log_app_event, log_scan_event
from app.models import (
    AnalyticsEventRequest,
    ConsentUpdateRequest,
    InviteCreateRequest,
    LLMConfigUpdateRequest,
    LoginRequest,
    PasswordChangeRequest,
    ProjectCreate,
    ProjectUpdate,
    RegisterRequest,
    RiskReviewUpdateRequest,
    ScanRequest,
    SetupAdminRequest,
    ThreatIntelSyncRequest,
    UserCreateRequest,
    UserUpdateRequest,
    VulnerabilityTriageRequest,
)

REPORTS_DIR = os.getenv("REPORTS_DIR", "/app/reports")
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
SCAN_ID_PATTERN = re.compile(r"^[a-zA-Z0-9._-]+$")
TRIAGE_STATUSES = {"OPEN", "IN_REVIEW", "MITIGATED", "ACCEPTED_RISK", "FALSE_POSITIVE"}
RISK_REVIEW_STATUSES = {"PENDING_REVIEW", "IN_REVIEW", "APPROVED", "MITIGATION_REQUIRED", "ACCEPTED", "REJECTED"}

scheduler = BackgroundScheduler()
_jobs_lock = Lock()
_projects_lock = Lock()
_schedule_meta: dict[str, dict] = {}
rate_limiter = SlidingWindowRateLimiter()
login_guard = LoginBruteForceGuard(max_attempts=5, lockout_seconds=300)

SCANNER_TASK_MAP = {
    "SAST": run_sast,
    "SCA": run_sca,
    "IAC": run_iac,
    "CONTAINER": run_container_scan,
    "DAST": run_dast,
}


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("X-Forwarded-For")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _allow_self_signup() -> bool:
    return os.getenv("ALLOW_SELF_SIGNUP", "true").strip().lower() in ("1", "true", "yes", "on")


def _set_auth_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=auth.COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="strict",
        secure=os.getenv("EDAMA_SECURE_COOKIE", "1") != "0",
        max_age=auth.TOKEN_TTL_SECONDS,
        path="/",
    )


def _slugify_app_tag(name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", name.strip()).strip("-.")
    return (slug or "project")[:64]


def _validate_scan_id(scan_id: str) -> str:
    if not SCAN_ID_PATTERN.match(scan_id):
        raise HTTPException(status_code=400, detail="Invalid identifier format.")
    return scan_id


def _sanitize_request_targets(request: ScanRequest) -> dict:
    targets = {}
    if request.git:
        targets["git"] = {
            "url": str(request.git.url),
            "branch": request.git.branch,
            "auth_configured": bool(request.git.token),
        }
    if request.docker:
        targets["docker"] = {
            "image": request.docker.image,
            "registry_url": request.docker.registry_url,
            "auth_configured": bool(request.docker.username and request.docker.password),
        }
    if request.web_url:
        targets["web_url"] = str(request.web_url)
    return targets


def _ensure_report_graph(report: dict) -> dict:
    """Ensures every report (including legacy v1 reports) includes security_graph & threat_score."""
    if not report.get("security_graph"):
        sec_graph = build_security_graph_and_threat_score(report)
        report["security_graph"] = sec_graph
        report.setdefault("summary", {})
        report["summary"]["threat_score"] = sec_graph["threat_score"]
        report["summary"]["threat_level"] = sec_graph["threat_level"]
    else:
        sec_graph = report["security_graph"]
        report.setdefault("summary", {})
        report["summary"].setdefault("threat_score", sec_graph.get("threat_score", 0))
        report["summary"].setdefault("threat_level", sec_graph.get("threat_level", "MINIMAL"))
    return report


def _load_report_from_store(scan_id: str) -> dict | None:
    report = db.get_report(scan_id)
    if report:
        return _ensure_report_graph(report)
    path = os.path.join(REPORTS_DIR, f"{scan_id}_unified.json")
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            data = _ensure_report_graph(data)
            db.save_report_and_findings(data)
            return data
        except Exception:
            return None
    return None


def _enrich_jobs_list(user: dict | None = None) -> list[dict]:
    jobs = db.list_scan_jobs(limit=150)
    enriched = []
    for job in jobs:
        if user and not auth.has_project_access(user, app_tag=job.get("app_tag"), project_id=job.get("project_id")):
            continue
        report_ready = bool(job.get("report_ready"))
        if not report_ready:
            report_path = os.path.join(REPORTS_DIR, f"{job['scan_id']}_unified.json")
            report_ready = os.path.exists(report_path)
        state = "SUCCESS" if report_ready else "PENDING"
        error_detail = None
        if not report_ready and job.get("task_id"):
            try:
                res = AsyncResult(job["task_id"], app=celery_app)
                state = res.state
                if res.failed():
                    error_detail = str(res.result)
            except Exception:
                pass
        enriched.append({
            **job,
            "state": state,
            "report_ready": report_ready,
            "error": error_detail,
        })
    return enriched


def dispatch_scan_pipeline(request: ScanRequest, triggered_by: str | None = None) -> tuple[str, str, list[str]]:
    if not request.project_id:
        proj = db.get_project_by_tag(request.app_tag)
        if proj:
            request.project_id = proj.get("project_id")

    plan = InputAgent().prepare_scan(request)

    parallel_tasks = [
        SCANNER_TASK_MAP[domain].s(plan) for domain in plan["scanners_to_run"]
    ]

    async_result = chord(parallel_tasks)(generate_unified_report.s(plan))

    db.record_scan_job({
        "scan_id": plan["scan_id"],
        "task_id": async_result.id,
        "project_id": request.project_id,
        "app_tag": request.app_tag,
        "status": "RUNNING",
        "triggered_by": triggered_by,
        "scanners_to_run": plan["scanners_to_run"],
        "targets": plan.get("target_summary") or _sanitize_request_targets(request),
        "submitted_at": datetime.now(timezone.utc).isoformat(),
        "cron_schedule": request.cron_schedule,
    })

    log_scan_event(
        plan["scan_id"],
        f"Scan dispatched by {triggered_by or 'scheduler'} with scanners: {', '.join(plan['scanners_to_run'])}",
        stage="dispatch",
    )
    log_app_event(
        "INFO",
        "api",
        "scan_dispatched",
        f"Scan {plan['scan_id']} triggered for app_tag={request.app_tag}",
        username=triggered_by,
        details={"scan_id": plan["scan_id"], "scanners": plan["scanners_to_run"]},
    )

    return plan["scan_id"], async_result.id, plan["scanners_to_run"]


def _restore_schedules_from_db() -> None:
    for item in db.list_saved_schedules():
        try:
            req = ScanRequest(**item["request_payload"])
            trigger = CronTrigger.from_crontab(item["cron_schedule"])
            scheduler.add_job(
                dispatch_scan_pipeline,
                trigger,
                args=[req, item.get("created_by") or "scheduler"],
                id=item["job_id"],
                replace_existing=True,
            )
            _schedule_meta[item["job_id"]] = {
                "project_id": item.get("project_id"),
                "app_tag": item.get("app_tag"),
                "cron_schedule": item.get("cron_schedule"),
                "targets": _sanitize_request_targets(req),
            }
        except Exception as exc:
            log_app_event("WARNING", "scheduler", "schedule_restore_failed", f"Failed to restore schedule {item.get('job_id')}: {exc}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.ensure_initialized()
    migrated = db.migrate_legacy_files_to_db(REPORTS_DIR)
    _restore_schedules_from_db()
    scheduler.start()
    log_app_event(
        "INFO",
        "api",
        "startup",
        f"Edama Security API started (encrypted DB ready, migrated={migrated})",
        details={"migrated": migrated},
    )
    yield
    scheduler.shutdown(wait=False)
    log_app_event("INFO", "api", "shutdown", "Edama Security API shut down")


app = FastAPI(
    title="Edama Security Platform",
    version="3.0.0",
    lifespan=lifespan,
)

directory.install(app, _set_auth_cookie)
app.include_router(accounts.router)
app.include_router(release.router)
app.include_router(cloud_reports.router)

if os.path.isdir(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.middleware("http")
async def _enterprise_security_and_rate_limit_middleware(request: Request, call_next):
    request_id = request.headers.get("X-Request-ID") or f"req-{uuid.uuid4().hex[:12]}"
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", request_id):
        request_id = uuid.uuid4().hex
    request.state.request_id = request_id
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        origin = request.headers.get("origin")
        expected = os.getenv("EDAMA_ORIGIN") or str(request.base_url).rstrip("/")
        site = request.headers.get("sec-fetch-site")
        if ((origin is not None and origin != expected)
                or site in {"cross-site", "same-site"}
                or (auth.COOKIE_NAME in request.cookies and not origin and site != "same-origin")):
            log_app_event("WARNING", "api", "origin_denied", "Request rejected",
                          details={"request_id": request_id})
            return JSONResponse({"detail": "Request origin denied."}, status_code=403)

    bucket_cfg = rate_limit_bucket_for_path(request.url.path, request.method)
    rl_headers: dict[str, str] = {}
    if bucket_cfg:
        bucket, limit, window = bucket_cfg
        allowed, remaining, retry_after = rate_limiter.check(bucket, _client_ip(request), limit, window)
        rl_headers = {
            "X-RateLimit-Limit": str(limit),
            "X-RateLimit-Remaining": str(remaining),
        }
        if not allowed:
            log_app_event(
                "WARNING",
                "security",
                "rate_limit_exceeded",
                f"Rate limit exceeded on bucket={bucket} path={request.url.path}",
                ip_address=_client_ip(request),
                details={"request_id": request_id, "bucket": bucket},
            )
            return JSONResponse(
                status_code=429,
                content={
                    "detail": f"Rate limit exceeded ({limit} requests/{window}s). Please retry later.",
                    "request_id": request_id,
                },
                headers={**rl_headers, "Retry-After": str(retry_after), "X-Request-ID": request_id},
            )

    response = await call_next(request)
    if not request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store"
    p = request.url.path
    if p == "/" or p.startswith("/static/") or p.startswith("/reports/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"

    # Enterprise Security Headers
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self';",
    )
    for hk, hv in rl_headers.items():
        response.headers[hk] = hv
    return response


@app.exception_handler(HTTPException)
async def _http_exception_handler(request: Request, exc: HTTPException):
    req_id = getattr(request.state, "request_id", None) or f"req-{uuid.uuid4().hex[:12]}"
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail, "status_code": exc.status_code, "request_id": req_id},
        headers={"X-Request-ID": req_id},
    )


@app.exception_handler(RequestValidationError)
async def _validation_exception_handler(request: Request, exc: RequestValidationError):
    req_id = getattr(request.state, "request_id", None) or f"req-{uuid.uuid4().hex[:12]}"
    errs = [
        {"field": ".".join(str(x) for x in e.get("loc", [])), "message": e.get("msg", "Invalid input")}
        for e in exc.errors()[:10]
    ]
    return JSONResponse(
        status_code=422,
        content={
            "detail": errs[0]["message"] if errs else "Input validation failed.",
            "errors": errs,
            "request_id": req_id,
        },
        headers={"X-Request-ID": req_id},
    )


@app.exception_handler(Exception)
async def _unhandled_exception_handler(request: Request, exc: Exception):
    req_id = getattr(request.state, "request_id", None) or f"req-{uuid.uuid4().hex[:12]}"
    log_app_event(
        "ERROR",
        "api",
        "unhandled_exception",
        f"Unhandled error on {request.method} {request.url.path} (request_id={req_id}): {type(exc).__name__}",
        ip_address=_client_ip(request),
        details={"request_id": req_id, "error_type": type(exc).__name__},
    )
    return JSONResponse(
        status_code=500,
        content={
            "detail": "An internal server error occurred. Reference the request_id for support.",
            "request_id": req_id,
        },
        headers={"X-Request-ID": req_id},
    )


# -------------------- Web Shell & Health --------------------

@app.get("/", include_in_schema=False)
def web_home():
    index_path = os.path.join(STATIC_DIR, "index.html")
    if not os.path.exists(index_path):
        raise HTTPException(status_code=404, detail="Web UI not found.")
    return FileResponse(index_path)


@app.get("/admin", include_in_schema=False)
def web_admin_view():
    index_path = os.path.join(STATIC_DIR, "index.html")
    if not os.path.exists(index_path):
        raise HTTPException(status_code=404, detail="Web UI not found.")
    return FileResponse(index_path)


@app.get("/reports/{scan_id}", include_in_schema=False)
def web_report_view(scan_id: str):
    _validate_scan_id(scan_id)
    index_path = os.path.join(STATIC_DIR, "index.html")
    if not os.path.exists(index_path):
        raise HTTPException(status_code=404, detail="Web UI not found.")
    return FileResponse(index_path)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "database": "encrypted",
        "initialized": db.count_users() > 0,
    }


# -------------------- Auth & User Onboarding (RBAC) --------------------

@app.get("/auth/status")
def auth_status():
    user_count = db.count_users()
    return {
        "initialized": user_count > 0,
        "user_count": user_count,
        "allow_self_signup": _allow_self_signup(),
        "roles": [
            {"role": r, "description": auth.ROLE_DESCRIPTIONS[r], "permissions": sorted(auth.ROLE_PERMISSIONS[r])}
            for r in auth.VALID_ROLES
        ],
    }


@app.post("/auth/setup")
def setup_initial_admin(payload: SetupAdminRequest, request: Request, response: Response):
    if db.count_users() > 0:
        raise HTTPException(status_code=409, detail="Platform already initialized. Please sign in.")
    try:
        user = auth.create_user_record(
            username=payload.username,
            email=payload.email,
            full_name=payload.full_name,
            password=payload.password,
            role="admin",
            assigned_projects=[],
            onboarding_completed=False,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    token = auth.create_access_token(user)
    _set_auth_cookie(response, token)
    db.record_user_consent(
        consent_id=f"cns-{uuid.uuid4().hex[:10]}",
        subject_id=user["user_id"],
        policy_version=legal.POLICY_VERSION,
        terms_accepted=payload.consent_accepted,
        privacy_accepted=payload.consent_accepted,
        necessary_cookies=True,
        analytics_cookies=payload.analytics_consent,
        ip_hash=hash_ip(_client_ip(request)),
    )
    log_app_event(
        "INFO",
        "auth",
        "admin_setup",
        f"Initial administrator '{user['username']}' onboarded",
        user_id=user["user_id"],
        username=user["username"],
        ip_address=_client_ip(request),
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": auth.public_user_view(user),
    }


@app.post("/auth/login")
def login(payload: LoginRequest, request: Request, response: Response):
    ident = payload.username.strip()
    client_ip = _client_ip(request)
    locked, retry_secs = login_guard.is_locked(ident, client_ip)
    if locked:
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed login attempts. Account temporarily locked for {retry_secs}s.",
        )

    user = db.get_user_by_username(ident) or db.get_user_by_email(ident)
    verified = user and user.get("is_active") and not directory.identity(user["user_id"]) and auth.verify_password(payload.password, user["password_hash"])
    factor = factors.consume(user["user_id"], payload.otp) if verified else None
    if factor is None:
        just_locked, lock_secs = login_guard.record_failure(ident, client_ip)
        log_app_event(
            "WARNING",
            "auth",
            "login_failed",
            f"Failed login attempt for '{ident}'" + (" (account temporarily locked)" if just_locked else ""),
            username=ident,
            ip_address=client_ip,
        )
        if just_locked:
            raise HTTPException(
                status_code=429,
                detail=f"Too many failed login attempts. Try again in {lock_secs}s.",
            )
        raise HTTPException(status_code=401, detail="Check your sign-in details and authenticator code.")
    login_guard.record_success(ident, client_ip)
    updated = db.update_user(user["user_id"], {"last_login_at": datetime.now(timezone.utc).isoformat()}) or user
    token = auth.create_access_token(updated, factor_revision=factor)
    _set_auth_cookie(response, token)
    log_app_event(
        "INFO",
        "auth",
        "login_success",
        f"User '{updated['username']}' signed in (role={updated['role']})",
        user_id=updated["user_id"],
        username=updated["username"],
        ip_address=_client_ip(request),
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": auth.public_user_view(updated),
    }


@app.post("/auth/logout")
def logout(request: Request, response: Response):
    response.delete_cookie(auth.COOKIE_NAME, path="/")
    tok = auth._extract_token_from_request(request)
    if tok:
        p = auth.decode_access_token(tok)
        if p:
            log_app_event("INFO", "auth", "logout", f"User '{p.get('username')}' signed out", user_id=p.get("sub"), username=p.get("username"), ip_address=_client_ip(request))
    return {"status": "signed_out"}


@app.post("/auth/register")
def register_user(payload: RegisterRequest, request: Request, response: Response):
    if db.count_users() == 0:
        raise HTTPException(status_code=400, detail="Platform not initialized yet. Complete initial admin setup first.")

    role = "viewer"
    assigned_projects: list[str] = []
    invite = None

    if payload.invite_token:
        invite = db.get_invite_by_token_hash(auth.hash_invite_token(payload.invite_token.strip()))
        if not invite:
            raise HTTPException(status_code=400, detail="Invalid onboarding invite token.")
        if invite.get("used_at"):
            raise HTTPException(status_code=400, detail="This onboarding invite has already been used.")
        if datetime.fromisoformat(invite["expires_at"]) < datetime.now(timezone.utc):
            raise HTTPException(status_code=400, detail="This onboarding invite has expired.")
        role = invite["role"]
        assigned_projects = invite.get("assigned_projects") or []
    elif not _allow_self_signup():
        raise HTTPException(status_code=403, detail="Self-registration requires an administrator invite token.")

    try:
        user = auth.create_user_record(
            username=payload.username,
            email=payload.email,
            full_name=payload.full_name,
            password=payload.password,
            role=role,
            assigned_projects=assigned_projects,
            onboarding_completed=False,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if invite:
        db.mark_invite_used(invite["invite_id"])

    db.record_user_consent(
        consent_id=f"cns-{uuid.uuid4().hex[:10]}",
        subject_id=user["user_id"],
        policy_version=legal.POLICY_VERSION,
        terms_accepted=payload.consent_accepted,
        privacy_accepted=payload.consent_accepted,
        necessary_cookies=True,
        analytics_cookies=payload.analytics_consent,
        ip_hash=hash_ip(_client_ip(request)),
    )

    token = auth.create_access_token(user)
    _set_auth_cookie(response, token)
    log_app_event(
        "INFO",
        "auth",
        "user_onboarded",
        f"New user '{user['username']}' onboarded with role '{role}'",
        user_id=user["user_id"],
        username=user["username"],
        ip_address=_client_ip(request),
        details={"via_invite": bool(invite), "role": role},
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": auth.public_user_view(user),
    }


@app.get("/auth/me")
def get_me(user: dict = Depends(auth.get_current_user)):
    return auth.public_user_view(user)


@app.post("/auth/me/onboarding-complete")
def complete_onboarding(user: dict = Depends(auth.get_current_user)):
    updated = db.update_user(user["user_id"], {"onboarding_completed": True}) or user
    return auth.public_user_view(updated)


@app.get("/auth/me/activity")
def account_activity(response: Response, user: dict = Depends(auth.get_current_user)):
    response.headers["Cache-Control"] = "no-store"
    with db.get_conn() as conn:
        rows = conn.execute(
            "SELECT recorded, action FROM account_audit WHERE subject=? ORDER BY id DESC LIMIT 30",
            (user["user_id"],),
        ).fetchall()
    return {"enrolled": bool(factors.revision(user["user_id"])), "events": [dict(r) for r in rows]}


@app.put("/auth/me/password")
def change_my_password(payload: PasswordChangeRequest, user: dict = Depends(auth.get_current_user)):
    if not auth.verify_password(payload.current_password, user["password_hash"]):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    db.update_user(user["user_id"], {"password_hash": auth.hash_password(payload.new_password)})
    log_app_event("INFO", "auth", "password_changed", f"User '{user['username']}' changed password", user_id=user["user_id"], username=user["username"])
    return {"status": "password_updated"}


@app.get("/auth/roles")
def list_roles(user: dict = Depends(auth.get_current_user)):
    return [
        {
            "role": r,
            "description": auth.ROLE_DESCRIPTIONS[r],
            "permissions": sorted(auth.ROLE_PERMISSIONS[r]),
        }
        for r in auth.VALID_ROLES
    ]


@app.get("/auth/invites")
def get_invites(user: dict = Depends(auth.require_permission("users:manage"))):
    return db.list_invites()


@app.post("/auth/invites")
def create_invite(payload: InviteCreateRequest, request: Request, user: dict = Depends(auth.require_permission("users:manage"))):
    try:
        invite, raw_token = auth.create_invite_record(
            email=payload.email,
            role=payload.role,
            created_by=user["username"],
            assigned_projects=payload.assigned_projects,
            expires_hours=payload.expires_hours,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    log_app_event(
        "INFO",
        "rbac",
        "invite_created",
        f"Onboarding invite created for {payload.email} (role={payload.role})",
        user_id=user["user_id"],
        username=user["username"],
        ip_address=_client_ip(request),
    )
    return {
        "invite_id": invite["invite_id"],
        "email": invite["email"],
        "role": invite["role"],
        "assigned_projects": invite["assigned_projects"],
        "expires_at": invite["expires_at"],
        "invite_token": raw_token,
    }


@app.delete("/auth/invites/{invite_id}")
def revoke_invite(invite_id: str, user: dict = Depends(auth.require_permission("users:manage"))):
    if not db.delete_invite(invite_id):
        raise HTTPException(status_code=404, detail="Invite not found.")
    log_app_event("INFO", "rbac", "invite_revoked", f"Invite {invite_id} revoked", user_id=user["user_id"], username=user["username"])
    return {"deleted": invite_id}


@app.get("/users")
def list_all_users(user: dict = Depends(auth.require_permission("users:manage"))):
    return [auth.public_user_view(u) for u in db.list_users()]


@app.post("/users")
def admin_create_user(payload: UserCreateRequest, request: Request, user: dict = Depends(auth.require_permission("users:manage"))):
    try:
        created = auth.create_user_record(
            username=payload.username,
            email=payload.email,
            full_name=payload.full_name,
            password=payload.password,
            role=payload.role,
            assigned_projects=payload.assigned_projects,
            onboarding_completed=False,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    log_app_event(
        "INFO",
        "rbac",
        "user_created",
        f"Admin created user '{created['username']}' with role '{created['role']}'",
        user_id=user["user_id"],
        username=user["username"],
        ip_address=_client_ip(request),
    )
    with db.get_conn() as conn:
        conn.execute("INSERT INTO account_audit(subject,action) VALUES(?,?)",
                     (created["user_id"],"admin_create:"+user["user_id"]))
    return auth.public_user_view(created)


@app.patch("/users/{user_id}")
def admin_update_user(user_id: str, payload: UserUpdateRequest, request: Request, user: dict = Depends(auth.require_permission("users:manage"))):
    target = db.get_user_by_id(user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    if payload.role is not None and payload.role not in auth.VALID_ROLES:
        raise HTTPException(status_code=400, detail=f"Invalid role '{payload.role}'.")

    if directory.identity(user_id) and (payload.role not in (None,"viewer") or payload.assigned_projects == []):
        raise HTTPException(400, "Directory accounts require a viewer role and explicit project scope.")

    # Prevent locking out the last active admin
    if target["role"] == "admin" and ((payload.role and payload.role != "admin") or payload.is_active is False):
        active_admins = [u for u in db.list_users() if u["role"] == "admin" and u["is_active"]]
        if len(active_admins) <= 1:
            raise HTTPException(status_code=400, detail="Cannot demote or disable the last active administrator.")

    updated = db.update_user(user_id, payload.model_dump(exclude_none=True))
    with db.get_conn() as conn:
        conn.execute("INSERT INTO account_audit(subject,action) VALUES(?,?)",
                     (user_id,"admin_update:"+user["user_id"]))
    log_app_event(
        "INFO",
        "rbac",
        "user_updated",
        f"Updated user '{target['username']}' ({payload.model_dump(exclude_none=True)})",
        user_id=user["user_id"],
        username=user["username"],
        ip_address=_client_ip(request),
    )
    return auth.public_user_view(updated)


@app.delete("/users/{user_id}")
def admin_delete_user(user_id: str, request: Request, user: dict = Depends(auth.require_permission("users:manage"))):
    if user_id == user["user_id"]:
        raise HTTPException(status_code=400, detail="You cannot delete your own active account.")
    target = db.get_user_by_id(user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    if target["role"] == "admin":
        active_admins = [u for u in db.list_users() if u["role"] == "admin" and u["is_active"]]
        if len(active_admins) <= 1:
            raise HTTPException(status_code=400, detail="Cannot delete the last active administrator.")
    db.delete_user(user_id)
    with db.get_conn() as conn:
        conn.execute("INSERT INTO account_audit(subject,action) VALUES(?,?)",
                     (user_id,"admin_delete:"+user["user_id"]))
    log_app_event(
        "WARNING",
        "rbac",
        "user_deleted",
        f"Deleted user '{target['username']}'",
        user_id=user["user_id"],
        username=user["username"],
        ip_address=_client_ip(request),
    )
    return {"deleted": user_id}


# -------------------- LLM & Security Settings Endpoints --------------------

@app.get("/settings/llm")
def llm_settings_status(user: dict = Depends(auth.require_permission("llm:read"))):
    cfg = get_llm_config()
    probe = probe_llm_connection(cfg, timeout=2.5)
    return {
        **cfg,
        **probe,
    }


@app.post("/settings/llm/test")
def test_llm_connection(user: dict = Depends(auth.require_permission("llm:test"))):
    cfg = get_llm_config()
    probe = probe_llm_connection(cfg, timeout=4.0)
    log_app_event(
        "INFO" if probe["connected"] else "WARNING",
        "llm",
        "llm_probe",
        f"LLM probe ({cfg['provider']} @ {cfg['base_url']}): connected={probe['connected']}",
        user_id=user["user_id"],
        username=user["username"],
        details=probe,
    )
    return {**cfg, **probe}


@app.put("/settings/llm")
def update_llm_settings(payload: LLMConfigUpdateRequest, user: dict = Depends(auth.require_roles(["admin"]))):
    existing = db.get_setting("llm_config", {}) or {}
    updates = payload.model_dump(exclude_none=True)
    merged = {**existing, **updates}
    db.set_setting("llm_config", merged, updated_by=user["username"])
    cfg = get_llm_config()
    probe = probe_llm_connection(cfg, timeout=3.0)
    log_app_event(
        "INFO",
        "llm",
        "llm_config_updated",
        f"LLM configuration updated by {user['username']} (model={cfg['model']}, base_url={cfg['base_url']})",
        user_id=user["user_id"],
        username=user["username"],
    )
    return {**cfg, **probe}


@app.get("/settings/security")
def security_storage_status(user: dict = Depends(auth.get_current_user)):
    return db.get_db_stats()


# -------------------- Project Management Endpoints --------------------

@app.get("/projects")
def list_projects(user: dict = Depends(auth.require_permission("projects:read"))):
    with _projects_lock:
        projects = db.list_projects()
    reports = db.list_report_summaries()
    jobs = _enrich_jobs_list(user=user)

    enriched = []
    for p in projects:
        pid = p["project_id"]
        tag = p["app_tag"]
        if not auth.has_project_access(user, app_tag=tag, project_id=pid):
            continue
        p_reports = [r for r in reports if r.get("project_id") == pid or r.get("app_tag") == tag]
        p_jobs = [j for j in jobs if j.get("project_id") == pid or j.get("app_tag") == tag]
        active_jobs = [j for j in p_jobs if not j.get("report_ready") and j.get("state") not in ("FAILURE", "REVOKED")]
        latest = p_reports[0] if p_reports else None
        branches = sorted(
            {
                b
                for b in [
                    (p.get("targets") or {}).get("git_branch"),
                    *[r.get("branch") for r in p_reports],
                    *[j.get("branch") for j in p_jobs],
                ]
                if b
            }
        )
        enriched.append({
            **p,
            "report_count": len(p_reports),
            "scan_count": max(len(p_reports), len(p_jobs)),
            "active_scans": len(active_jobs),
            "branches": branches,
            "reports": p_reports,
            "latest_report": latest,
            "latest_threat_score": (latest["summary"]["threat_score"] if latest else None),
            "latest_threat_level": (latest["summary"]["threat_level"] if latest else None),
        })
    return enriched


@app.post("/projects")
def create_project(payload: ProjectCreate, request: Request, user: dict = Depends(auth.require_permission("projects:write"))):
    app_tag = payload.app_tag or _slugify_app_tag(payload.name)
    with _projects_lock:
        if db.get_project_by_tag(app_tag):
            raise HTTPException(
                status_code=409,
                detail=f"A project with app_tag '{app_tag}' already exists.",
            )
        now_iso = datetime.now(timezone.utc).isoformat()
        project = {
            "project_id": f"proj-{uuid.uuid4().hex[:8]}",
            "name": payload.name.strip(),
            "app_tag": app_tag,
            "description": (payload.description or "").strip() or None,
            "owner": (payload.owner or "").strip() or user["full_name"],
            "created_by": user["username"],
            "targets": {
                "git_url": str(payload.git_url) if payload.git_url else None,
                "git_branch": payload.git_branch or "main",
                "docker_image": (payload.docker_image or "").strip() or None,
                "web_url": str(payload.web_url) if payload.web_url else None,
            },
            "created_at": now_iso,
            "updated_at": now_iso,
        }
        saved = db.save_project(project)
    log_app_event(
        "INFO",
        "projects",
        "project_created",
        f"Created project '{saved['name']}' (app_tag={saved['app_tag']})",
        user_id=user["user_id"],
        username=user["username"],
        ip_address=_client_ip(request),
    )
    return saved


@app.get("/projects/{project_id}")
def get_project(project_id: str, user: dict = Depends(auth.require_permission("projects:read"))):
    _validate_scan_id(project_id)
    project = db.get_project(project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    if not auth.has_project_access(user, app_tag=project["app_tag"], project_id=project_id):
        raise HTTPException(status_code=403, detail="Access denied for this project.")

    reports = [
        r for r in db.list_report_summaries()
        if r.get("project_id") == project_id or r.get("app_tag") == project["app_tag"]
    ]
    jobs = [
        j for j in _enrich_jobs_list(user=user)
        if j.get("project_id") == project_id or j.get("app_tag") == project["app_tag"]
    ]
    branches = sorted(
        {
            b
            for b in [
                (project.get("targets") or {}).get("git_branch"),
                *[r.get("branch") for r in reports],
                *[j.get("branch") for j in jobs],
            ]
            if b
        }
    )
    vulns_data = db.list_vulnerabilities(app_tag=project["app_tag"], limit=300)
    scan_branch_map = {r["scan_id"]: (r.get("branch") or "N/A") for r in reports}
    for v in vulns_data.get("items") or []:
        v["branch"] = scan_branch_map.get(v.get("scan_id"), "N/A")

    # Build per-branch breakdown (scans, threat score, severity counts)
    branch_breakdown = []
    for br in branches or ["N/A"]:
        br_reports = [r for r in reports if (r.get("branch") or "N/A") == br]
        br_scan_ids = {r["scan_id"] for r in br_reports}
        br_vulns = [v for v in (vulns_data.get("items") or []) if v.get("scan_id") in br_scan_ids]
        sev_cnt = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        open_cnt = 0
        for bv in br_vulns:
            sv = str(bv.get("severity") or "INFO").upper()
            if sv in sev_cnt:
                sev_cnt[sv] += 1
            if bv.get("status") == "OPEN":
                open_cnt += 1
        latest_br_rep = br_reports[0] if br_reports else None
        branch_breakdown.append({
            "branch": br,
            "scans_count": len(br_reports),
            "latest_scan_id": latest_br_rep["scan_id"] if latest_br_rep else None,
            "last_scanned_at": latest_br_rep.get("timestamp") if latest_br_rep else None,
            "threat_score": (latest_br_rep.get("summary") or {}).get("threat_score", 0) if latest_br_rep else 0,
            "threat_level": (latest_br_rep.get("summary") or {}).get("threat_level", "MINIMAL") if latest_br_rep else "MINIMAL",
            "total_vulns": len(br_vulns),
            "open_vulns": open_cnt,
            "severity_counts": sev_cnt,
        })

    _ensure_risk_assessments_backfilled()
    risk_assessments = [
        a for a in db.list_risk_assessments(limit=100)
        if a.get("project_id") == project_id or a.get("app_tag") == project["app_tag"]
    ]
    latest_risk_dossier = db.get_risk_assessment(risk_assessments[0]["scan_id"]) if risk_assessments else None
    schedules = [
        {
            "job_id": j.id,
            "next_run_time": str(j.next_run_time),
            "cron_schedule": _schedule_meta.get(j.id, {}).get("cron_schedule"),
        }
        for j in scheduler.get_jobs()
        if _schedule_meta.get(j.id, {}).get("project_id") == project_id
        or _schedule_meta.get(j.id, {}).get("app_tag") == project["app_tag"]
    ]
    intel_entries = db.list_threat_intel_entries(limit=300)
    intel_corr = correlate_intel_with_scans(
        intel_entries,
        vulns_data.get("items") or [],
        projects=[project],
        reports=reports,
    )
    return {
        **project,
        "branches": branches,
        "branch_breakdown": branch_breakdown,
        "reports": reports,
        "jobs": jobs,
        "vulnerabilities": vulns_data,
        "risk_assessments": risk_assessments,
        "latest_risk_dossier": latest_risk_dossier,
        "schedules": schedules,
        "threat_intel_matches": intel_corr.get("app_matches") or [],
    }


@app.put("/projects/{project_id}")
def update_project(project_id: str, payload: ProjectUpdate, user: dict = Depends(auth.require_permission("projects:write"))):
    _validate_scan_id(project_id)
    with _projects_lock:
        proj = db.get_project(project_id)
        if not proj:
            raise HTTPException(status_code=404, detail="Project not found.")
        if not auth.has_project_access(user, app_tag=proj["app_tag"], project_id=project_id):
            raise HTTPException(status_code=403, detail="Access denied for this project.")
        if payload.name is not None:
            proj["name"] = payload.name.strip()
        if payload.description is not None:
            proj["description"] = payload.description.strip() or None
        if payload.owner is not None:
            proj["owner"] = payload.owner.strip() or None
        targets = proj.get("targets") or {}
        if payload.git_url is not None:
            targets["git_url"] = str(payload.git_url)
        if payload.git_branch is not None:
            targets["git_branch"] = payload.git_branch
        if payload.docker_image is not None:
            targets["docker_image"] = payload.docker_image.strip() or None
        if payload.web_url is not None:
            targets["web_url"] = str(payload.web_url)
        proj["targets"] = targets
        proj["updated_at"] = datetime.now(timezone.utc).isoformat()
        saved = db.save_project(proj)
    log_app_event(
        "INFO",
        "projects",
        "project_updated",
        f"Updated project '{saved['name']}' ({project_id})",
        user_id=user["user_id"],
        username=user["username"],
    )
    return saved


@app.delete("/projects/{project_id}")
def delete_project(project_id: str, user: dict = Depends(auth.require_permission("projects:delete"))):
    _validate_scan_id(project_id)
    proj = db.get_project(project_id)
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found.")
    if not auth.has_project_access(user, app_tag=proj["app_tag"], project_id=project_id):
        raise HTTPException(status_code=403, detail="Access denied for this project.")
    db.delete_project(project_id)
    log_app_event(
        "WARNING",
        "projects",
        "project_deleted",
        f"Deleted project '{proj['name']}' ({project_id})",
        user_id=user["user_id"],
        username=user["username"],
    )
    return {"deleted": project_id}


# -------------------- Scan, Report & Vulnerability Endpoints --------------------

@app.post("/scans/trigger")
def trigger_scan(request: ScanRequest, user: dict = Depends(auth.require_permission("scans:run"))):
    if not auth.has_project_access(user, app_tag=request.app_tag, project_id=request.project_id):
        raise HTTPException(status_code=403, detail="Access denied to launch scans for this project/app_tag.")
    try:
        cron_trigger = None
        if request.cron_schedule:
            if not auth.has_permission(user, "schedules:write"):
                raise HTTPException(status_code=403, detail="Permission denied to create recurring schedules.")
            cron_trigger = CronTrigger.from_crontab(request.cron_schedule)

        scan_id, task_id, scanners_to_run = dispatch_scan_pipeline(request, triggered_by=user["username"])
        response = {
            "scan_id": scan_id,
            "task_id": task_id,
            "project_id": request.project_id,
            "app_tag": request.app_tag,
            "scanners_to_run": scanners_to_run,
            "status": "RUNNING",
            "report_url": f"/reports/{scan_id}",
        }

        if cron_trigger and request.cron_schedule:
            job_id = f"recurrent-{request.app_tag}"
            scheduler.add_job(
                dispatch_scan_pipeline,
                cron_trigger,
                args=[request, user["username"]],
                id=job_id,
                replace_existing=True,
            )
            _schedule_meta[job_id] = {
                "project_id": request.project_id,
                "app_tag": request.app_tag,
                "cron_schedule": request.cron_schedule,
                "targets": _sanitize_request_targets(request),
            }
            db.upsert_schedule(
                job_id=job_id,
                project_id=request.project_id,
                app_tag=request.app_tag,
                cron_schedule=request.cron_schedule,
                request_payload=request.model_dump(mode="json"),
                created_by=user["username"],
            )
            response["recurrent_job_id"] = job_id
            response["cron_schedule"] = request.cron_schedule

        return response
    except HTTPException:
        raise
    except Exception as e:
        log_app_event("ERROR", "api", "scan_trigger_failed", f"Scan trigger failed for {request.app_tag}: {e}", user_id=user["user_id"], username=user["username"])
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/scans/jobs")
def list_scan_jobs(user: dict = Depends(auth.require_permission("reports:read"))):
    return _enrich_jobs_list(user=user)


@app.get("/scans/status/{task_id}")
def get_scan_status(task_id: str, user: dict = Depends(auth.require_permission("reports:read"))):
    res = AsyncResult(task_id, app=celery_app)
    payload = {"task_id": task_id, "state": res.state}
    if res.ready():
        payload["result"] = res.result if res.successful() else str(res.result)
    return payload


@app.get("/scans/reports")
def list_reports(user: dict = Depends(auth.require_permission("reports:read"))):
    return [
        r["scan_id"]
        for r in db.list_report_summaries()
        if auth.has_project_access(user, app_tag=r.get("app_tag"), project_id=r.get("project_id"))
    ]


@app.get("/scans/reports/summary")
def list_reports_summary(user: dict = Depends(auth.require_permission("reports:read"))):
    return [
        r for r in db.list_report_summaries()
        if auth.has_project_access(user, app_tag=r.get("app_tag"), project_id=r.get("project_id"))
    ]


@app.get("/scans/reports/{scan_id}")
def get_report(scan_id: str, download: bool = Query(default=False), user: dict = Depends(auth.require_permission("reports:read"))):
    _validate_scan_id(scan_id)
    report = _load_report_from_store(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found or scan still running.")
    if not auth.has_project_access(user, app_tag=report.get("app_tag"), project_id=report.get("project_id")):
        raise HTTPException(status_code=403, detail="Access denied for this report.")
    if download:
        return JSONResponse(
            content=report,
            headers={"Content-Disposition": f'attachment; filename="{scan_id}_unified.json"'},
        )
    return report


@app.get("/scans/reports/{scan_id}/graph")
def get_report_graph(scan_id: str, user: dict = Depends(auth.require_permission("reports:read"))):
    _validate_scan_id(scan_id)
    report = _load_report_from_store(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found or scan still running.")
    if not auth.has_project_access(user, app_tag=report.get("app_tag"), project_id=report.get("project_id")):
        raise HTTPException(status_code=403, detail="Access denied for this report.")
    return {
        "scan_id": report.get("scan_id", scan_id),
        "app_tag": report.get("app_tag"),
        "project_id": report.get("project_id"),
        **report["security_graph"],
    }


@app.get("/scans/reports/{scan_id}/markdown")
def get_report_markdown(scan_id: str, download: bool = Query(default=False), user: dict = Depends(auth.require_permission("reports:read"))):
    _validate_scan_id(scan_id)
    report = _load_report_from_store(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found.")
    if not auth.has_project_access(user, app_tag=report.get("app_tag"), project_id=report.get("project_id")):
        raise HTTPException(status_code=403, detail="Access denied for this report.")

    md_path = os.path.join(REPORTS_DIR, f"{scan_id}_unified.md")
    if not os.path.exists(md_path):
        os.makedirs(REPORTS_DIR, exist_ok=True)
        _write_markdown_report(report, md_path)

    with open(md_path, "r", encoding="utf-8") as f:
        content = f.read()
    headers = {}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="{scan_id}_unified.md"'
    return PlainTextResponse(content, media_type="text/markdown; charset=utf-8", headers=headers)


@app.get("/scans/reports/{scan_id}/html")
def get_report_html(scan_id: str, download: bool = Query(default=False), user: dict = Depends(auth.require_permission("reports:read"))):
    _validate_scan_id(scan_id)
    report = _load_report_from_store(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found or scan still running.")
    if not auth.has_project_access(user, app_tag=report.get("app_tag"), project_id=report.get("project_id")):
        raise HTTPException(status_code=403, detail="Access denied for this report.")
    rendered = render_html_report(report)
    headers = {}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="{scan_id}_report.html"'
    return HTMLResponse(content=rendered, headers=headers)


@app.get("/scans/reports/{scan_id}/compliance")
def get_report_compliance_json(scan_id: str, user: dict = Depends(auth.require_permission("reports:read"))):
    _validate_scan_id(scan_id)
    report = _load_report_from_store(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found or scan still running.")
    if not auth.has_project_access(user, app_tag=report.get("app_tag"), project_id=report.get("project_id")):
        raise HTTPException(status_code=403, detail="Access denied for this report.")
    dossier = db.get_risk_assessment(scan_id)
    return build_industry_compliance_report(report, dossier=dossier)


@app.get("/scans/reports/{scan_id}/pdf/vulnerability")
def download_vulnerability_pdf(scan_id: str, user: dict = Depends(auth.require_permission("reports:read"))):
    _validate_scan_id(scan_id)
    report = _load_report_from_store(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found or scan still running.")
    if not auth.has_project_access(user, app_tag=report.get("app_tag"), project_id=report.get("project_id")):
        raise HTTPException(status_code=403, detail="Access denied for this report.")
    vulns = db.list_vulnerabilities(scan_id=scan_id, limit=500).get("items") or []
    pdf_bytes = generate_vulnerability_pdf(report, vulns=vulns)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{scan_id}_vulnerability_report.pdf"'},
    )


@app.get("/scans/reports/{scan_id}/pdf/compliance")
def download_compliance_pdf(scan_id: str, user: dict = Depends(auth.require_permission("reports:read"))):
    _validate_scan_id(scan_id)
    report = _load_report_from_store(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found or scan still running.")
    if not auth.has_project_access(user, app_tag=report.get("app_tag"), project_id=report.get("project_id")):
        raise HTTPException(status_code=403, detail="Access denied for this report.")
    dossier = db.get_risk_assessment(scan_id)
    pdf_bytes = generate_compliance_pdf(report, dossier=dossier)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{scan_id}_compliance_report.pdf"'},
    )


@app.get("/scans/reports/{scan_id}/pdf/risk")
def download_scan_risk_pdf(scan_id: str, user: dict = Depends(auth.require_permission("risk:read"))):
    dossier = _load_authorized_dossier(scan_id, user)
    pdf_bytes = generate_risk_pdf(dossier)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{scan_id}_risk_report.pdf"'},
    )


@app.post("/scans/reports/{scan_id}/analyze")
def analyze_report_with_llm(scan_id: str, user: dict = Depends(auth.require_permission("reports:analyze"))):
    _validate_scan_id(scan_id)
    report = _load_report_from_store(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found or scan still running.")
    if not auth.has_project_access(user, app_tag=report.get("app_tag"), project_id=report.get("project_id")):
        raise HTTPException(status_code=403, detail="Access denied for this report.")

    updated = regenerate_ai_analysis(report)
    db.save_report_and_findings(updated)

    os.makedirs(REPORTS_DIR, exist_ok=True)
    json_path = os.path.join(REPORTS_DIR, f"{scan_id}_unified.json")
    md_path = os.path.join(REPORTS_DIR, f"{scan_id}_unified.md")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(updated, f, indent=2)
    _write_markdown_report(updated, md_path)

    log_app_event(
        "INFO",
        "llm",
        "report_ai_analyzed",
        f"AI compliance analysis regenerated for {scan_id} (status={updated.get('ai_metadata', {}).get('status')})",
        user_id=user["user_id"],
        username=user["username"],
    )
    return updated


@app.delete("/scans/reports/{scan_id}")
def delete_report(scan_id: str, user: dict = Depends(auth.require_permission("reports:delete"))):
    _validate_scan_id(scan_id)
    report = _load_report_from_store(scan_id)
    if report and not auth.has_project_access(user, app_tag=report.get("app_tag"), project_id=report.get("project_id")):
        raise HTTPException(status_code=403, detail="Access denied for this report.")

    deleted_db = db.delete_report(scan_id)
    json_path = os.path.join(REPORTS_DIR, f"{scan_id}_unified.json")
    md_path = os.path.join(REPORTS_DIR, f"{scan_id}_unified.md")
    deleted_fs = False
    for p in (json_path, md_path):
        if os.path.exists(p):
            os.remove(p)
            deleted_fs = True
    if not deleted_db and not deleted_fs:
        raise HTTPException(status_code=404, detail="Report not found.")
    log_app_event(
        "WARNING",
        "reports",
        "report_deleted",
        f"Deleted report {scan_id}",
        user_id=user["user_id"],
        username=user["username"],
    )
    return {"deleted": scan_id}


@app.get("/scans/schedules")
def list_schedules(user: dict = Depends(auth.require_permission("schedules:read"))):
    items = []
    for j in scheduler.get_jobs():
        meta = _schedule_meta.get(j.id, {})
        if not auth.has_project_access(user, app_tag=meta.get("app_tag"), project_id=meta.get("project_id")):
            continue
        items.append({
            "job_id": j.id,
            "next_run_time": str(j.next_run_time),
            "project_id": meta.get("project_id"),
            "app_tag": meta.get("app_tag"),
            "cron_schedule": meta.get("cron_schedule"),
            "targets": meta.get("targets"),
        })
    return items


@app.delete("/scans/schedules/{job_id}")
def delete_schedule(job_id: str, user: dict = Depends(auth.require_permission("schedules:write"))):
    job = scheduler.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scheduled job not found.")
    meta = _schedule_meta.get(job_id, {})
    if not auth.has_project_access(user, app_tag=meta.get("app_tag"), project_id=meta.get("project_id")):
        raise HTTPException(status_code=403, detail="Access denied for this schedule.")
    scheduler.remove_job(job_id)
    _schedule_meta.pop(job_id, None)
    db.delete_saved_schedule(job_id)
    log_app_event("INFO", "scheduler", "schedule_deleted", f"Cancelled schedule {job_id}", user_id=user["user_id"], username=user["username"])
    return {"deleted": job_id}


# -------------------- Vulnerabilities Explorer & Triage --------------------

@app.get("/vulnerabilities")
def list_all_vulnerabilities(
    severity: str = Query(default="ALL"),
    domain: str = Query(default="ALL"),
    status: str = Query(default="ALL"),
    app_tag: str = Query(default="ALL"),
    scan_id: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=150, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    user: dict = Depends(auth.require_permission("vulnerabilities:read")),
):
    return db.list_vulnerabilities(
        severity=severity,
        domain=domain,
        status=status,
        app_tag=app_tag,
        scan_id=scan_id,
        search=search,
        limit=limit,
        offset=offset,
        visible=lambda row: auth.has_project_access(user, row["app_tag"], row["project_id"]),
    )


@app.patch("/vulnerabilities/{vuln_id}")
def triage_vulnerability(
    vuln_id: str,
    payload: VulnerabilityTriageRequest,
    user: dict = Depends(auth.require_permission("vulnerabilities:triage")),
):
    if payload.status and payload.status.upper() not in TRIAGE_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid triage status. Must be one of: {', '.join(sorted(TRIAGE_STATUSES))}",
        )
    if len(vuln_id) > 256 or len(payload.assignee or "") > 256 or len(payload.triage_note or "") > 4096:
        raise HTTPException(status_code=422, detail="Triage field too long.")
    updated = db.update_vulnerability_triage(
        visible=lambda row: auth.has_project_access(user, row["app_tag"], row["project_id"]),
        vuln_id=vuln_id,
        status=payload.status,
        assignee=payload.assignee,
        triage_note=payload.triage_note,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")
    if not auth.has_project_access(user, app_tag=updated.get("app_tag"), project_id=updated.get("project_id")):
        raise HTTPException(status_code=403, detail="Access denied for this vulnerability.")
    log_app_event(
        "INFO",
        "triage",
        "vulnerability_triaged",
        f"Vulnerability {vuln_id} updated to status={updated['status']}",
        user_id=user["user_id"],
        username=user["username"],
        details={"vuln_id": vuln_id, "status": updated["status"], "assignee": updated.get("assignee")},
    )
    return updated


# -------------------- Application & Scan Logging Endpoints --------------------

@app.get("/logs/app")
def get_application_logs(
    level: str = Query(default="ALL"),
    service: str = Query(default="ALL"),
    search: str | None = Query(default=None),
    limit: int = Query(default=150, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    user: dict = Depends(auth.require_permission("logs:read")),
):
    return db.query_application_logs(level=level, service=service, search=search, limit=limit, offset=offset)


@app.get("/logs/scans")
def list_scan_logs(
    limit: int = Query(default=100, ge=1, le=300),
    user: dict = Depends(auth.require_permission("logs:read")),
):
    summaries = db.list_scan_log_summaries(limit=limit)
    return [
        s for s in summaries
        if auth.has_project_access(user, app_tag=s.get("app_tag"))
    ]


@app.get("/logs/scans/{scan_id}")
def get_scan_logs(
    scan_id: str,
    domain: str = Query(default="ALL"),
    user: dict = Depends(auth.require_permission("logs:read")),
):
    _validate_scan_id(scan_id)
    entries = db.query_scan_logs(scan_id=scan_id, domain=domain)
    return {"scan_id": scan_id, "entries": entries}


@app.get("/logs/scans/{scan_id}/download")
def download_scan_logs(
    scan_id: str,
    user: dict = Depends(auth.require_permission("logs:read")),
):
    _validate_scan_id(scan_id)
    entries = db.query_scan_logs(scan_id=scan_id)
    lines = []
    for e in entries:
        dom = f"[{e['domain']}]" if e.get("domain") else ""
        lines.append(f"{e['created_at']} [{e['level']}] {dom} ({e['stage']}) {e['message']}")
        if e.get("raw_output"):
            lines.append(e["raw_output"])
            lines.append("-" * 60)
    content = "\n".join(lines) or "No logs recorded for this scan."
    return PlainTextResponse(
        content,
        headers={"Content-Disposition": f'attachment; filename="{scan_id}_scan.log"'},
    )


# -------------------- Global-Standards Risk Register & Governance Dossier --------------------

def _ensure_risk_assessments_backfilled() -> None:
    existing_ids = {a["scan_id"] for a in db.list_risk_assessments(limit=200)}
    for rep_sum in db.list_report_summaries():
        sid = rep_sum["scan_id"]
        if sid not in existing_ids:
            rep = _load_report_from_store(sid)
            if rep:
                db.recompute_risk_assessment_for_scan(sid, report=rep)


def _load_authorized_dossier(scan_id: str, user: dict) -> dict:
    _validate_scan_id(scan_id)
    dossier = db.get_risk_assessment(scan_id)
    if not dossier:
        rep = _load_report_from_store(scan_id)
        if rep:
            dossier = db.recompute_risk_assessment_for_scan(scan_id, report=rep)
    if not dossier:
        raise HTTPException(status_code=404, detail="Risk assessment not found for this scan.")
    if not auth.has_project_access(user, app_tag=dossier.get("app_tag"), project_id=dossier.get("project_id")):
        raise HTTPException(status_code=403, detail="Access denied for this risk assessment.")
    return dossier


@app.get("/risks/assessments")
def list_risk_assessments(user: dict = Depends(auth.require_permission("risk:read"))):
    _ensure_risk_assessments_backfilled()
    items = [
        a for a in db.list_risk_assessments(limit=200)
        if auth.has_project_access(user, app_tag=a.get("app_tag"), project_id=a.get("project_id"))
    ]
    return items


@app.get("/risks/assessments/{scan_id}")
def get_risk_assessment_detail(scan_id: str, user: dict = Depends(auth.require_permission("risk:read"))):
    return _load_authorized_dossier(scan_id, user)


@app.post("/risks/assessments/{scan_id}/recalculate")
def recalculate_risk_assessment(scan_id: str, user: dict = Depends(auth.require_permission("risk:read"))):
    _load_authorized_dossier(scan_id, user)
    rep = _load_report_from_store(scan_id)
    updated = db.recompute_risk_assessment_for_scan(scan_id, report=rep)
    if not updated:
        raise HTTPException(status_code=404, detail="Unable to recalculate risk assessment.")
    log_app_event(
        "INFO",
        "risk",
        "risk_recalculated",
        f"Risk assessment recalculated for {scan_id} (residual={updated['summary']['residual_risk_score']})",
        user_id=user["user_id"],
        username=user["username"],
    )
    return updated


@app.patch("/risks/assessments/{scan_id}/review")
def review_risk_assessment(
    scan_id: str,
    payload: RiskReviewUpdateRequest,
    user: dict = Depends(auth.require_permission("risk:review")),
):
    _load_authorized_dossier(scan_id, user)
    if payload.review_status and payload.review_status.upper() not in RISK_REVIEW_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid review_status. Must be one of: {', '.join(sorted(RISK_REVIEW_STATUSES))}",
        )
    updated = db.update_risk_review(
        scan_id=scan_id,
        review_status=payload.review_status,
        reviewer=user["username"],
        reviewer_notes=payload.reviewer_notes,
        business_owner=payload.business_owner,
        treatment_decision=payload.treatment_decision,
        target_sla_date=payload.target_sla_date,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Risk assessment not found.")
    log_app_event(
        "INFO",
        "risk",
        "risk_reviewed",
        f"Risk assessment {scan_id} reviewed by {user['username']} -> status={updated['review']['review_status']}",
        user_id=user["user_id"],
        username=user["username"],
        details={"scan_id": scan_id, "review_status": updated["review"]["review_status"]},
    )
    return updated


@app.get("/risks/assessments/{scan_id}/export/html")
def export_risk_dossier_html(
    scan_id: str,
    download: bool = Query(default=False),
    user: dict = Depends(auth.require_permission("risk:read")),
):
    dossier = _load_authorized_dossier(scan_id, user)
    content = render_risk_dossier_html(dossier)
    headers = {"Content-Disposition": f'attachment; filename="{scan_id}_risk_dossier.html"'} if download else {}
    return HTMLResponse(content=content, headers=headers)


@app.get("/risks/assessments/{scan_id}/export/markdown")
def export_risk_dossier_markdown(
    scan_id: str,
    download: bool = Query(default=True),
    user: dict = Depends(auth.require_permission("risk:read")),
):
    dossier = _load_authorized_dossier(scan_id, user)
    content = render_risk_dossier_markdown(dossier)
    headers = {"Content-Disposition": f'attachment; filename="{scan_id}_risk_dossier.md"'} if download else {}
    return PlainTextResponse(content, media_type="text/markdown; charset=utf-8", headers=headers)


@app.get("/risks/assessments/{scan_id}/export/csv")
def export_risk_register_csv(
    scan_id: str,
    user: dict = Depends(auth.require_permission("risk:read")),
):
    dossier = _load_authorized_dossier(scan_id, user)
    content = render_risk_register_csv(dossier)
    return PlainTextResponse(
        content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{scan_id}_risk_register.csv"'},
    )


@app.get("/risks/assessments/{scan_id}/export/json")
def export_risk_dossier_json(
    scan_id: str,
    user: dict = Depends(auth.require_permission("risk:read")),
):
    dossier = _load_authorized_dossier(scan_id, user)
    return JSONResponse(
        content=dossier,
        headers={"Content-Disposition": f'attachment; filename="{scan_id}_risk_dossier.json"'},
    )


@app.get("/risks/assessments/{scan_id}/export/pdf")
def export_risk_dossier_pdf(
    scan_id: str,
    user: dict = Depends(auth.require_permission("risk:read")),
):
    dossier = _load_authorized_dossier(scan_id, user)
    pdf_bytes = generate_risk_pdf(dossier)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{scan_id}_risk_report.pdf"'},
    )


# -------------------- Zero-Day Internet Threat Intelligence & Scan Correlation --------------------

def _user_scan_context(user: dict) -> tuple[list[dict], list[dict], list[dict]]:
    vulns_data = db.list_vulnerabilities(limit=1000)
    vulns = [
        v for v in vulns_data.get("items", [])
        if auth.has_project_access(user, app_tag=v.get("app_tag"), project_id=v.get("project_id"))
    ]
    projects = [
        p for p in db.list_projects()
        if auth.has_project_access(user, app_tag=p.get("app_tag"), project_id=p.get("project_id"))
    ]
    reports = [
        r for r in db.list_report_summaries()
        if auth.has_project_access(user, app_tag=r.get("app_tag"), project_id=r.get("project_id"))
    ]
    return vulns, projects, reports


@app.get("/threat-intel")
def get_threat_intel_dashboard(
    search: str | None = Query(default=None),
    matched_only: bool = Query(default=False),
    kev_only: bool = Query(default=False),
    zero_day_only: bool = Query(default=False),
    severity: str = Query(default="ALL"),
    user: dict = Depends(auth.require_permission("threat_intel:read")),
):
    entries = db.list_threat_intel_entries(limit=400)
    vulns, projects, reports = _user_scan_context(user)
    corr = correlate_intel_with_scans(entries, vulns, projects=projects, reports=reports)
    meta = db.get_setting("threat_intel_meta", {}) or {}

    filtered = corr["entries"]
    if matched_only:
        filtered = [e for e in filtered if e.get("matched")]
    if kev_only:
        filtered = [e for e in filtered if e.get("is_kev")]
    if zero_day_only:
        filtered = [e for e in filtered if e.get("is_zero_day")]
    if severity and severity.upper() != "ALL":
        sev_u = severity.upper()
        filtered = [e for e in filtered if str(e.get("severity") or "").upper() == sev_u]
    if search and search.strip():
        q = search.strip().lower()
        filtered = [
            e for e in filtered
            if q in " ".join(
                str(x or "")
                for x in (
                    e.get("intel_id"),
                    e.get("cve_id"),
                    e.get("title"),
                    e.get("description"),
                    e.get("vendor"),
                    e.get("product"),
                    " ".join(e.get("affected_packages") or []),
                    " ".join(e.get("impacted_apps") or []),
                    " ".join(e.get("cwes") or []),
                )
            ).lower()
        ]

    return {
        "meta": meta,
        "stats": corr["stats"],
        "app_matches": corr["app_matches"],
        "entries": filtered[:250],
        "total_filtered": len(filtered),
    }


@app.post("/threat-intel/sync")
def sync_threat_intel(
    payload: ThreatIntelSyncRequest,
    user: dict = Depends(auth.require_permission("threat_intel:sync")),
):
    existing = db.list_threat_intel_entries(limit=400)
    vulns, projects, reports = _user_scan_context(user)
    result = sync_live_threat_intel(
        vulns=vulns,
        projects=projects,
        reports=reports,
        existing_entries=existing,
        days_back=payload.days_back,
        include_kev=payload.include_kev,
        include_nvd=payload.include_nvd,
        include_osv=payload.include_osv,
        keyword=payload.keyword,
    )
    stored_count = db.upsert_threat_intel_entries(result["merged_entries"])
    meta = {
        "last_synced_at": result["synced_at"],
        "synced_by": user["username"],
        "feed_status": result["feed_status"],
        "warnings": result["warnings"],
        "stored_count": stored_count,
    }
    db.set_setting("threat_intel_meta", meta, updated_by=user["username"])
    log_app_event(
        "INFO",
        "threat_intel",
        "threat_intel_synced",
        f"Synced live zero-day intel ({result['incoming_count']} advisories, {result['correlation']['stats']['matched_advisories']} scan matches)",
        user_id=user["user_id"],
        username=user["username"],
        details=meta,
    )
    return {
        "meta": meta,
        "stats": result["correlation"]["stats"],
        "app_matches": result["correlation"]["app_matches"],
        "entries": result["correlation"]["entries"][:250],
    }


@app.get("/threat-intel/query")
def query_threat_intel_live(
    q: str = Query(..., min_length=2, max_length=120),
    user: dict = Depends(auth.require_permission("threat_intel:read")),
):
    stored = db.list_threat_intel_entries(limit=400)
    vulns, projects, reports = _user_scan_context(user)
    res = live_query_internet_and_scans(
        query=q,
        vulns=vulns,
        projects=projects,
        reports=reports,
        stored_entries=stored,
    )
    if res["live_fetched_count"] > 0:
        db.upsert_threat_intel_entries(res["merged_entries"])
    return {
        "query": res["query"],
        "queried_at": res["queried_at"],
        "live_fetched_count": res["live_fetched_count"],
        "warnings": res["warnings"],
        "stats": res["correlation"]["stats"],
        "app_matches": res["correlation"]["app_matches"],
        "entries": res["correlation"]["entries"][:150],
        "direct_scan_hits": res["direct_scan_hits"][:60],
    }


@app.post("/threat-intel/correlate")
def recorrelate_threat_intel(user: dict = Depends(auth.require_permission("threat_intel:read"))):
    entries = db.list_threat_intel_entries(limit=400)
    vulns, projects, reports = _user_scan_context(user)
    corr = correlate_intel_with_scans(entries, vulns, projects=projects, reports=reports)
    return {
        "stats": corr["stats"],
        "app_matches": corr["app_matches"],
        "entries": corr["entries"][:250],
    }


@app.get("/threat-intel/export/application")
def export_application_threat_intel(
    format: str = Query(default="csv"),
    app_tag: str = Query(default="ALL"),
    user: dict = Depends(auth.require_permission("threat_intel:read")),
):
    entries = db.list_threat_intel_entries(limit=400)
    vulns, projects, reports = _user_scan_context(user)
    if app_tag and app_tag != "ALL":
        vulns = [v for v in vulns if v.get("app_tag") == app_tag]
        projects = [p for p in projects if p.get("app_tag") == app_tag]
        reports = [r for r in reports if r.get("app_tag") == app_tag]
    corr = correlate_intel_with_scans(entries, vulns, projects=projects, reports=reports)
    matched_entries = [e for e in corr["entries"] if e.get("matched")]

    fmt = format.strip().lower()
    suffix = f"_{app_tag}" if app_tag and app_tag != "ALL" else ""
    if fmt == "json":
        return JSONResponse(
            content={
                "exported_at": datetime.now(timezone.utc).isoformat(),
                "scope": app_tag,
                "stats": corr["stats"],
                "app_matches": corr["app_matches"],
                "matched_entries": matched_entries,
            },
            headers={"Content-Disposition": f'attachment; filename="application_threat_intel{suffix}.json"'},
        )
    if fmt == "pdf":
        pdf_bytes = generate_threat_intel_pdf(
            title=f"Application Zero-Day Threat Intel Report ({app_tag})",
            subtitle=f"Matched Internet Zero-Days, CISA KEVs & OSV Advisories affecting scanned applications ({len(corr['app_matches'])} matched advisories)",
            entries=matched_entries,
            app_matches=corr["app_matches"],
        )
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="application_threat_intel{suffix}.pdf"'},
        )
    csv_text = render_application_intel_csv(corr)
    return PlainTextResponse(
        csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="application_threat_intel{suffix}.csv"'},
    )


@app.get("/threat-intel/export/internet")
def export_all_internet_threats(
    format: str = Query(default="csv"),
    user: dict = Depends(auth.require_permission("threat_intel:read")),
):
    entries = db.list_threat_intel_entries(limit=500)
    vulns, projects, reports = _user_scan_context(user)
    corr = correlate_intel_with_scans(entries, vulns, projects=projects, reports=reports)

    fmt = format.strip().lower()
    if fmt == "json":
        return JSONResponse(
            content={
                "exported_at": datetime.now(timezone.utc).isoformat(),
                "stats": corr["stats"],
                "entries": corr["entries"],
            },
            headers={"Content-Disposition": 'attachment; filename="all_internet_threats.json"'},
        )
    if fmt == "pdf":
        pdf_bytes = generate_threat_intel_pdf(
            title="Global Internet Zero-Day & Emerging Threats Intelligence Feed",
            subtitle=f"All tracked CISA KEV, NVD Recent CVEs, OSV & EPSS advisories ({len(corr['entries'])} total advisories, {corr['stats']['matched_advisories']} matched to scans)",
            entries=corr["entries"],
            app_matches=corr["app_matches"],
        )
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="all_internet_threats.pdf"'},
        )
    csv_text = render_internet_threats_csv(corr)
    return PlainTextResponse(
        csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="all_internet_threats.csv"'},
    )


# -------------------- Legal, Privacy, Consent, Analytics & Migrations --------------------

@app.get("/legal/documents")
def list_legal_docs():
    return {
        "policy_version": legal.POLICY_VERSION,
        "documents": legal.list_legal_summaries(),
    }


@app.get("/legal/{doc_id}")
def get_legal_doc(doc_id: str):
    doc = legal.get_legal_document(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Legal document not found.")
    return doc


@app.get("/privacy/consent")
def get_my_consent(request: Request):
    tok = auth._extract_token_from_request(request)
    subject = "anonymous"
    if tok:
        p = auth.decode_access_token(tok)
        if p and p.get("sub"):
            subject = p["sub"]
    rec = db.get_latest_consent(subject)
    return rec or {
        "subject_id": subject,
        "policy_version": legal.POLICY_VERSION,
        "terms_accepted": False,
        "privacy_accepted": False,
        "necessary_cookies": True,
        "analytics_cookies": False,
    }


@app.post("/privacy/consent")
def save_privacy_consent(payload: ConsentUpdateRequest, request: Request):
    tok = auth._extract_token_from_request(request)
    subject = f"anon-{hash_ip(_client_ip(request))}"
    username = None
    if tok:
        p = auth.decode_access_token(tok)
        if p and p.get("sub"):
            subject = p["sub"]
            username = p.get("username")
    saved = db.record_user_consent(
        consent_id=f"cns-{uuid.uuid4().hex[:10]}",
        subject_id=subject,
        policy_version=payload.policy_version,
        terms_accepted=payload.terms_accepted,
        privacy_accepted=payload.privacy_accepted,
        necessary_cookies=True,
        analytics_cookies=payload.analytics_cookies,
        ip_hash=hash_ip(_client_ip(request)),
    )
    log_app_event(
        "INFO",
        "privacy",
        "consent_updated",
        f"Privacy/Cookie consent saved (analytics={payload.analytics_cookies})",
        username=username,
        ip_address=_client_ip(request),
    )
    return saved


@app.post("/analytics/event")
def track_analytics_event(payload: AnalyticsEventRequest, request: Request):
    """Privacy-respecting internal telemetry; stores only anonymized view/feature counts when user consented."""
    tok = auth._extract_token_from_request(request)
    subject = f"anon-{hash_ip(_client_ip(request))}"
    role = None
    if tok:
        p = auth.decode_access_token(tok)
        if p and p.get("sub"):
            subject = p["sub"]
            role = p.get("role")
    consent = db.get_latest_consent(subject)
    if not consent or not consent.get("analytics_cookies"):
        return {"recorded": False, "reason": "analytics_opt_in_not_enabled"}
    db.record_analytics_event(
        event_name=payload.event_name,
        view_name=payload.view_name,
        role=role,
        metadata=payload.metadata,
    )
    return {"recorded": True}


@app.get("/analytics/summary")
def analytics_summary(user: dict = Depends(auth.require_roles(["admin", "security_engineer"]))):
    return db.get_analytics_summary()


@app.get("/settings/migrations")
def database_migrations_status(user: dict = Depends(auth.require_permission("llm:read"))):
    return {
        "database": "postgresql" if db.using_postgres() else "encrypted-sqlite-wal",
        "migrations": db.get_migration_status(),
    }
