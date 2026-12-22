import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Iterable

from fastapi import Depends, HTTPException, Request, status

from app import db, factors

_SECRET_LOCK = Lock()
_CACHED_SECRET: bytes | None = None
_CACHED_SECRET_ENV: str | None = None

VALID_ROLES = ("admin", "security_engineer", "developer", "viewer")

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {"*"},
    "security_engineer": {
        "projects:read",
        "projects:write",
        "projects:delete",
        "scans:run",
        "reports:read",
        "reports:analyze",
        "reports:delete",
        "vulnerabilities:read",
        "vulnerabilities:triage",
        "risk:read",
        "risk:review",
        "threat_intel:read",
        "threat_intel:sync",
        "schedules:read",
        "schedules:write",
        "logs:read",
        "llm:read",
        "llm:test",
    },
    "developer": {
        "projects:read",
        "scans:run",
        "reports:read",
        "vulnerabilities:read",
        "vulnerabilities:triage",
        "risk:read",
        "threat_intel:read",
        "threat_intel:sync",
        "schedules:read",
        "logs:read",
        "llm:read",
    },
    "viewer": {
        "projects:read",
        "reports:read",
        "vulnerabilities:read",
        "risk:read",
        "threat_intel:read",
        "schedules:read",
        "logs:read",
        "llm:read",
    },
}

ROLE_DESCRIPTIONS: dict[str, str] = {
    "admin": "Full platform governance, RBAC user & invite management, encryption & LLM settings, all projects and scans.",
    "security_engineer": "Create/manage projects, launch scans, run AI analysis, triage vulnerabilities, manage schedules, view logs.",
    "developer": "View assigned projects & reports, launch scans, triage findings, and inspect scan logs.",
    "viewer": "Read-only access to security dashboards, projects, reports, security graphs, and findings.",
}

COOKIE_NAME = "sentinelmesh_token"
TOKEN_TTL_SECONDS = int(os.getenv("AUTH_TOKEN_TTL_SECONDS", "43200"))  # 12 hours


def _get_auth_secret() -> bytes:
    global _CACHED_SECRET, _CACHED_SECRET_ENV
    env_sec = os.getenv("AUTH_SECRET_KEY", "").strip()
    with _SECRET_LOCK:
        if _CACHED_SECRET is not None and _CACHED_SECRET_ENV == env_sec:
            return _CACHED_SECRET
        if env_sec:
            secret = env_sec.encode("utf-8")
        else:
            db_dir = os.path.dirname(os.path.abspath(db.get_db_path()))
            os.makedirs(db_dir, exist_ok=True)
            sec_path = os.path.join(db_dir, ".auth_secret.key")
            if os.path.exists(sec_path):
                with open(sec_path, "r", encoding="utf-8") as f:
                    secret = f.read().strip().encode("utf-8")
            else:
                gen = secrets.token_urlsafe(48)
                fd = os.open(sec_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                try:
                    os.write(fd, gen.encode("utf-8"))
                finally:
                    os.close(fd)
                secret = gen.encode("utf-8")
        _CACHED_SECRET = secret
        _CACHED_SECRET_ENV = env_sec
        return secret


def reset_auth_secret_cache() -> None:
    global _CACHED_SECRET, _CACHED_SECRET_ENV
    with _SECRET_LOCK:
        _CACHED_SECRET = None
        _CACHED_SECRET_ENV = None


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    iterations = 310000
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return (
        f"pbkdf2_sha256${iterations}$"
        f"{base64.urlsafe_b64encode(salt).decode('ascii')}$"
        f"{base64.urlsafe_b64encode(dk).decode('ascii')}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, iter_str, salt_b64, dk_b64 = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(dk_b64.encode("ascii"))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("ascii"))


def session_version(uid):
    with db.get_conn() as conn:
        row = conn.execute("SELECT stamp FROM session_versions WHERE uid=?", (uid,)).fetchone()
    return row[0] if row else ""


def create_access_token(user: dict, ttl_seconds: int = TOKEN_TTL_SECONDS, *, factor_revision: str = "") -> str:
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": user["user_id"],
        "username": user["username"],
        "role": user["role"],
        "iat": now,
        "factor": factor_revision,
        "stamp": session_version(user["user_id"]),
        "workspace": db.workspace(),
        "exp": now + ttl_seconds,
    }
    signing_input = (
        f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url_encode(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    )
    sig = hmac.new(_get_auth_secret(), signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> dict | None:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        signing_input = f"{parts[0]}.{parts[1]}"
        expected_sig = hmac.new(_get_auth_secret(), signing_input.encode("ascii"), hashlib.sha256).digest()
        actual_sig = _b64url_decode(parts[2])
        if not hmac.compare_digest(expected_sig, actual_sig):
            return None
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        if payload.get("factor", "") != factors.revision(payload["sub"]):
            return None
        if payload.get("workspace","local") != db.workspace():
            return None
        if payload.get("stamp","") != session_version(payload["sub"]):
            return None
        return payload
    except Exception:
        return None


def public_user_view(user: dict) -> dict:
    perms = sorted(ROLE_PERMISSIONS.get(user["role"], set()))
    return {
        "user_id": user["user_id"],
        "username": user["username"],
        "email": user["email"],
        "full_name": user["full_name"],
        "role": user["role"],
        "permissions": perms,
        "is_active": user["is_active"],
        "assigned_projects": user.get("assigned_projects") or [],
        "onboarding_completed": user.get("onboarding_completed", False),
        "created_at": user["created_at"],
        "last_login_at": user.get("last_login_at"),
    }


def has_permission(user: dict, permission: str) -> bool:
    role = user.get("role", "viewer")
    perms = ROLE_PERMISSIONS.get(role, set())
    return "*" in perms or permission in perms


def has_project_access(user: dict, app_tag: str | None = None, project_id: str | None = None) -> bool:
    if user.get("role") == "admin":
        return True
    assigned = user.get("assigned_projects") or []
    if not assigned:
        return user.get("password_hash") != "!directory-only"
    return bool((app_tag and app_tag in assigned) or (project_id and project_id in assigned))


def _extract_token_from_request(request: Request) -> str | None:
    auth_hdr = request.headers.get("Authorization", "")
    if auth_hdr.lower().startswith("bearer "):
        return auth_hdr[7:].strip()
    cookie_tok = request.cookies.get(COOKIE_NAME)
    if cookie_tok:
        return cookie_tok.strip()
    return None


def get_current_user(request: Request) -> dict:
    token = _extract_token_from_request(request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please sign in.",
        )
    payload = decode_access_token(token)
    if not payload or not payload.get("sub"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token.",
        )
    user = db.get_user_by_id(payload["sub"])
    if not user or not user.get("is_active"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is disabled or no longer exists.",
        )
    if user["password_hash"] == "!directory-only" and (
        user["role"] != "viewer" or not user["assigned_projects"]
        or "unassigned-"+user["user_id"] in user["assigned_projects"]
    ):
        raise HTTPException(status_code=403, detail="Waiting for a project assignment.")
    return user


def require_permission(permission: str):
    def _dep(user: dict = Depends(get_current_user)) -> dict:
        if not has_permission(user, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: role '{user['role']}' lacks '{permission}'.",
            )
        return user

    return _dep


def require_roles(roles: Iterable[str]):
    allowed = set(roles)

    def _dep(user: dict = Depends(get_current_user)) -> dict:
        if user.get("role") not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access restricted to roles: {', '.join(sorted(allowed))}.",
            )
        return user

    return _dep


def hash_invite_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_user_record(
    username: str,
    email: str,
    full_name: str,
    password: str,
    role: str = "viewer",
    assigned_projects: list[str] | None = None,
    onboarding_completed: bool = False,
) -> dict:
    if role not in VALID_ROLES:
        raise ValueError(f"Invalid role '{role}'. Must be one of {', '.join(VALID_ROLES)}.")
    if db.get_user_by_username(username):
        raise ValueError(f"Username '{username}' is already taken.")
    if db.get_user_by_email(email):
        raise ValueError(f"Email '{email}' is already registered.")

    now_iso = datetime.now(timezone.utc).isoformat()
    user = {
        "user_id": f"usr-{uuid.uuid4().hex[:10]}",
        "username": username.strip(),
        "email": email.strip().lower(),
        "full_name": full_name.strip(),
        "role": role,
        "password_hash": hash_password(password),
        "is_active": True,
        "assigned_projects": assigned_projects or [],
        "onboarding_completed": onboarding_completed,
        "created_at": now_iso,
        "last_login_at": None,
    }
    return db.create_user(user)


def create_invite_record(
    email: str,
    role: str,
    created_by: str,
    assigned_projects: list[str] | None = None,
    expires_hours: int = 72,
) -> tuple[dict, str]:
    if role not in VALID_ROLES:
        raise ValueError(f"Invalid role '{role}'.")
    raw_token = f"sm_inv_{secrets.token_urlsafe(24)}"
    now = datetime.now(timezone.utc)
    invite = {
        "invite_id": f"inv-{uuid.uuid4().hex[:8]}",
        "token_hash": hash_invite_token(raw_token),
        "email": email.strip().lower(),
        "role": role,
        "assigned_projects": assigned_projects or [],
        "created_by": created_by,
        "expires_at": (now + timedelta(hours=expires_hours)).isoformat(),
        "used_at": None,
        "created_at": now.isoformat(),
    }
    db.create_invite(invite)
    return invite, raw_token
