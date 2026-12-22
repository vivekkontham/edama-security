"""Account-only notifications and self-service second factors."""
import hashlib
import os
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
import pyotp

from app import auth, db, factors
from app.crypto import encrypt_str, decrypt_str
from app.community_delivery import enabled
from app.directory import identity, providers
from app.security_middleware import LoginBruteForceGuard

router = APIRouter()
guard = LoginBruteForceGuard(max_attempts=5,lockout_seconds=300)


class PasswordProof(BaseModel):
    password: str = Field(min_length=1,max_length=256)


class Confirm(PasswordProof):
    code: str = Field(pattern=r"^[0-9]{6}$")


def require_password(user,proof):
    uid = user["user_id"]
    if identity(uid):
        raise HTTPException(403,"Manage authentication with your identity provider.")
    if guard.is_locked(uid,"enrollment")[0]:
        raise HTTPException(429,"Try again later.")
    if not auth.verify_password(proof.password,user["password_hash"]):
        guard.record_failure(uid,"enrollment")
        raise HTTPException(403,"Check your password.")
    if factors.revision(uid):
        raise HTTPException(409,"Authenticator already enabled.")


@router.post("/auth/me/enrollment")
def begin(proof:PasswordProof,user:dict=Depends(auth.get_current_user)):
    require_password(user,proof)
    seed = pyotp.random_base32()
    with db.get_conn() as conn:
        conn.execute("""INSERT INTO pending_factors(uid,seed,expires) VALUES(?,?,?)
            ON CONFLICT(uid) DO UPDATE SET seed=excluded.seed,expires=excluded.expires""",
            (user["user_id"],encrypt_str(seed),int(time.time())+300))
    return {"key":seed}


@router.post("/auth/me/enrollment/confirm")
def confirm(proof:Confirm,user:dict=Depends(auth.get_current_user)):
    require_password(user,proof)
    uid = user["user_id"]
    codes = [secrets.token_hex(12) for _ in range(8)]
    with db.transaction() as conn:
        row = conn.execute("SELECT seed FROM pending_factors WHERE uid=? AND expires>?",
                           (uid,int(time.time()))).fetchone()
        if not row or not pyotp.TOTP(decrypt_str(row[0])).verify(proof.code):
            guard.record_failure(uid,"enrollment")
            raise HTTPException(400,"Invalid code or setup expired.")
        if conn.execute("DELETE FROM pending_factors WHERE uid=? AND seed=?",(uid,row[0])).rowcount!=1:
            raise HTTPException(409,"Start again.")
        conn.execute("INSERT INTO factors(uid,seed,revision,counter) VALUES(?,?,?,?)",
                     (uid,row[0],secrets.token_hex(16),int(time.time())//30))
        for code in codes:
            conn.execute("INSERT INTO account_recovery(uid,digest) VALUES(?,?)",
                         (uid,hashlib.sha256(code.encode()).hexdigest()))
    guard.record_success(uid,"enrollment")
    return {"codes":codes}


@router.get("/auth/me/inbox")
def inbox(user:dict=Depends(auth.get_current_user)):
    uid = user["user_id"]
    with db.get_conn() as conn:
        marker = conn.execute("SELECT cursor_id FROM inbox_read WHERE uid=?",(uid,)).fetchone()
        events = conn.execute("SELECT id,recorded,action FROM account_audit WHERE subject=? ORDER BY id DESC LIMIT 50",(uid,)).fetchall()
    return {"directory":bool(identity(uid)),"enrolled":bool(factors.revision(uid)),
            "events":[dict(row) for row in events],"read":marker[0] if marker else 0}


@router.post("/auth/me/inbox/{last}")
def mark(last:int,user:dict=Depends(auth.get_current_user)):
    uid=user["user_id"]
    with db.transaction() as conn:
        if not conn.execute("SELECT 1 FROM account_audit WHERE subject=? AND id=?",(uid,last)).fetchone():
            raise HTTPException(404)
        conn.execute("""INSERT INTO inbox_read(uid,cursor_id) VALUES(?,?) ON CONFLICT(uid)
                     DO UPDATE SET cursor_id=excluded.cursor_id WHERE inbox_read.cursor_id<excluded.cursor_id""",(uid,last))
    return Response(status_code=204)


@router.get("/settings/community")
def status(user:dict=Depends(auth.require_roles(["admin"]))):
    return {"database":"PostgreSQL" if db.using_postgres() else "SQLite",
            "providers":[cfg.get("label",key) for key,cfg in providers().items()],
            "scim":bool(os.getenv("EDAMA_SCIM_PROVIDER") in providers() and len(os.getenv("EDAMA_SCIM_TOKEN",""))>=32),
            "workspace":db.workspace(), "connectors":enabled()}
