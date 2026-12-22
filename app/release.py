"""Digest-bound risk acceptance and administrator-controlled Cosign releases."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from threading import Lock

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, SecretStr, Field, ConfigDict

from app import auth, db
from app.crypto import decrypt_json
from app.security_middleware import LoginBruteForceGuard

router = APIRouter(prefix="/releases")
admin = auth.require_roles(["admin"])
reader = auth.require_permission("risk:read")
_guard = LoginBruteForceGuard(max_attempts=5, lockout_seconds=300)
_key_lock = Lock()
COSIGN = "/usr/local/bin/cosign"
IMAGE = re.compile(
    r"(?P<repo>[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?/[a-z0-9]+(?:[._/-]+[a-z0-9]+)*)"
    r"@sha256:[a-f0-9]{64}"
)


def secure_channel(request: Request):
    if request.url.scheme != "https" and request.url.hostname not in {"localhost","127.0.0.1","::1"}:
        raise HTTPException(403,"Use HTTPS or localhost for signing operations.")


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: SecretStr = Field(min_length=1, max_length=128)
    passphrase: SecretStr = Field(min_length=16, max_length=256)


class Sign(Credentials):
    approval: str = Field(pattern=r"^[a-f0-9]{64}$")


def key_dir():
    return Path(os.getenv("EDAMA_SIGNING_DIR", "/var/lib/edama-signing")) / db.workspace()


def check_admin(user, credentials):
    uid = user["user_id"]
    if _guard.is_locked(uid, "signing")[0]:
        raise HTTPException(429, "Wait before trying again.")
    secret = credentials.passphrase.get_secret_value()
    if (not auth.verify_password(credentials.password.get_secret_value(), user["password_hash"])
            or secret != secret.strip() or not secret.isprintable()
            or secret == credentials.password.get_secret_value()):
        _guard.record_failure(uid, "signing")
        raise HTTPException(403, "Check the admin password and use a separate signing passphrase.")
    return secret


def run(args, directory, secret=None):
    # Never pass API credentials, the parent environment or client-supplied flags.
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp",
           "DOCKER_CONFIG": "/run/edama-registry", "COSIGN_YES": "true"}
    if secret is not None:
        env["COSIGN_PASSWORD"] = secret
    try:
        proc = subprocess.run([COSIGN, *args], cwd=directory, env=env, timeout=55,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise HTTPException(503, "Cosign unavailable or timed out. Check registry state before retrying.") from None
    if proc.returncode:
        raise HTTPException(502, "Cosign could not complete the operation. Check key, repository and registry permissions.")


def public():
    file = key_dir() / "cosign.pub"
    if not file.is_file():
        raise HTTPException(404, "No signing key yet.")
    return file.read_text("ascii")


@router.get("/key")
def key(user: dict = Depends(reader)):
    if not (key_dir() / "cosign.pub").is_file():
        return {"configured": False}
    return {"configured": True, "fingerprint": hashlib.sha256(public().encode()).hexdigest()}


@router.post("/key", status_code=201, dependencies=[Depends(secure_channel)])
def generate(body: Credentials, user: dict = Depends(admin)):
    secret = check_admin(user, body)
    path = key_dir()
    with _key_lock:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.exists():
            raise HTTPException(409, "A signing key already exists. It was not replaced.")
        with tempfile.TemporaryDirectory(dir=path.parent) as temp:
            pair = Path(temp) / "pair"
            pair.mkdir(mode=0o700)
            run(["generate-key-pair"], pair, secret)
            private = pair / "cosign.key"
            if b"ENCRYPTED" not in private.read_bytes() or not (pair / "cosign.pub").is_file():
                raise HTTPException(500, "Encrypted key generation failed.")
            private.chmod(0o600)
            try:
                pair.rename(path)
            except FileExistsError:
                raise HTTPException(409, "Key already created.") from None
    _guard.record_success(user["user_id"], "signing")
    with db.get_conn() as conn:
        conn.execute("INSERT INTO account_audit(subject,action) VALUES(?,?)",
                     (user["user_id"], "signing_key_created"))
    return key(user)


@router.get("/key/public")
def download(user: dict = Depends(reader)):
    return Response(public(), media_type="application/x-pem-file",
                    headers={"Content-Disposition":'attachment; filename="edama.pub"'})


@router.get("/key/policy")
def policy(user: dict = Depends(reader)):
    pem = public()
    spec = {"apiVersion":"policy.sigstore.dev/v1beta1","kind":"ClusterImagePolicy",
            "metadata":{"name":"edama-"+db.workspace()+"-signed-images"},
            "spec":{"images":[{"glob":"**"}],
                    "authorities":[{"key":{"hashAlgorithm":"sha256","data":pem}}]}}
    return Response(json.dumps(spec,indent=2),media_type="application/json",
                    headers={"Content-Disposition":'attachment; filename="edama-policy.json"'})


def eligible_image(dossier, report):
    if not dossier or not report or not report.get("scan_id"):
        return None
    if any(dossier.get(k)!=report.get(k) for k in ("scan_id","app_tag","project_id")):
        return None
    def ref(record):
        return ((record.get("targets") or {}).get("docker") or {}).get("image")
    image = ref(report)
    if not isinstance(image,str) or image!=ref(dossier) or len(image)>512 or not IMAGE.fullmatch(image):
        return None
    details = [r for r in report.get("scanner_details",[]) if r.get("domain")=="CONTAINER"]
    if (len(details)!=1 or details[0].get("status") not in {"SUCCEEDED","SUCCEEDED_WITH_FINDINGS"}
            or details[0].get("exit_code")!=0 or details[0].get("errors")):
        return None
    return image


def fingerprint(dossier, report):
    review = {k:v for k,v in dossier["review"].items() if k!="image_approval"}
    data = [db.workspace(), {**dossier,"review":review}, report]
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def bind_review(dossier, explicit_status):
    review = dossier["review"]
    review.pop("image_approval",None)
    if explicit_status and explicit_status.upper()=="ACCEPTED" and review.get("reviewer"):
        report = db.get_report(dossier["scan_id"])
        if eligible_image(dossier,report):
            review["image_approval"]=fingerprint(dossier,report)


def snapshot(conn, scan_id, user, lock=False):
    suffix = " FOR UPDATE" if lock and db.using_postgres() else ""
    record = conn.execute("SELECT status,encrypted_report FROM scans WHERE scan_id=?"+suffix,
                          (scan_id,)).fetchone()
    row = conn.execute("SELECT review_status,encrypted_dossier FROM risk_assessments WHERE assessment_id=? AND scan_id=?"+suffix,
                       (scan_id,scan_id)).fetchone()
    if not record or not row or not record["encrypted_report"]:
        raise HTTPException(404,"No stored assessment.")
    dossier = decrypt_json(row["encrypted_dossier"])
    if not auth.has_project_access(user,app_tag=dossier.get("app_tag"),project_id=dossier.get("project_id")):
        raise HTTPException(403,"Project access required.")
    report = decrypt_json(record["encrypted_report"])
    image = eligible_image(dossier,report)
    review = dossier.get("review") or {}
    stamp = review.get("image_approval")
    accepted = row["review_status"]==review.get("review_status")=="ACCEPTED"
    reason = None
    if (not image or report.get("scan_id")!=scan_id or record["status"]!="COMPLETED"):
        reason = "Requires a successful container report for an exact repository@sha256 digest."
    elif not accepted or not stamp or stamp!=fingerprint(dossier,report):
        reason = "Review this exact report and save ACCEPTED to authorize signing."
    elif IMAGE.fullmatch(image)["repo"] not in {v.strip() for v in os.getenv("EDAMA_SIGNING_REPOSITORIES","").split(",")}:
        reason = "This repository is not enabled for signing."
    elif not key(user)["configured"]:
        reason = "An administrator must generate the signing key."
    result = {"image":image,"approval":stamp if not reason else None,"reason":reason,"receipt":None}
    if result["approval"]:
        receipt = conn.execute("SELECT signed_at,signer,key_id FROM image_receipts WHERE approval=?",
                               (stamp,)).fetchone()
        if receipt:
            result["receipt"]=dict(receipt)
    return result


@router.get("/{scan_id}/status")
def status(scan_id:str,user:dict=Depends(reader)):
    with db.get_conn() as conn:
        return snapshot(conn,scan_id,user)


@router.post("/{scan_id}/sign",dependencies=[Depends(secure_channel)])
def sign(scan_id: str, body: Sign, user: dict = Depends(admin)):
    secret = check_admin(user,body)
    # Lock acceptance through publication so a concurrent review cannot swap the image.
    with db.transaction() as conn:
        current = snapshot(conn,scan_id,user,lock=True)
        if not current["approval"] or current["approval"]!=body.approval:
            raise HTTPException(409,current["reason"] or "Approval changed. Refresh the assessment.")
        if current["receipt"]:
            return current
        path = key_dir()
        image = current["image"]
        annotation = "edama.approval="+body.approval
        try:
            run(["sign","--yes","--key","cosign.key","--use-signing-config=false",
                 "--new-bundle-format=false","--tlog-upload=false","-a",annotation,image],path,secret)
        except HTTPException:
            _guard.record_failure(user["user_id"],"signing")
            raise
        try:
            run(["verify","--key","cosign.pub","--insecure-ignore-tlog=true",
                 "--new-bundle-format=false","-a",annotation,image],path)
        except HTTPException:
            raise HTTPException(502,"Signature may have been published. Verification failed. Check the registry.") from None
        _guard.record_success(user["user_id"],"signing")
        receipt={"signed_at":datetime.now(timezone.utc).isoformat(),"signer":user["username"],
                 "key_id":key(user)["fingerprint"]}
        conn.execute("""INSERT INTO image_receipts(approval,scan_id,image,signed_at,signer,key_id)
                     VALUES(?,?,?,?,?,?)""",(body.approval,scan_id,image,*receipt.values()))
        conn.execute("INSERT INTO account_audit(subject,action) VALUES(?,?)",
                     (user["user_id"],"image_signed:"+body.approval))
        return {**current,"receipt":receipt}
