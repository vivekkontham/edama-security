"""Operator-assisted MFA enrollment. Run interactively with the app's data directory."""
import getpass
import hashlib
import secrets
import sys
import time

import pyotp

from app import db
from app.crypto import decrypt_str, encrypt_str


def revision(uid):
    with db.get_conn() as conn:
        row = conn.execute("SELECT revision FROM factors WHERE uid=?", (uid,)).fetchone()
    return row[0] if row else ""


def consume(uid, code):
    """Return the revision authorized by this login. None means rejection."""
    with db.get_conn() as conn:
        row = conn.execute("SELECT * FROM factors WHERE uid=?", (uid,)).fetchone()
        if not row:
            return ""
        if code and len(code)==24:
            used = conn.execute("DELETE FROM account_recovery WHERE uid=? AND digest=?",
                                (uid,hashlib.sha256(code.encode()).hexdigest())).rowcount
            if used:
                conn.execute("INSERT INTO account_audit(subject,action) VALUES(?,?)",(uid,"recovery_used"))
                return row["revision"]
            return None
        now = int(time.time())
        step = now // 30
        if not code or not pyotp.TOTP(decrypt_str(row["seed"])).verify(code, for_time=now):
            return None
        changed = conn.execute(
            "UPDATE factors SET counter=? WHERE uid=? AND revision=? AND counter<?",
            (step, uid, row["revision"], step),
        ).rowcount
        return row["revision"] if changed else None


def enroll(uid, seed, proof):
    now = int(time.time())
    if not pyotp.TOTP(seed).verify(proof, for_time=now):
        raise ValueError("Invalid confirmation. No changes saved.")
    with db.get_conn() as conn:
        conn.execute("INSERT INTO factors(uid,seed,revision,counter) VALUES(?,?,?,?)",
                     (uid, encrypt_str(seed), secrets.token_hex(16), now // 30))


if __name__ == "__main__":
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise SystemExit("Enrollment needs a private interactive terminal.")
    user = db.get_user_by_username(input("Username: ").strip())
    if not user or not user["is_active"] or revision(user["user_id"]):
        raise SystemExit("Requires an active user without an enrolled factor.")
    from app.auth import verify_password
    if not verify_password(getpass.getpass("Account password: "), user["password_hash"]):
        raise SystemExit("Invalid credentials.")
    seed = pyotp.random_base32()
    print("Add this private setup key to your authenticator. Keep a secure recovery copy.")
    print(seed)
    enroll(user["user_id"], seed, getpass.getpass("Confirm six-digit code: ").strip())
    print("Enrolled. Wait for the next code to sign in. Clear your terminal history.")
