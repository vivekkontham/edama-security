"""Local SQLite snapshot schedule with optional administrator account notices."""
import argparse
from contextlib import closing
from email.message import EmailMessage
import logging
import os
from pathlib import Path
import smtplib
import sqlite3
import ssl
import time

from database_copy import copy
from datetime import datetime, timezone


def digest(snapshot, after):
    with closing(sqlite3.connect(snapshot.as_uri()+"?mode=ro", uri=True)) as conn:
        rows = conn.execute(
            "SELECT action, count(*), max(id) FROM account_audit WHERE id>? GROUP BY action",
            (after,)).fetchall()
    counts = {name: n for name, n, _ in rows}
    message = EmailMessage()
    message["Subject"] = "Edama account activity"
    message.set_content("\n".join(
        f"{label}: {counts.get(action, 0)}" for action, label in (
            ("created", "Accounts created"), ("account_changed", "Accounts changed"),
            ("deleted", "Accounts deleted"), ("mfa_enrolled", "Authenticator enrollments"),
            ("signed_in", "Sign-ins"))))
    return message, max((n for _, _, n in rows), default=after)


def notify(snapshot, destination):
    cursor = snapshot.parent / "mail.cursor"
    after = int(cursor.read_text()) if cursor.exists() else 0
    message, last = digest(snapshot, after)
    if last <= after:
        return
    message["From"] = os.environ["EDAMA_MAIL_FROM"]
    message["To"] = destination
    with smtplib.SMTP_SSL(os.environ["EDAMA_SMTP_HOST"], int(os.getenv("EDAMA_SMTP_PORT", "465")),
                          timeout=20, context=ssl.create_default_context()) as smtp:
        if os.getenv("EDAMA_SMTP_USER"):
            smtp.login(os.environ["EDAMA_SMTP_USER"], os.environ["EDAMA_SMTP_PASSWORD"])
        smtp.send_message(message)
    temp = cursor.with_suffix(".next")
    temp.write_text(str(last))
    temp.replace(cursor)


def run(source, folder):
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    snapshot = copy(source, folder / f"scheduled-{stamp}.db")
    if os.getenv("EDAMA_ADMIN_EMAIL"):
        notify(snapshot, os.environ["EDAMA_ADMIN_EMAIL"])
    return snapshot


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--hours", type=int, default=0, help="0 for a single run")
    args = parser.parse_args()
    if args.hours < 0:
        parser.error("Hours must be nonnegative")
    while True:
        try:
            print(run(args.source, args.folder), flush=True)
        except Exception:
            if not args.hours:
                raise
            logging.exception("Account maintenance failed")
        if not args.hours:
            break
        time.sleep(args.hours * 3600)
