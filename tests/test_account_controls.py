import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pyotp
from fastapi import HTTPException
from app import db, factors, auth
from app.models import LoginRequest
from database_copy import copy


class Controls(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.path = self.home / "test.db"
        env = patch.dict(os.environ, DATA_DIR=tmp.name, DATABASE_PATH=str(self.path),
                         AUTH_SECRET_KEY="unit-test-"*6, DB_ENCRYPTION_KEY="test-only"*6)
        env.start()
        self.addCleanup(env.stop)
        with db.get_conn() as conn:
            conn.execute("""INSERT INTO users(user_id,username,email,full_name,role,password_hash,created_at)
                            VALUES ('u','demo','d@example.org','Demo','viewer','fake','now')""")
        self.user = db.get_user_by_id("u")

    def test_factor(self):
        seed = pyotp.random_base32()
        otp = pyotp.TOTP(seed)
        token = auth.create_access_token(self.user)
        request = SimpleNamespace(headers={"Authorization":"Bearer "+token})
        self.assertEqual(auth.get_current_user(request)["user_id"],"u")
        with patch("app.factors.time.time",return_value=1800000000):
            factors.enroll("u",seed,otp.at(1800000000))
            self.assertIsNone(factors.consume("u",otp.at(1800000000)))
        with self.assertRaises(HTTPException):
            auth.get_current_user(request)
        with patch("app.factors.time.time",return_value=1800000030):
            self.assertIsNone(factors.consume("u",""))
            revision = factors.consume("u",otp.at(1800000030))
            self.assertTrue(revision)
            self.assertIsNone(factors.consume("u",otp.at(1800000030)))
        request.headers["Authorization"]="Bearer "+auth.create_access_token(self.user,factor_revision=revision)
        self.assertEqual(auth.get_current_user(request)["user_id"],"u")
        with db.get_conn() as conn:
            self.assertNotEqual(conn.execute("select seed from factors").fetchone()[0],seed)

    def test_recovery(self):
        snapshot = copy(self.path,self.home/"snapshot.db")
        restored = copy(snapshot,self.home/"restored.db")
        with self.assertRaises(FileExistsError):
            copy(snapshot,self.path)
        conn = sqlite3.connect(restored)
        self.addCleanup(conn.close)
        self.assertEqual(conn.execute("select username from users").fetchone()[0],"demo")
        self.assertEqual(conn.execute("select action from account_audit").fetchone()[0],"created")
        for sql in ["DELETE FROM account_audit","UPDATE account_audit SET action='other'"]:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(sql)

    def test_code_format(self):
        self.assertEqual(LoginRequest(username="demo",password="valid1111").otp,"")
        with self.assertRaises(ValueError):
            LoginRequest(username="demo",password="valid1111",otp="123")


    def test_private_digest(self):
        from account_maintenance import run
        with patch.dict(os.environ, EDAMA_ADMIN_EMAIL="admin@example.org",
                        EDAMA_MAIL_FROM="mailer@example.org",EDAMA_SMTP_USER="",
                        EDAMA_SMTP_HOST="smtp.example.org"), patch("account_maintenance.smtplib.SMTP_SSL") as transport:
            run(self.path,self.home/"snapshots")
            run(self.path,self.home/"snapshots")
            sender = transport.return_value.__enter__.return_value.send_message
            sender.assert_called_once()
            body = sender.call_args.args[0].get_content()
            self.assertIn("Accounts created: 1",body)
            self.assertNotIn("demo",body)
            self.assertNotIn("d@example.org",body)
