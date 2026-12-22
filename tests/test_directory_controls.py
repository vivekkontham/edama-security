"""Only disposable databases. Set EDAMA_TEST_PG for an isolated test database."""
from pathlib import Path
import json
import os
import tempfile
import unittest
from unittest.mock import patch

import pyotp
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import auth, db, accounts, directory, factors


class Directory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        issuer = {"test":{"issuer":"https://id.example.org","client_id":"client","client_secret":"fixture"}}
        self.token = "test"*12
        self.headers = {"Authorization":"Bearer "+self.token}
        env=patch.dict(os.environ,EDAMA_POSTGRES_DSN=os.getenv("EDAMA_TEST_PG",""),
            DATABASE_PATH=str(Path(tmp.name)/"test.db"),DATA_DIR=tmp.name,
            AUTH_SECRET_KEY="local-fixture"*5,DB_ENCRYPTION_KEY="local-fixture"*5,
            EDAMA_SCIM_TOKEN=self.token,EDAMA_SCIM_PROVIDER="test",
            EDAMA_OIDC_PROVIDERS=json.dumps(issuer),EDAMA_ORIGIN="https://app.example.org",
            EDAMA_OIDC_SESSION_SECRET="test-session"*4)
        env.start()
        self.addCleanup(env.stop)
        db.reset_db_cache()
        self.addCleanup(db.reset_db_cache)
        app=FastAPI()
        directory.install(app,lambda r,t:None)
        app.include_router(accounts.router)
        self.client=TestClient(app,base_url="https://app.example.org")
        self.admin=auth.create_user_record("admin","admin@example.org","Admin","example-pass-9","admin")
        self.admin_headers={"Authorization":"Bearer "+auth.create_access_token(self.admin)}
        self.url="/scim/v2/Users"

    def test_lifecycle(self):
        self.assertEqual(self.client.get(self.url).status_code,401)
        data={"externalId":"sub123","userName":"new","emails":[{"value":"admin@example.org"}]}
        self.assertEqual(self.client.post(self.url,json=data,headers=self.headers).status_code,409)
        data["emails"][0]["value"]="new@example.org"
        created=self.client.post(self.url,json=data,headers=self.headers)
        self.assertEqual(created.status_code,201,created.text)
        uid=created.json()["id"]
        self.assertEqual(self.client.get(self.url,params={"filter":'userName eq "new"'},headers=self.headers).json()["totalResults"],1)
        self.assertEqual(self.client.delete(self.url+"/"+self.admin["user_id"],headers=self.headers).status_code,404)
        user=db.get_user_by_id(uid)
        self.assertFalse(auth.has_project_access(user,"private"))
        t=auth.create_access_token(user)
        self.assertTrue(auth.decode_access_token(t))
        self.assertEqual(self.client.delete(self.url+"/"+uid,headers=self.headers).status_code,204)
        self.assertFalse(db.get_user_by_id(uid)["is_active"])
        body={"Operations":[{"op":"replace","path":"active","value":True}]}
        self.assertEqual(self.client.patch(self.url+"/"+uid,json=body,headers=self.headers).status_code,200)
        self.assertFalse(auth.decode_access_token(t))
        self.assertTrue(self.client.get("/settings/community",headers=self.admin_headers).json()["scim"])
        response=self.client.get("/auth/providers")
        self.assertEqual(response.json(),[{"id":"test","label":"test"}])

    def test_security(self):
        url="/auth/me/enrollment"
        h=self.admin_headers
        proof={"password":"example-pass-9"}
        self.assertEqual(self.client.post(url,json={"password":"bad"},headers=h).status_code,403)
        setup=self.client.post(url,json=proof,headers=h).json()
        proof["code"]=pyotp.TOTP(setup["key"]).now()
        complete=self.client.post(url+"/confirm",json=proof,headers=h)
        self.assertEqual(complete.status_code,200,complete.text)
        self.assertEqual(self.client.get("/auth/me/inbox",headers=h).status_code,401)
        code=complete.json()["codes"][0]
        uid=self.admin["user_id"]
        rev=factors.consume(uid,code)
        self.assertTrue(rev)
        self.assertIsNone(factors.consume(uid,code))
        h={"Authorization":"Bearer "+auth.create_access_token(self.admin,factor_revision=rev)}
        inbox=self.client.get("/auth/me/inbox",headers=h).json()
        last=inbox["events"][0]["id"]
        self.assertEqual(self.client.post("/auth/me/inbox/"+str(last),headers=h).status_code,204)
        self.assertEqual(self.client.get("/auth/me/inbox",headers=h).json()["read"],last)
        self.assertNotIn("password",str(inbox))


    def test_workspace_boundary(self):
        token=auth.create_access_token(self.admin)
        with patch.dict(os.environ, EDAMA_WORKSPACE="other"):
            self.assertIsNone(auth.decode_access_token(token))
            db.reset_db_cache()
            with self.assertRaisesRegex(RuntimeError,"another workspace"):
                db.ensure_initialized()

    def test_directory_signin(self):
        from unittest.mock import AsyncMock
        from types import SimpleNamespace
        data={"externalId":"subject-1","userName":"directory","emails":[{"value":"person@example.org"}]}
        uid=self.client.post(self.url,json=data,headers=self.headers).json()["id"]
        endpoint="/auth/federation/test/callback"
        assertion={"id_token":"fixture","userinfo":{"sub":"subject-1","iss":"https://id.example.org"}}
        client=SimpleNamespace(authorize_access_token=AsyncMock(return_value=assertion))
        with patch("authlib.integrations.starlette_client.OAuth.create_client",return_value=client):
            self.assertEqual(self.client.get(endpoint,follow_redirects=False).status_code,403)
            db.update_user(uid,{"assigned_projects":["team-a"]})
            self.assertEqual(self.client.get(endpoint,follow_redirects=False).status_code,303)
            assertion["userinfo"]["iss"]="https://wrong.example.org"
            self.assertEqual(self.client.get(endpoint,follow_redirects=False).status_code,401)

    def test_delivery(self):
        from app import community_delivery as delivery
        from unittest.mock import Mock
        import sys
        settings={"EDAMA_"+name+"_URL":"https://example.org/"+name for name in delivery.CHANNELS}
        settings.update(EDAMA_JIRA_EMAIL="ops@example.org", EDAMA_JIRA_TOKEN="dummy", EDAMA_JIRA_PROJECT="OPS",
                        EDAMA_SERVICENOW_TOKEN="dummy", EDAMA_ARCHIVE_BUCKET="test",EDAMA_ARCHIVE_DAYS="30",
                        EDAMA_WORKSPACE="local")
        client=Mock()
        client.put_object.return_value={"VersionId":"mock"}
        with patch.dict(os.environ,settings), patch.dict(sys.modules,{"boto3":Mock(client=Mock(return_value=client))}), patch.object(delivery.httpx,"post") as post:
            post.return_value.status_code=503
            with self.assertRaises(RuntimeError):
                delivery.flush()
            post.return_value.status_code=200
            delivery.flush()
            delivery.flush()
            self.assertEqual(post.call_count,10)
            client.put_object.assert_called_once()
            self.assertEqual(client.put_object.call_args.kwargs["ObjectLockMode"],"COMPLIANCE")
            for sent in post.call_args_list:
                body=json.dumps(sent.kwargs["json"])
                self.assertNotIn(self.admin["user_id"],body)
                self.assertNotIn(self.admin["email"],body)

    def test_account_http(self):
        from app.main import app
        # No lifespan. Account routes only, no scheduler or network.
        client = TestClient(app, base_url="https://app.example.org",
                            headers={"origin":"https://app.example.org"})
        creds = {"username":"admin","password":"example-pass-9"}
        self.assertEqual(client.post("/auth/login",json=creds).status_code,200)
        self.assertEqual(client.get("/auth/me").status_code,200)
        proof = {"password":creds["password"]}
        setup = client.post("/auth/me/enrollment",json=proof)
        self.assertEqual(setup.status_code,200)
        proof["code"]=pyotp.TOTP(setup.json()["key"]).now()
        recovery = client.post("/auth/me/enrollment/confirm",json=proof)
        self.assertEqual(recovery.status_code,200)
        self.assertEqual(client.get("/auth/me").status_code,401)
        creds["otp"]=recovery.json()["codes"][0]
        self.assertEqual(client.post("/auth/login",json=creds).status_code,200)
        self.assertEqual(client.get("/auth/me/inbox").status_code,200)
        self.assertEqual(client.post("/auth/login",json=creds).status_code,401)
