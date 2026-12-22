import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from app import auth, db
from app.main import app


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, DATA_DIR=temp.name, LOGS_DIR=temp.name, DATABASE_PATH=temp.name+"/sample.db",
                         EDAMA_POSTGRES_DSN="", EDAMA_SIGNING_DIR=temp.name+"/keys",
                         EDAMA_SIGNING_REPOSITORIES="registry.example.org/demo", EDAMA_ORIGIN="https://test.example.org",
                         AUTH_SECRET_KEY="fixture"*8, DB_ENCRYPTION_KEY="example"*8)
        env.start()
        self.addCleanup(env.stop)
        logger=patch("app.main.log_app_event")
        logger.start()
        self.addCleanup(logger.stop)
        db.reset_db_cache()
        self.addCleanup(db.reset_db_cache)
        self.api=TestClient(app,base_url="https://test.example.org",headers={"Origin":"https://test.example.org"})
        self.admin=self.account("admin")
        self.reviewer=self.account("security_engineer")
        self.viewer=self.account("viewer")
        self.image="registry.example.org/demo@sha256:"+"b"*64
        self.report={"scan_id":"demo","app_tag":"team","targets":{"docker":{"image":self.image}},
                     "scanners_executed":["CONTAINER"],"scanner_details":[
                         {"domain":"CONTAINER","exit_code":0,"status":"SUCCEEDED_WITH_FINDINGS"}]}
        self.creds={"password":"test-secret-password","passphrase":"test-only-longer-than-16"}
        self.save()
        def fake(args, directory, secret=None):
            if args[0]=="generate-key-pair":
                (directory/"cosign.key").write_text("ENCRYPTED-PRIVATE-FIXTURE")
                (directory/"cosign.pub").write_text("public")
        mocked=patch("app.release.run",side_effect=fake)
        self.cli=mocked.start()
        self.addCleanup(mocked.stop)

    def account(self,role):
        u=auth.create_user_record(role,role+"@example.org",role,"test-secret-password",role)
        return {"Authorization":"Bearer "+auth.create_access_token(u)}

    def save(self):
        db.save_report_and_findings(self.report)
        db.recompute_risk_assessment_for_scan("demo")

    def review(self,state):
        r=self.api.patch("/risks/assessments/demo/review",headers=self.reviewer,json={"review_status":state})
        self.assertEqual(r.status_code,200,r.text)
        return self.api.get("/releases/demo/status",headers=self.admin).json()["approval"]

    def key(self):
        r=self.api.post("/releases/key",headers=self.admin,json=self.creds)
        self.assertEqual(r.status_code,201,r.text)
        self.assertNotIn("PRIVATE",r.text)

    def sign(self,approval,who):
        return self.api.post("/releases/demo/sign",headers=who,json={**self.creds,"approval":approval})

    def test_key_permissions(self):
        for headers in [self.viewer,self.reviewer]:
            self.assertEqual(self.api.post("/releases/key",headers=headers,json=self.creds).status_code,403)
        self.assertFalse(self.cli.called)
        self.key()
        self.assertEqual(self.api.post("/releases/key",headers=self.admin,json=self.creds).status_code,409)
        self.assertEqual(self.api.get("/releases/key/public",headers=self.viewer).text,"public")
        policy=self.api.get("/releases/key/policy",headers=self.admin).json()
        self.assertEqual(policy["spec"]["authorities"][0]["key"]["data"],"public")
        self.assertEqual(self.api.get("/releases/key/private",headers=self.admin).status_code,404)

    def test_acceptance_and_repeat(self):
        self.key()
        self.assertIsNone(self.review("APPROVED"))
        self.assertEqual(self.sign("0"*64,self.admin).status_code,409)
        approval=self.review("ACCEPTED")
        self.assertTrue(approval)
        self.assertEqual(self.sign(approval,self.reviewer).status_code,403)
        self.assertEqual(self.sign(approval,self.viewer).status_code,403)
        response=self.sign(approval,self.admin)
        self.assertEqual(response.status_code,200,response.text)
        self.assertEqual(self.sign(approval,self.admin).json(),response.json())
        self.assertEqual([call.args[0][0] for call in self.cli.call_args_list],["generate-key-pair","sign","verify"])
        self.assertEqual(self.cli.call_args_list[-1].args[0][-1],self.image)
        self.assertIsNone(self.review("REJECTED"))
        self.assertEqual(self.sign(approval,self.admin).status_code,409)

    def test_changed_report_and_failed_checks(self):
        self.key()
        approval=self.review("ACCEPTED")
        self.report["targets"]["docker"]["image"]="registry.example.org/demo@sha256:"+"a"*64
        self.save()
        self.assertEqual(self.sign(approval,self.admin).status_code,409)
        self.report["targets"]["docker"]["image"]="registry.example.org/demo:latest"
        self.save()
        self.assertIsNone(self.review("ACCEPTED"))
        self.report["targets"]["docker"]["image"]=self.image
        self.report["scanner_details"][0]["status"]="FAILED"
        self.save()
        self.assertIsNone(self.review("ACCEPTED"))
        self.assertEqual(self.cli.call_count,1)

    def test_registry_failure(self):
        from fastapi import HTTPException
        self.key()
        stamp=self.review("ACCEPTED")
        self.cli.side_effect=[None,HTTPException(502,"test")]
        self.assertEqual(self.sign(stamp,self.admin).status_code,502)
        self.assertIsNone(self.api.get("/releases/demo/status",headers=self.admin).json()["receipt"])

    def test_import(self):
        sarif={"version":"2.1.0","runs":[{"results":[{"message":{"text":"private-name"},"level":"error"}]}]}
        asff={"Findings":[{"SchemaVersion":"2018-10-08","Severity":{"Label":"CRITICAL"},"Id":"private-name",
                          "Compliance":{"Status":"FAILED"}}]}
        self.assertEqual(self.api.post("/cloud-reviews",headers=self.viewer,json=sarif).status_code,403)
        for report,level in [(sarif,"HIGH"),(asff,"CRITICAL"),(asff,"CRITICAL")]:
            r=self.api.post("/cloud-reviews",headers=self.reviewer,json=report)
            self.assertEqual(r.status_code,200,r.text)
            self.assertEqual(r.json()["levels"],{level:1})
        results=self.api.get("/cloud-reviews",headers=self.reviewer)
        self.assertEqual(len(results.json()),2)
        self.assertNotIn("private-name",results.text)
        self.assertEqual(self.api.get("/cloud-reviews",headers=self.admin).json(),[])
        self.assertEqual(self.api.post("/cloud-reviews",headers=self.reviewer,json={"invalid":True}).status_code,422)
        self.assertEqual(self.api.post("/cloud-reviews",headers=self.reviewer,content=b"x"*5242881).status_code,413)
