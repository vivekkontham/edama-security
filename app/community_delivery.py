"""Opt-in account event delivery. No network calls during API requests."""
from datetime import datetime, timedelta, timezone
import json
import os
import re
from urllib.parse import urlsplit

import httpx

from app import db

CHANNELS = ("SLACK","TEAMS","JIRA","SERVICENOW","WEBHOOK","ARCHIVE")
LABELS = {"created":"Accounts created","deleted":"Accounts deleted","signed_in":"Sign-ins",
          "mfa_enrolled":"MFA enrollments","account_changed":"Account changes",
          "recovery_used":"Recovery codes used","directory_update":"Directory changes"}


def enabled():
    return [name for name in CHANNELS if os.getenv("EDAMA_"+name+"_URL")]


def send(name, events):
    prefix = "EDAMA_"+name+"_"
    url = os.environ[prefix+"URL"]
    parts = urlsplit(url)
    if parts.scheme!="https" or not parts.hostname or parts.username or parts.fragment:
        raise ValueError("Connector must use HTTPS without embedded credentials.")
    counts = {label:sum(row["action"]==key for row in events) for key,label in LABELS.items()}
    counts = {k:v for k,v in counts.items() if v}
    if name=="ARCHIVE":
        return archive(url,events)
    if not counts:
        return
    title = "Edama account activity"
    text = title+"\n"+"\n".join(f"{key}: {number}" for key,number in counts.items())
    options = {}
    if name=="SLACK":
        body = {"text":text}
    elif name=="TEAMS":
        body = {"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive",
                "content":{"type":"AdaptiveCard","version":"1.2","body":[{"type":"TextBlock","text":text,"wrap":True}]}}]}
    elif name=="JIRA":
        options["auth"]=(os.environ[prefix+"EMAIL"],os.environ[prefix+"TOKEN"])
        body={"fields":{"project":{"key":os.environ[prefix+"PROJECT"]},"issuetype":{"name":os.getenv(prefix+"TYPE","Task")},
              "summary":title,"description":{"type":"doc","version":1,"content":[
                  {"type":"paragraph","content":[{"type":"text","text":text}]}]}}}
    elif name=="SERVICENOW":
        options["headers"]={"Authorization":"Bearer "+os.environ[prefix+"TOKEN"]}
        body={"short_description":title,"description":text}
    elif name=="WEBHOOK":
        body={"event":"account.digest","counts":counts}
        if os.getenv(prefix+"TOKEN"):
            options["headers"]={"Authorization":"Bearer "+os.environ[prefix+"TOKEN"]}
    else:
        raise ValueError("Unknown connector")
    result=httpx.post(url,json=body,timeout=10,follow_redirects=False,trust_env=False,**options)
    if not 200 <= result.status_code < 300:
        raise RuntimeError(f"{name} HTTP {result.status_code}")


def archive(url,events):
    import boto3
    days=int(os.environ["EDAMA_ARCHIVE_DAYS"])
    workspace=os.environ["EDAMA_WORKSPACE"]
    if not 1<=days<=3650 or not re.fullmatch("[a-z0-9-]{1,48}",workspace):
        raise ValueError("Check retention and workspace settings")
    client=boto3.client("s3",endpoint_url=url)
    result=client.put_object(Bucket=os.environ["EDAMA_ARCHIVE_BUCKET"],
        Key=f"{workspace}/accounts/{events[0]['id']}-{events[-1]['id']}.json",
        ContentType="application/json",Body=json.dumps(events).encode(),ChecksumAlgorithm="SHA256",
        ObjectLockMode="COMPLIANCE",ObjectLockRetainUntilDate=datetime.now(timezone.utc)+timedelta(days=days))
    if not result.get("VersionId"):
        raise RuntimeError("Storage did not return an object version")


def flush():
    failed=[]
    for channel in enabled():
        try:
            with db.get_conn() as conn:
                row=conn.execute("SELECT last_id FROM delivery_cursors WHERE channel=?",(channel,)).fetchone()
                after=row[0] if row else 0
                events=[dict(r) for r in conn.execute(
                    "SELECT id,subject,recorded,action FROM account_audit WHERE id>? ORDER BY id LIMIT 500",
                    (after,)).fetchall()]
            if not events:
                continue
            send(channel,events)
            with db.get_conn() as conn:
                conn.execute("""INSERT INTO delivery_cursors(channel,last_id) VALUES(?,?)
                      ON CONFLICT(channel) DO UPDATE SET last_id=excluded.last_id
                      WHERE delivery_cursors.last_id<excluded.last_id""",(channel,events[-1]["id"]))
        except Exception as exc:
            failed.append(channel+" ("+type(exc).__name__+")")
    if failed:
        raise RuntimeError("Delivery failed: "+", ".join(failed)) from None


if __name__=="__main__":
    if not os.getenv("EDAMA_POSTGRES_DSN") and not os.path.isfile(db.get_db_path()):
        raise SystemExit("Set DATABASE_PATH to an existing database")
    flush()
