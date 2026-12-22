"""Read-only cloud posture summaries. Never execute tools or resolve report links."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json

from fastapi import APIRouter, Depends, HTTPException, Request

from app import auth, db
from app.crypto import decrypt_json, encrypt_json

router = APIRouter(prefix="/cloud-reviews")
reviewer = auth.require_permission("risk:review")
MAX_BYTES = 5 * 1024 * 1024
MAX_ITEMS = 20000
LEVELS = ("CRITICAL","HIGH","MEDIUM","LOW","INFORMATIONAL","UNKNOWN")
STATES = ("PASSED","FAILED","WARNING","NOT_AVAILABLE","OTHER")


def objects(values):
    if not isinstance(values,list) or any(not isinstance(item,dict) for item in values):
        raise ValueError()
    return values


def summarize(doc):
    levels = Counter()
    states = Counter()
    if isinstance(doc,dict) and doc.get("version")=="2.1.0":
        kind = "SARIF"
        for run in objects(doc["runs"]):
            for result in objects(run.get("results",[])):
                if not isinstance(result.get("message"),dict):
                    raise ValueError()
                level = {"error":"HIGH","warning":"MEDIUM","note":"LOW","none":"INFORMATIONAL"}.get(
                    result.get("level"),"UNKNOWN")
                state = {"pass":"PASSED","fail":"FAILED","notApplicable":"NOT_AVAILABLE"}.get(
                    result.get("kind","fail"),"OTHER")
                levels[level]+=1
                states[state]+=1
    else:
        kind = "ASFF"
        rows = doc.get("Findings", [doc]) if isinstance(doc,dict) else doc
        for row in objects(rows):
            if row.get("SchemaVersion")!="2018-10-08" or not row.get("Id") or not isinstance(row.get("Severity"),dict):
                raise ValueError()
            level = row["Severity"].get("Label","UNKNOWN")
            state = (row.get("Compliance") or {}).get("Status","NOT_AVAILABLE")
            levels[level if level in LEVELS else "UNKNOWN"]+=1
            states[state if state in STATES else "OTHER"]+=1
    if not 0 < sum(levels.values()) <= MAX_ITEMS:
        raise ValueError()
    return {"format":kind,"total":sum(levels.values()),"levels":dict(levels),"compliance":dict(states)}


@router.post("")
async def upload(request:Request,user:dict=Depends(reviewer)):
    raw=bytearray()
    async for chunk in request.stream():
        if len(raw)+len(chunk)>MAX_BYTES:
            raise HTTPException(413,"Report exceeds 5 MiB.")
        raw.extend(chunk)
    try:
        counts=summarize(json.loads(raw))
    except (ValueError,TypeError,KeyError,AttributeError,RecursionError):
        raise HTTPException(422,"Expected SARIF 2.1.0 results or ASFF findings (1 to 20,000 records).") from None
    uid=user["user_id"]
    ref=hashlib.sha256(uid.encode()+b":"+raw).hexdigest()
    now=datetime.now(timezone.utc).isoformat()
    with db.get_conn() as conn:
        conn.execute("""INSERT INTO cloud_reviews(review_id,created_at,owner,encrypted_summary)
                     VALUES(?,?,?,?) ON CONFLICT(review_id) DO NOTHING""",(ref,now,uid,encrypt_json(counts)))
        row=conn.execute("SELECT created_at FROM cloud_reviews WHERE review_id=? AND owner=?",(ref,uid)).fetchone()
    return {**counts,"created_at":row[0]}


@router.get("")
def recent(user:dict=Depends(reviewer)):
    with db.get_conn() as conn:
        rows=conn.execute("""SELECT created_at,encrypted_summary FROM cloud_reviews WHERE owner=?
                          ORDER BY created_at DESC LIMIT 20""",(user["user_id"],)).fetchall()
    return [{**decrypt_json(r["encrypted_summary"]),"created_at":r["created_at"]} for r in rows]
