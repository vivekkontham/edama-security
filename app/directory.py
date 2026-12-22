"""Explicit issuer + subject bindings. No email-based account linking."""
from datetime import datetime, timezone
import json
import os
import re
import secrets
import uuid
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

from app import auth, db, factors

USER = "urn:ietf:params:scim:schemas:core:2.0:User"
SCIM = "urn:ietf:params:scim:api:messages:2.0:"
TYPE = "application/scim+json"


def providers():
    configured = json.loads(os.getenv("EDAMA_OIDC_PROVIDERS", "{}"))
    for key, cfg in configured.items():
        url = urlsplit(cfg["issuer"])
        if (not re.fullmatch(r"[a-z0-9-]{1,32}", key) or url.scheme != "https"
                or not url.hostname or url.username or url.fragment or url.query
                or not cfg["client_id"] or not cfg["client_secret"]):
            raise ValueError("Invalid OIDC settings")
    return configured


def identity(uid):
    with db.get_conn() as conn:
        return conn.execute("SELECT * FROM enterprise_identities WHERE uid=?", (uid,)).fetchone()


def require_directory(request: Request):
    secret = os.getenv("EDAMA_SCIM_TOKEN", "")
    supplied = request.headers.get("authorization", "")
    if len(secret) < 32 or not secrets.compare_digest(supplied.encode(), ("Bearer "+secret).encode()):
        raise HTTPException(401, "Directory access denied.")
    issuer = os.getenv("EDAMA_SCIM_PROVIDER", "")
    if issuer not in providers():
        raise HTTPException(503, "Directory issuer is not configured.")
    return providers()[issuer]["issuer"]


def error(status, detail):
    return JSONResponse({"schemas":[SCIM+"Error"], "status":str(status), "detail":detail},
                        status_code=status, media_type=TYPE)


def describe(row):
    return {"schemas":[USER], "id":row["uid"], "externalId":row["subject"],
            "userName":row["username"], "active":bool(row["is_active"]),
            "displayName":row["full_name"], "emails":[{"value":row["email"], "primary":True}],
            "meta":{"resourceType":"User", "location":"/scim/v2/Users/"+row["uid"]}}


JOIN = """SELECT i.uid,i.subject,u.username,u.email,u.full_name,u.is_active
          FROM enterprise_identities i JOIN users u ON u.user_id=i.uid
          WHERE i.issuer=? AND u.role='viewer'"""
router = APIRouter(prefix="/scim/v2")


@router.get("/Users")
def listing(issuer: str = Depends(require_directory), filter: str = "",
            startIndex: int = 1, count: int = 100):
    params = [issuer]
    query = JOIN
    if filter:
        match = re.fullmatch(r'(userName|externalId|id)\s+eq\s+"([^"]+)"', filter, re.I)
        if not match:
            return error(400, "Supported filters: userName, externalId or id eq.")
        column = {"username":"u.username", "externalid":"i.subject", "id":"i.uid"}[match[1].lower()]
        query += " AND "+column+"=?"
        params.append(match[2])
    startIndex, count = max(1,startIndex), max(0,min(count,200))
    with db.get_conn() as conn:
        total = conn.execute("SELECT count(*) FROM ("+query+") AS matches", params).fetchone()[0]
        rows = conn.execute(query+" ORDER BY i.uid LIMIT ? OFFSET ?", params+[count,startIndex-1]).fetchall()
    return JSONResponse({"schemas":[SCIM+"ListResponse"], "totalResults":total,
                         "Resources":[describe(r) for r in rows], "startIndex":startIndex,
                         "itemsPerPage":len(rows)}, media_type=TYPE)


@router.get("/Users/{uid}")
def retrieve(uid: str, issuer: str = Depends(require_directory)):
    with db.get_conn() as conn:
        row = conn.execute(JOIN+" AND i.uid=?", (issuer,uid)).fetchone()
    return JSONResponse(describe(row),media_type=TYPE) if row else error(404,"Unknown managed user.")


@router.post("/Users")
def provision(body: dict, issuer: str = Depends(require_directory)):
    try:
        subject = body["externalId"]
        name = body["userName"].strip()
        email = body["emails"][0]["value"].strip().lower()
        full = (body.get("displayName") or name).strip()
        active = body.get("active", True)
        if (not isinstance(subject,str) or not 1 <= len(subject) <= 255
                or not re.fullmatch(r"[a-zA-Z0-9_.@+-]{1,128}", name)
                or not re.fullmatch(r"[^@\s]+@[^@\s]+",email) or len(email)>254
                or not isinstance(active,bool) or not 1 <= len(full) <= 128
                or body.get("roles") or body.get("groups")):
            raise ValueError()
    except (ValueError, TypeError, IndexError, KeyError, AttributeError):
        return error(400, "Expected externalId, userName and email. Roles cannot be supplied.")
    uid = "usr-"+uuid.uuid4().hex
    try:
        with db.transaction() as conn:
            if not conn.execute("SELECT 1 FROM users WHERE role='admin' AND is_active=1").fetchone():
                return error(409,"An administrator must initialize the workspace first.")
            conn.execute("""INSERT INTO users(user_id,username,email,full_name,role,password_hash,
                         is_active,assigned_projects_json,created_at) VALUES(?,?,?,?,?,?,?,?,?)""",
                         (uid,name,email,full,"viewer","!directory-only",int(active),
                          json.dumps([]),datetime.now(timezone.utc).isoformat()))
            conn.execute("INSERT INTO enterprise_identities(uid,issuer,subject) VALUES(?,?,?)",
                         (uid,issuer,subject))
            row = conn.execute(JOIN+" AND i.uid=?", (issuer,uid)).fetchone()
    except Exception as exc:
        if type(exc).__name__ in {"IntegrityError","UniqueViolation"}:
            return error(409,"Account or binding already exists.")
        raise
    return JSONResponse(describe(row),status_code=201,media_type=TYPE,
                        headers={"Location":"/scim/v2/Users/"+uid})


def change(uid, issuer, values):
    if not values or set(values)-{"active","displayName"}:
        return error(400, "Only active and displayName can be changed.")
    if "active" in values and not isinstance(values["active"],bool):
        return error(400,"Expected a boolean.")
    if "displayName" in values and (not isinstance(values["displayName"],str)
                                  or not 1 <= len(values["displayName"].strip()) <= 128):
        return error(400,"Invalid display name.")
    with db.transaction() as conn:
        row = conn.execute(JOIN+" AND i.uid=?", (issuer,uid)).fetchone()
        if not row:
            return error(404,"Unknown managed user.")
        active = int(values.get("active",row["is_active"]))
        cur = conn.execute("UPDATE users SET is_active=?, full_name=? WHERE user_id=? AND role='viewer'",
                           (active,values.get("displayName",row["full_name"]),uid))
        if not cur.rowcount:
            raise HTTPException(409,"Account changed.")
        conn.execute("INSERT INTO account_audit(subject,action) VALUES(?,?)",(uid,"directory_update"))
        if not active:
            conn.execute("""INSERT INTO session_versions(uid,stamp) VALUES(?,?)
                            ON CONFLICT(uid) DO UPDATE SET stamp=excluded.stamp""",(uid,secrets.token_hex(16)))
    return retrieve(uid,issuer)


@router.patch("/Users/{uid}")
def patch(uid:str, body:dict, issuer:str=Depends(require_directory)):
    values = {}
    ops = body.get("Operations")
    if not isinstance(ops,list):
        return error(400,"Operations required.")
    for op in ops:
        if not isinstance(op,dict) or str(op.get("op")).lower() not in ("replace","add"):
            return error(400,"Unsupported operation.")
        if op.get("path") and isinstance(op["path"],str):
            values[op["path"]] = op.get("value")
        elif isinstance(op.get("value"),dict):
            values.update(op["value"])
        else:
            return error(400,"Expected replacement values.")
    return change(uid,issuer,values)


@router.delete("/Users/{uid}")
def deactivate(uid:str, issuer:str=Depends(require_directory)):
    result = change(uid,issuer,{"active":False})
    return Response(status_code=204) if result.status_code==200 else result


def install(app, set_cookie):
    app.include_router(router)
    configured = providers()

    @app.get("/auth/providers")
    def options():
        return [{"id":key,"label":cfg.get("label",key)} for key,cfg in configured.items()]

    if not configured:
        return
    from authlib.integrations.starlette_client import OAuth
    origin = os.environ["EDAMA_ORIGIN"].rstrip("/")
    signing = os.environ["EDAMA_OIDC_SESSION_SECRET"]
    if not origin.startswith("https://") or len(signing)<32:
        raise ValueError("Federation needs an HTTPS origin and an independent session secret")
    app.add_middleware(SessionMiddleware,secret_key=signing,session_cookie="__Host-edama-flow",
                       same_site="lax",https_only=True,max_age=300)
    oauth = OAuth()
    for key,cfg in configured.items():
        oauth.register(key,client_id=cfg["client_id"],client_secret=cfg["client_secret"],
                       server_metadata_url=cfg["issuer"].rstrip("/")+"/.well-known/openid-configuration",
                       client_kwargs={"scope":"openid profile email","code_challenge_method":"S256"})

    @app.get("/auth/federation/{key}")
    async def start(key:str,request:Request):
        if key not in configured:
            raise HTTPException(404)
        request.session.clear()
        return await oauth.create_client(key).authorize_redirect(request,origin+"/auth/federation/"+key+"/callback")

    @app.get("/auth/federation/{key}/callback")
    async def complete(key:str,request:Request):
        if key not in configured:
            raise HTTPException(404)
        issuer = configured[key]["issuer"]
        try:
            token = await oauth.create_client(key).authorize_access_token(
                request,claims_options={"iss":{"essential":True,"value":issuer}})
            claims = token["userinfo"]
            if not token.get("id_token") or claims["iss"]!=issuer or not claims["sub"]:
                raise ValueError()
        except Exception:
            raise HTTPException(401,"Identity verification failed.") from None
        finally:
            request.session.clear()
        with db.get_conn() as conn:
            row = conn.execute(JOIN+" AND i.subject=? AND u.is_active=1",(issuer,claims["sub"])).fetchone()
        if not row or factors.revision(row["uid"]):
            raise HTTPException(403,"No eligible directory account. Contact your administrator.")
        user = db.get_user_by_id(row["uid"])
        if (not user or not user["is_active"] or user["role"]!="viewer"
                or not user["assigned_projects"] or "unassigned-"+row["uid"] in user["assigned_projects"]):
            raise HTTPException(403)
        db.update_user(row["uid"],{"last_login_at":datetime.now(timezone.utc).isoformat()})
        response = RedirectResponse("/",status_code=303)
        set_cookie(response,auth.create_access_token(user))
        return response
