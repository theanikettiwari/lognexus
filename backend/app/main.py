"""LOG NEXUS FastAPI server: ingestion, search, stats, SQL query."""
import hmac
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from . import alerts, auth, db, forwarder

API_KEY = os.environ.get("LOGNEXUS_API_KEY", "dev-key-change-me")

app = FastAPI(title="LOG NEXUS", version="2.0.0",
              description="Centralized log collection, query & visualization platform")
cors_origins = [origin.strip() for origin in
                os.environ.get("LOGNEXUS_CORS", "http://localhost:5173").split(",")
                if origin.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_methods=["*"], allow_headers=["*"],
)


@app.on_event("startup")
def _startup() -> None:
    if os.environ.get("DATABASE_URL"):
        required = ("LOGNEXUS_SECRET", "LOGNEXUS_API_KEY", "LOGNEXUS_ADMIN_PASSWORD",
                    "LOGNEXUS_VIEWER_PASSWORD", "LOGNEXUS_CORS")
        missing = [key for key in required if not os.environ.get(key)]
        if missing:
            raise RuntimeError("Hosted PostgreSQL requires these environment variables: "
                               + ", ".join(missing))
    db.init_db()
    auth.seed_users()
    alerts.seed_rules()


# ------------------------------------------------------------------ models
class EventIn(BaseModel):
    event_id: str = Field(min_length=8, max_length=128)
    timestamp: str
    hostname: str = Field(min_length=1, max_length=255)
    operating_system: str = Field(min_length=1, max_length=64)
    source_type: str = Field(min_length=1, max_length=64)
    severity: str
    application: Optional[str] = Field(default=None, max_length=255)
    message: str = Field(max_length=20000)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("severity")
    @classmethod
    def _severity(cls, v: str) -> str:
        v = v.upper()
        if v not in db.SEVERITIES:
            raise ValueError(f"severity must be one of {db.SEVERITIES}")
        return v

    @field_validator("timestamp")
    @classmethod
    def _timestamp(cls, v: str) -> str:
        try:
            dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("timestamp must be ISO-8601") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class IngestIn(BaseModel):
    agent_id: str = Field(min_length=8, max_length=128)
    hostname: str
    operating_system: str
    agent_version: Optional[str] = None
    events: List[EventIn] = Field(default_factory=list, max_length=1000)


class QueryIn(BaseModel):
    sql: str = Field(max_length=5000)


class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=200)


class RegisterIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=200)


class DeviceIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)


class RuleIn(BaseModel):
    name: str
    description: str = ""
    patterns: List[str] = Field(default_factory=list)
    min_severity: Optional[str] = None
    threshold: int
    window_seconds: int
    alert_severity: str = "medium"


class EnabledIn(BaseModel):
    enabled: bool


def current_user(authorization: Optional[str] = Header(default=None)) -> dict:
    token = authorization[7:] if authorization and authorization.lower().startswith("bearer ") else ""
    user = auth.verify_token(token) if token else None
    if not user:
        raise HTTPException(status_code=401, detail="Please log in.")
    return user


def admin_only(user: dict = Depends(current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="This action needs an admin account.")
    return user


def data_owner(user: dict) -> Optional[str]:
    return None if user["role"] == "admin" else user["username"]


# --------------------------------------------------------------- endpoints
@app.get("/api/health")
def health():
    return {"status": "ok", "forwarding": forwarder.enabled()}


@app.post("/api/ingest")
def ingest(payload: IngestIn, background: BackgroundTasks,
           x_api_key: Optional[str] = Header(default=None)):
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Missing device API key")
    owner_username = auth.device_owner(payload.agent_id, x_api_key)
    if owner_username is None:
        if db.registered_device(payload.agent_id) or not hmac.compare_digest(x_api_key, API_KEY):
            raise HTTPException(status_code=401, detail="Invalid or revoked device API key")
        owner_username = "admin"
    events = [e.model_dump() for e in payload.events]
    result = db.insert_events(
        {"agent_id": payload.agent_id, "hostname": payload.hostname,
         "operating_system": payload.operating_system, "agent_version": payload.agent_version},
        events, owner_username=owner_username)
    if forwarder.enabled():
        background.add_task(forwarder.forward, events)
    if events:
        background.add_task(alerts.evaluate)
    return result


@app.get("/api/logs")
def list_logs(q: Optional[str] = None, severity: Optional[List[str]] = Query(default=None),
              hostname: Optional[str] = None, operating_system: Optional[str] = None,
              source_type: Optional[str] = None, start: Optional[str] = None,
              end: Optional[str] = None, sort: str = "timestamp", order: str = "desc",
              limit: int = 50, offset: int = 0, user: dict = Depends(current_user)):
    return db.search_logs(q, severity, hostname, operating_system, source_type,
                          start, end, sort, order, limit, offset,
                          owner_username=data_owner(user))


@app.get("/api/logs/{event_id}")
def log_detail(event_id: str, user: dict = Depends(current_user)):
    ev = db.get_event(event_id, owner_username=data_owner(user))
    if not ev:
        raise HTTPException(status_code=404, detail="Event not found")
    return ev


@app.get("/api/filters")
def filters(user: dict = Depends(current_user)):
    return db.get_filter_options(owner_username=data_owner(user))


@app.get("/api/stats")
def stats(user: dict = Depends(current_user)):
    owner = data_owner(user)
    s = db.get_stats(owner_username=owner)
    s["open_alerts"] = alerts.count_open(owner_username=owner)
    return s


@app.get("/api/sources")
def sources(user: dict = Depends(current_user)):
    return db.get_sources(owner_username=data_owner(user))


@app.get("/api/devices")
def list_devices(user: dict = Depends(current_user)):
    return db.list_devices(owner_username=data_owner(user))


@app.post("/api/devices", status_code=201)
def create_device(body: DeviceIn, user: dict = Depends(current_user)):
    try:
        return auth.create_device(user["username"], body.name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/devices/{agent_id}")
def remove_device(agent_id: str, user: dict = Depends(current_user)):
    owner = data_owner(user)
    if not db.revoke_device(agent_id, owner_username=owner):
        raise HTTPException(status_code=404, detail="Device not found")
    return {"ok": True}


@app.post("/api/query", dependencies=[Depends(admin_only)])
def query(body: QueryIn):
    try:
        return db.run_query(body.sql)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# ---------------------------------------------------------- login / alerts
@app.post("/api/auth/login")
def login(body: LoginIn):
    username = body.username.strip().lower()
    try:
        role = auth.authenticate(username, body.password)
    except auth.LockedOut as exc:
        raise HTTPException(status_code=429, detail=str(exc))
    if not role:
        raise HTTPException(status_code=400, detail="Wrong username or password.")
    return {"token": auth.make_token(username, role), "username": username, "role": role}


@app.post("/api/auth/register", status_code=201)
def register(body: RegisterIn, request: Request):
    if os.environ.get("LOGNEXUS_ALLOW_SIGNUP", "true").lower() in {"false", "0", "no", "off"}:
        raise HTTPException(status_code=403, detail="Account registration is disabled.")
    client_ip = request.client.host if request.client else "unknown"
    try:
        auth.check_registration_rate_limit(client_ip)
    except auth.RegistrationLimited as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    try:
        username = auth.register_viewer(body.username, body.password)
    except auth.UsernameTaken as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    role = "viewer"
    return {"token": auth.make_token(username, role), "username": username, "role": role}


@app.get("/api/auth/me")
def me(user: dict = Depends(current_user)):
    return user


@app.get("/api/alerts")
def list_alerts(status: Optional[str] = None, limit: int = 100,
                user: dict = Depends(current_user)):
    return alerts.list_alerts(status, limit, owner_username=data_owner(user))


@app.post("/api/alerts/{alert_id}/ack")
def ack_alert(alert_id: int, user: dict = Depends(admin_only)):
    if not alerts.acknowledge(alert_id, user["username"]):
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"ok": True}


@app.get("/api/rules", dependencies=[Depends(current_user)])
def list_rules():
    return alerts.list_rules()


@app.post("/api/rules", dependencies=[Depends(admin_only)])
def create_rule(body: RuleIn, background: BackgroundTasks):
    try:
        rule = alerts.create_rule(body.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    background.add_task(alerts.evaluate)
    return rule


@app.post("/api/rules/{rule_id}/enabled", dependencies=[Depends(admin_only)])
def toggle_rule(rule_id: int, body: EnabledIn, background: BackgroundTasks):
    if not alerts.set_rule_enabled(rule_id, body.enabled):
        raise HTTPException(status_code=404, detail="Rule not found")
    background.add_task(alerts.evaluate)
    return {"ok": True}


@app.delete("/api/rules/{rule_id}", dependencies=[Depends(admin_only)])
def remove_rule(rule_id: int):
    if not alerts.delete_rule(rule_id):
        raise HTTPException(status_code=404, detail="Rule not found")
    return {"ok": True}


# Serve the built React dashboard when present (single-port deployment).
_dist = os.path.join(os.path.dirname(__file__), "..", "..", "frontend", "dist")
if os.path.isdir(_dist):
    app.mount("/", StaticFiles(directory=_dist, html=True), name="ui")
