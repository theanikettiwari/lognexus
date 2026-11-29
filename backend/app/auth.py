"""Login, roles and signed tokens (standard library only).

Roles:  admin  - everything (SQL query page, acknowledge alerts, manage rules)
        viewer - read-only dashboard, logs, sources and alerts
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import uuid

from . import db

SECRET = os.environ.get("LOGNEXUS_SECRET") or secrets.token_hex(32)   # random per start if unset
TOKEN_TTL = int(os.environ.get("LOGNEXUS_TOKEN_TTL", 8 * 3600))
ITERATIONS = 200_000
ROLES = ("admin", "viewer")
MAX_FAILURES, LOCK_SECONDS = 5, 300

_failures: dict = {}
_registration_attempts: dict = {}


class LockedOut(Exception):
    pass


class UsernameTaken(Exception):
    pass


class RegistrationLimited(Exception):
    pass


def check_registration_rate_limit(client_ip: str) -> None:
    """Limit successful and unsuccessful signup attempts per client IP."""
    now = time.monotonic()
    if len(_registration_attempts) >= 10000:
        for address, timestamps in list(_registration_attempts.items()):
            if not timestamps or now - timestamps[-1] >= 3600:
                del _registration_attempts[address]
    attempts = [t for t in _registration_attempts.get(client_ip, []) if now - t < 3600]
    if len(attempts) >= 5:
        raise RegistrationLimited("Too many signup attempts. Try again in an hour.")
    attempts.append(now)
    _registration_attempts[client_ip] = attempts


def hash_password(password: str, salt: str = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ITERATIONS)
    return f"pbkdf2${ITERATIONS}${salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, iters, salt, digest = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iters))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk.hex(), digest)


def seed_users(db_path=None) -> None:
    """Create the two default accounts on first run. CHANGE THESE PASSWORDS."""
    with db.connect(db_path) as conn:
        if db.first_value(conn.execute("SELECT COUNT(*) FROM users").fetchone()):
            return
        now = db.now_iso()
        for user, env, default, role in (
                ("admin", "LOGNEXUS_ADMIN_PASSWORD", "admin123", "admin"),
                ("viewer", "LOGNEXUS_VIEWER_PASSWORD", "viewer123", "viewer")):
            conn.execute("INSERT INTO users VALUES (?,?,?,?)",
                         (user, hash_password(os.environ.get(env, default)), role, now))


def register_viewer(username: str, password: str, db_path=None) -> str:
    """Create a public self-registration account with viewer-only access."""
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9._-]{3,32}", username):
        raise ValueError("Username must be 3-32 characters: letters, numbers, dot, underscore, or hyphen.")
    if not 12 <= len(password) <= 200:
        raise ValueError("Password must be between 12 and 200 characters.")
    try:
        with db.connect(db_path) as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
                (username, hash_password(password), "viewer", db.now_iso()),
            )
    except Exception as exc:
        if db.is_integrity_error(exc):
            raise UsernameTaken("That username is already taken.") from exc
        raise
    return username


def authenticate(username: str, password: str, db_path=None):
    """Return the user's role, None for bad credentials; raise LockedOut after repeated failures."""
    username = username.strip().lower()
    now = time.time()
    recent = [t for t in _failures.get(username, []) if now - t < LOCK_SECONDS]
    if len(recent) >= MAX_FAILURES:
        raise LockedOut(f"Too many failed attempts. Try again in {int(LOCK_SECONDS - (now - recent[0]))} seconds.")
    with db.connect(db_path) as conn:
        row = conn.execute("SELECT password_hash, role FROM users WHERE username = ?", (username,)).fetchone()
    # Always hash, so response time doesn't reveal whether the user exists.
    ok = verify_password(password, row["password_hash"] if row else hash_password("x"))
    if row and ok:
        _failures.pop(username, None)
        return row["role"]
    recent.append(now)
    _failures[username] = recent
    return None


def create_device(username: str, name: str, db_path=None) -> dict:
    name = name.strip()
    if not name or len(name) > 100:
        raise ValueError("Device name is required and must be at most 100 characters.")
    agent_id = str(uuid.uuid4())
    api_key = secrets.token_urlsafe(32)
    key_hash = hashlib.sha256(api_key.encode()).hexdigest()
    with db.connect(db_path) as conn:
        conn.execute(
            """INSERT INTO devices (agent_id, owner_username, name, api_key_hash, created_at)
               VALUES (?,?,?,?,?)""",
            (agent_id, username, name, key_hash, db.now_iso()),
        )
    return {"agent_id": agent_id, "name": name, "api_key": api_key}


def device_owner(agent_id: str, api_key: str, db_path=None):
    with db.connect(db_path) as conn:
        row = conn.execute(
            "SELECT owner_username, api_key_hash FROM devices WHERE agent_id=? AND revoked_at IS NULL",
            (agent_id,),
        ).fetchone()
    if not row:
        return None
    supplied_hash = hashlib.sha256(api_key.encode()).hexdigest()
    return row["owner_username"] if hmac.compare_digest(supplied_hash, row["api_key_hash"]) else None


def _sign(payload: str) -> str:
    return hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()


def make_token(username: str, role: str, ttl: int = None) -> str:
    body = {"u": username, "r": role, "exp": int(time.time() + (TOKEN_TTL if ttl is None else ttl))}
    payload = base64.urlsafe_b64encode(json.dumps(body).encode()).decode()
    return f"{payload}.{_sign(payload)}"


def verify_token(token: str):
    """Return {'username','role'} for a valid, unexpired token, else None."""
    try:
        payload, sig = token.split(".")
        if not hmac.compare_digest(sig, _sign(payload)):
            return None
        body = json.loads(base64.urlsafe_b64decode(payload.encode()))
        if body["exp"] < time.time() or body["r"] not in ROLES:
            return None
        return {"username": body["u"], "role": body["r"]}
    except (ValueError, KeyError, TypeError):
        return None
