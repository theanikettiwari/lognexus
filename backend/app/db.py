"""SQLite local storage and PostgreSQL hosted storage for LOG NEXUS."""
import json
import os
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

DB_PATH = os.environ.get("LOGNEXUS_DB", os.path.join(os.path.dirname(__file__), "..", "lognexus.db"))
ONLINE_WINDOW_SECONDS = int(os.environ.get("LOGNEXUS_ONLINE_WINDOW", "120"))

SEVERITIES = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
EVENT_NAMESPACE = uuid.UUID("ef68e0fd-6b24-46c1-8c31-5f965101e990")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id         TEXT PRIMARY KEY,
    agent_id         TEXT NOT NULL DEFAULT '',
    owner_username   TEXT NOT NULL DEFAULT 'admin',
    timestamp        TEXT NOT NULL,          -- ISO-8601 UTC
    hostname         TEXT NOT NULL,
    operating_system TEXT NOT NULL,
    source_type      TEXT NOT NULL,
    severity         TEXT NOT NULL,
    application      TEXT,
    message          TEXT NOT NULL,
    metadata         TEXT NOT NULL DEFAULT '{}',
    received_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts       ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_host     ON events(hostname);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin','viewer')),
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_rules (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name           TEXT NOT NULL,
    description    TEXT NOT NULL DEFAULT '',
    patterns       TEXT NOT NULL DEFAULT '[]',   -- JSON list of message substrings (OR)
    min_severity   TEXT,                          -- NULL = any severity
    threshold      INTEGER NOT NULL,              -- events needed ...
    window_seconds INTEGER NOT NULL,              -- ... inside this many seconds, per host
    alert_severity TEXT NOT NULL,                 -- low | medium | high | critical
    enabled        INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS alerts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_key       TEXT NOT NULL UNIQUE,
    owner_username  TEXT NOT NULL DEFAULT 'admin',
    rule_id         INTEGER NOT NULL,
    rule_name       TEXT NOT NULL,
    severity        TEXT NOT NULL,
    hostname        TEXT NOT NULL,
    event_count     INTEGER NOT NULL,
    first_event_ts  TEXT NOT NULL,
    last_event_ts   TEXT NOT NULL,
    sample_event_id TEXT,
    message         TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'open',
    triggered_at    TEXT NOT NULL,
    acknowledged_by TEXT,
    acknowledged_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);

CREATE TABLE IF NOT EXISTS agents (
    agent_id         TEXT PRIMARY KEY,
    owner_username   TEXT NOT NULL DEFAULT 'admin',
    hostname         TEXT NOT NULL,
    operating_system TEXT NOT NULL,
    agent_version    TEXT,
    first_seen       TEXT NOT NULL,
    last_seen        TEXT NOT NULL,
    events_received  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS devices (
    agent_id       TEXT PRIMARY KEY,
    owner_username TEXT NOT NULL,
    name           TEXT NOT NULL,
    api_key_hash   TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    revoked_at     TEXT
);
CREATE INDEX IF NOT EXISTS idx_devices_owner ON devices(owner_username);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class _Connection:
    def __init__(self, raw, is_postgres: bool):
        self.raw = raw
        self.is_postgres = is_postgres

    def execute(self, sql: str, params=()):
        if self.is_postgres:
            sql = sql.replace("?", "%s")
        return self.raw.execute(sql, params)


def first_value(row):
    """Return a row's first column for either SQLite or psycopg dictionary rows."""
    return next(iter(row.values())) if isinstance(row, dict) else row[0]


def is_integrity_error(exc: Exception) -> bool:
    if isinstance(exc, sqlite3.IntegrityError):
        return True
    try:
        import psycopg
    except ImportError:
        return False
    return isinstance(exc, psycopg.IntegrityError)


@contextmanager
def connect(db_path=None):
    """Open a connection, commit on success / roll back on error, always close."""
    database_url = os.environ.get("DATABASE_URL") if db_path is None else None
    if database_url:
        import psycopg
        from psycopg.rows import dict_row

        raw = psycopg.connect(database_url, connect_timeout=10, row_factory=dict_row)
        try:
            with raw:
                yield _Connection(raw, is_postgres=True)
        finally:
            raw.close()
        return

    raw = sqlite3.connect(db_path or DB_PATH, timeout=30)
    raw.row_factory = sqlite3.Row
    raw.execute("PRAGMA journal_mode=WAL")
    try:
        with raw:
            yield _Connection(raw, is_postgres=False)
    finally:
        raw.close()


def init_db(db_path=None) -> None:
    with connect(db_path) as conn:
        schema = SCHEMA.replace(
            "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY"
        ) if conn.is_postgres else SCHEMA
        for statement in schema.split(";"):
            if statement.strip():
                conn.execute(statement)
        for table, column, definition in (
                ("events", "agent_id", "TEXT NOT NULL DEFAULT ''"),
                ("events", "owner_username", "TEXT NOT NULL DEFAULT 'admin'"),
                ("agents", "owner_username", "TEXT NOT NULL DEFAULT 'admin'"),
                ("alerts", "owner_username", "TEXT NOT NULL DEFAULT 'admin'")):
            if conn.is_postgres:
                columns = {row["column_name"] for row in conn.execute(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema=current_schema() AND table_name=?", (table,))}
            else:
                columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
            if column not in columns:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_owner_ts ON events(owner_username, timestamp)")


def _row_to_event(row: sqlite3.Row) -> dict:
    d = dict(row)
    try:
        d["metadata"] = json.loads(d.get("metadata") or "{}")
    except json.JSONDecodeError:
        d["metadata"] = {}
    return d


def insert_events(agent: dict, events: list, db_path=None, owner_username="admin") -> dict:
    """Store events (duplicates by event_id are ignored) and update the agent record."""
    received = now_iso()
    inserted = 0
    with connect(db_path) as conn:
        existing_agent = conn.execute(
            "SELECT owner_username FROM agents WHERE agent_id = ?", (agent["agent_id"],)
        ).fetchone()
        if existing_agent and existing_agent["owner_username"] != owner_username:
            raise ValueError("Agent ID is already registered to another account.")
        for e in events:
            event_id = str(uuid.uuid5(
                EVENT_NAMESPACE, f"{owner_username}|{agent['agent_id']}|{e['event_id']}"))
            cur = conn.execute(
                """INSERT INTO events
                   (event_id, agent_id, owner_username, timestamp, hostname, operating_system, source_type,
                    severity, application, message, metadata, received_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(event_id) DO NOTHING""",
                (event_id, agent["agent_id"], owner_username, e["timestamp"], e["hostname"], e["operating_system"],
                 e["source_type"], e["severity"], e.get("application"), e["message"],
                 json.dumps(e.get("metadata") or {}, default=str), received),
            )
            inserted += cur.rowcount
        conn.execute(
            """INSERT INTO agents (agent_id, owner_username, hostname, operating_system, agent_version,
                                   first_seen, last_seen, events_received)
               VALUES (?,?,?,?,?,?,?,?)
               ON CONFLICT(agent_id) DO UPDATE SET
                 hostname=excluded.hostname, operating_system=excluded.operating_system,
                 agent_version=excluded.agent_version, last_seen=excluded.last_seen,
                 events_received=events_received + excluded.events_received""",
            (agent["agent_id"], owner_username, agent["hostname"], agent["operating_system"],
             agent.get("agent_version"), received, received, inserted),
        )
    return {"received": len(events), "inserted": inserted, "duplicates": len(events) - inserted}


def registered_device(agent_id: str, db_path=None) -> bool:
    with connect(db_path) as conn:
        return conn.execute("SELECT 1 FROM devices WHERE agent_id=?", (agent_id,)).fetchone() is not None


def list_devices(owner_username=None, db_path=None) -> list:
    where, params = ("", []) if owner_username is None else ("WHERE d.owner_username=?", [owner_username])
    with connect(db_path) as conn:
        rows = conn.execute(
            f"""SELECT d.agent_id, d.owner_username, d.name, d.created_at, d.revoked_at,
                       a.hostname, a.operating_system, a.agent_version, a.first_seen,
                       a.last_seen, a.events_received
                FROM devices d LEFT JOIN agents a ON a.agent_id=d.agent_id
                {where} ORDER BY d.created_at DESC""", params).fetchall()
    out = []
    now = datetime.now(timezone.utc)
    for row in rows:
        device = dict(row)
        if device["last_seen"]:
            last = datetime.strptime(device["last_seen"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
            age = max(0, int((now - last).total_seconds()))
            device["seconds_since_seen"] = age
            device["status"] = "revoked" if device["revoked_at"] else (
                "online" if age <= ONLINE_WINDOW_SECONDS else "offline")
        else:
            device["seconds_since_seen"] = None
            device["status"] = "revoked" if device["revoked_at"] else "not connected"
        out.append(device)
    return out


def revoke_device(agent_id: str, owner_username=None, db_path=None) -> bool:
    where, params = ("agent_id=?", [agent_id]) if owner_username is None else (
        "agent_id=? AND owner_username=?", [agent_id, owner_username])
    with connect(db_path) as conn:
        return conn.execute(
            f"UPDATE devices SET revoked_at=? WHERE {where} AND revoked_at IS NULL",
            [now_iso()] + params).rowcount > 0


SORT_COLUMNS = {"timestamp", "hostname", "severity", "application", "source_type", "operating_system"}


def search_logs(q=None, severity=None, hostname=None, operating_system=None, source_type=None,
                start=None, end=None, sort="timestamp", order="desc", limit=50, offset=0,
                db_path=None, owner_username=None) -> dict:
    where, params = [], []
    if owner_username is not None:
        where.append("owner_username=?")
        params.append(owner_username)
    if q:
        like = f"%{q}%"
        where.append("(message LIKE ? OR application LIKE ? OR hostname LIKE ? OR metadata LIKE ?)")
        params += [like, like, like, like]
    if severity:
        sevs = [s.upper() for s in severity if s]
        if sevs:
            where.append(f"severity IN ({','.join('?' * len(sevs))})")
            params += sevs
    for col, val in (("hostname", hostname), ("operating_system", operating_system),
                     ("source_type", source_type)):
        if val:
            where.append(f"{col} = ?")
            params.append(val)
    if start:
        where.append("timestamp >= ?")
        params.append(start)
    if end:
        where.append("timestamp <= ?")
        params.append(end)
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    sort = sort if sort in SORT_COLUMNS else "timestamp"
    order = "ASC" if str(order).lower() == "asc" else "DESC"
    limit = max(1, min(int(limit), 500))
    offset = max(0, int(offset))
    with connect(db_path) as conn:
        total = first_value(conn.execute(
            f"SELECT COUNT(*) FROM events {clause}", params).fetchone())
        rows = conn.execute(
            f"SELECT * FROM events {clause} ORDER BY {sort} {order}, event_id LIMIT ? OFFSET ?",
            params + [limit, offset],
        ).fetchall()
    return {"total": total, "limit": limit, "offset": offset, "items": [_row_to_event(r) for r in rows]}


def get_event(event_id: str, db_path=None, owner_username=None):
    where, params = ("event_id=?", [event_id]) if owner_username is None else (
        "event_id=? AND owner_username=?", [event_id, owner_username])
    with connect(db_path) as conn:
        row = conn.execute(f"SELECT * FROM events WHERE {where}", params).fetchone()
    return _row_to_event(row) if row else None


def get_filter_options(db_path=None, owner_username=None) -> dict:
    where, params = ("", []) if owner_username is None else ("WHERE owner_username=?", [owner_username])
    with connect(db_path) as conn:
        def distinct(col):
            return [first_value(r) for r in conn.execute(
                f"SELECT DISTINCT {col} FROM events {where} "
                f"{'AND' if where else 'WHERE'} {col} IS NOT NULL ORDER BY {col}", params)]
        return {"hostnames": distinct("hostname"), "operating_systems": distinct("operating_system"),
                "source_types": distinct("source_type"), "severities": SEVERITIES}


def get_stats(db_path=None, owner_username=None) -> dict:
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%S")
    owner_clause = "" if owner_username is None else " AND owner_username=?"
    owner_params = [] if owner_username is None else [owner_username]
    with connect(db_path) as conn:
        total = first_value(conn.execute(
            "SELECT COUNT(*) FROM events" + ("" if owner_username is None else " WHERE owner_username=?"),
            owner_params).fetchone())
        last24 = first_value(conn.execute(
            "SELECT COUNT(*) FROM events WHERE timestamp >= ?" + owner_clause,
            [since] + owner_params).fetchone())
        errors24 = first_value(conn.execute(
            "SELECT COUNT(*) FROM events WHERE timestamp >= ? AND severity IN ('ERROR','CRITICAL')",
            [since] + owner_params).fetchone()) if owner_username is None else first_value(conn.execute(
            "SELECT COUNT(*) FROM events WHERE timestamp >= ? AND severity IN ('ERROR','CRITICAL') "
            "AND owner_username=?", [since] + owner_params).fetchone())

        def group(col, limit=10):
            return [dict(r) for r in conn.execute(
                f"SELECT {col} AS name, COUNT(*) AS count FROM events "
                f"{'WHERE owner_username=?' if owner_username is not None else ''} "
                f"GROUP BY {col} ORDER BY count DESC LIMIT ?", owner_params + [limit])]

        timeline = [dict(r) for r in conn.execute(
            """SELECT substr(timestamp,1,13) || ':00:00Z' AS bucket,
                      COUNT(*) AS total,
                      SUM(CASE WHEN severity IN ('ERROR','CRITICAL') THEN 1 ELSE 0 END) AS errors
               FROM events WHERE timestamp >= ?""" + owner_clause +
            " GROUP BY bucket ORDER BY bucket", [since] + owner_params)]
        recent_error_query = (
            "SELECT * FROM events WHERE severity IN ('ERROR','CRITICAL') " +
            ("AND owner_username=? " if owner_username is not None else "") +
            "ORDER BY timestamp DESC LIMIT 8")
        recent_errors = [_row_to_event(r) for r in conn.execute(recent_error_query, owner_params)]
        recent_events = [_row_to_event(r) for r in conn.execute(
            "SELECT * FROM events " +
            ("WHERE owner_username=? " if owner_username is not None else "") +
            "ORDER BY timestamp DESC, event_id LIMIT 10", owner_params)]
        agents = first_value(conn.execute(
            "SELECT COUNT(*) FROM agents" +
            (" WHERE owner_username=?" if owner_username is not None else ""), owner_params).fetchone())
        sev = {s: 0 for s in SEVERITIES}
        for g in group("severity"):
            sev[g["name"]] = g["count"]
        result = {
        "total_events": total, "events_24h": last24, "errors_24h": errors24, "agents": agents,
        "by_severity": sev, "by_os": group("operating_system"),
        "by_source_type": group("source_type"), "top_hosts": group("hostname", 5),
        "top_applications": group("application", 5), "timeline": timeline,
        "recent_errors": recent_errors, "recent_events": recent_events,
        }
    return result


def get_sources(db_path=None, owner_username=None) -> list:
    out = []
    now = datetime.now(timezone.utc)
    where, params = ("", []) if owner_username is None else ("WHERE owner_username=?", [owner_username])
    with connect(db_path) as conn:
        for r in conn.execute(f"SELECT * FROM agents {where} ORDER BY last_seen DESC", params):
            a = dict(r)
            last = datetime.strptime(a["last_seen"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
            age = (now - last).total_seconds()
            a["seconds_since_seen"] = int(age)
            a["status"] = "online" if age <= ONLINE_WINDOW_SECONDS else "offline"
            a["collection_state"] = "collecting" if a["status"] == "online" else "stopped"
            event_where = "hostname=?"
            event_params = [a["hostname"]]
            if owner_username is not None:
                event_where += " AND owner_username=?"
                event_params.append(owner_username)
            a["last_event_count"] = first_value(conn.execute(
                f"SELECT COUNT(*) FROM events WHERE {event_where}", event_params).fetchone())
            out.append(a)
    return out


# ---------------------------------------------------------------- SQL query
_ALLOWED_ACTIONS = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION,
                    getattr(sqlite3, "SQLITE_RECURSIVE", 33)}


def _authorizer(action, *_):
    return sqlite3.SQLITE_OK if action in _ALLOWED_ACTIONS else sqlite3.SQLITE_DENY


def run_query(sql: str, limit: int = 500, timeout: float = 5.0, db_path=None) -> dict:
    """Run a user-supplied read-only query. Raises ValueError on anything unsafe."""
    s = (sql or "").strip().rstrip(";").strip()
    if not s:
        raise ValueError("Query is empty.")
    if not re.match(r"(?is)^(select|with)\b", s):
        raise ValueError("Only SELECT queries are allowed.")
    if db_path is None and os.environ.get("DATABASE_URL"):
        import psycopg

        conn = psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=10)
        try:
            with conn.transaction():
                conn.execute("SET TRANSACTION READ ONLY")
                conn.execute("SELECT set_config('statement_timeout', %s, true)",
                             (f"{int(timeout * 1000)}ms",))
                cur = conn.execute(s)
                rows = cur.fetchmany(limit + 1)
                cols = [d.name for d in cur.description or []]
        except psycopg.Error as exc:
            raise ValueError(f"SQL error: {exc}") from exc
        finally:
            conn.close()
        truncated = len(rows) > limit
        return {"columns": cols, "rows": [list(r.values()) for r in rows[:limit]],
                "row_count": min(len(rows), limit), "truncated": truncated}

    path = os.path.abspath(db_path or DB_PATH)
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.set_authorizer(_authorizer)
    deadline = time.monotonic() + timeout
    conn.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 10000)
    try:
        cur = conn.execute(s)
        rows = cur.fetchmany(limit + 1)
        cols = [d[0] for d in cur.description or []]
    except sqlite3.Error as exc:
        raise ValueError(f"SQL error: {exc}") from exc
    finally:
        conn.close()
    truncated = len(rows) > limit
    return {"columns": cols, "rows": [list(r) for r in rows[:limit]],
            "row_count": min(len(rows), limit), "truncated": truncated}
